"""Mainnet Chia Cloud Wallet login. Optional owner check uses only public chain reads."""

import os
import re
from collections import deque
from contextlib import contextmanager
from enum import Enum
from time import monotonic

import httpx
from chia.util.bech32m import encode_puzzle_hash
from chia_rs.sized_bytes import bytes32
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from . import compatibility, oauth, owner_check

PRIMARY = """query SolslotLoginAddress {
  oAuthConsentedWallets { id name state vaultAddresses { index address puzzleHash } }
}"""

UNINDEXED = """query SolslotUnindexedAddress($id:ID!) {
  wallet(id:$id) {
    id state hasReceiveAddress address { address type puzzleHash }
  }
}"""

SINGLE_RECEIVER = """query SolslotSingleReceiver($id:ID!) {
  wallet(id:$id) {
    id state hasReceiveAddress
    addresses(first:2) { totalCount edges { node { address type puzzleHash } } }
  }
}"""


class ReadStage(Enum):
    GRANTS = "consented_list"
    EMPTY = "missing_derivations"
    CONFIRM = "sole_receiver"
    AMBIGUOUS = "ambiguous_receiver"
    NO_RECEIVE = "receive_not_ready"
    UNINDEXED = "unindexed_address"
    RECEIVER = "receive_type"
    BINDING = "address_binding"
    VAULT = "derived_address"
    MAINNET = "address_format"


@contextmanager
def checking(stage: ReadStage):
    """Fixed service health labels only. No exception, address or URL is logged."""
    try:
        yield
    except oauth.RESPONSE_FAILURES as exc:
        if os.environ.get("INVOCATION_ID"):
            try:
                import syslog

                kind = "invalid" if isinstance(exc, oauth.Unavailable) else "unexpected"
                if isinstance(exc, (KeyError, TypeError, IndexError)):
                    kind = "shape"
                elif isinstance(exc, TimeoutError):
                    kind = "timeout"
                elif isinstance(exc, httpx.HTTPError):
                    kind = "upstream"
                syslog.syslog(
                    syslog.LOG_WARNING, f"solslot-login-read {stage.value} {kind}"
                )
            except (ImportError, OSError):
                pass
        raise


def receiving_address(rows):
    # A read-only display can use the first address actually derived by the
    # vault. Never infer an address or use this choice to authorize a purchase.
    if not isinstance(rows, list) or not rows:
        raise oauth.Unavailable
    indexes = set()
    for row in rows:
        index = row["index"]
        if type(index) is not int or index < 0 or index in indexes:
            raise oauth.Unavailable
        indexes.add(index)
    return min(rows, key=lambda r: r["index"])


def verified_mainnet(row):
    # Bind the displayed address to the provider's exact puzzle hash. This
    # display is never a destination commitment or authorization to spend.
    with checking(ReadStage.MAINNET):
        address = row["address"]
        value = row["puzzleHash"]
        if not re.fullmatch(r"xch1[023456789acdefghjklmnpqrstuvwxyz]{58}", address):
            raise oauth.Unavailable
        if not re.fullmatch(r"(?:0x)?[a-fA-F0-9]{64}", value):
            raise oauth.Unavailable
    with checking(ReadStage.BINDING):
        puzzle = bytes32.fromhex(value.removeprefix("0x"))
        if puzzle == bytes32.zeros or encode_puzzle_hash(puzzle, "xch") != address:
            raise oauth.Unavailable
    return {"address": address}


async def unindexed_receiver(token, wallet):
    # Some ready Chia wallets have one receiving puzzle but no entries in
    # vaultAddresses. Only a compatible, provider-assigned receiver for this
    # same consented wallet can be shown in the read-only session.
    with checking(ReadStage.EMPTY):
        detail = (await oauth.graphql(token, UNINDEXED, {"id": wallet}))["wallet"]
    if not detail or detail["id"] != wallet or detail["state"] != "READY":
        raise oauth.GrantLost
    with checking(ReadStage.NO_RECEIVE):
        if detail["hasReceiveAddress"] is not True:
            raise oauth.Unavailable
    # Sign-in proves no custody rights. Do not request signer or custody
    # configuration. A wallet with no indexed addresses can still expose its
    # own receive puzzle. Only the provider-selected, matching wallet is used.
    with checking(ReadStage.UNINDEXED):
        row = detail["address"]
        if row is not None and not isinstance(row, dict):
            raise oauth.Unavailable
    if row is None or row.get("type") == "UNKNOWN":
        # When the provider cannot disambiguate the puzzle type, require a
        # single corroborating address for this wallet. Never guess between two.
        with checking(ReadStage.CONFIRM):
            verify = (await oauth.graphql(token, SINGLE_RECEIVER, {"id": wallet}))[
                "wallet"
            ]
        if not verify or verify["id"] != wallet or verify["state"] != "READY":
            raise oauth.GrantLost
        with checking(ReadStage.AMBIGUOUS):
            known = verify["addresses"]
            if (
                verify["hasReceiveAddress"] is not True
                or type(known["totalCount"]) is not int
                or known["totalCount"] != 1
                or len(known["edges"]) != 1
            ):
                raise oauth.Unavailable
            only = known["edges"][0]["node"]
            if row is not None and only != row:
                raise oauth.Unavailable
            row = only
    with checking(ReadStage.RECEIVER):
        if row["type"] not in {
            "P2_SINGLETON",
            "P2_CONDITIONS_OR_SINGLETON",
            "P2_DELEGATED",
            "P2_DELEGATED_OR_HIDDEN",
            "UNKNOWN",
        }:
            raise oauth.Unavailable
    return row


class Login:
    async def ready(self, intent):
        return intent == "login"

    async def read_grants(self, session):
        if session.scopes != oauth.SCOPES["login"]:
            raise oauth.GrantLost
        # Fetch consent and address rows together. Do not enumerate viewer.wallets
        # or depend on account-wide access to the wallet(id:) resolver.
        with checking(ReadStage.GRANTS):
            data = await oauth.graphql(session.token, PRIMARY, {})
            wallets = oauth.ready_wallets(data)
            return wallets, {
                row["id"]: row
                for row in data["oAuthConsentedWallets"]
                if row["id"] in wallets
            }

    async def account(self, session, wallet, rows):
        if (
            session.scopes != oauth.SCOPES["login"]
            or wallet not in session.granted
            or session.granted != rows.keys()
        ):
            raise oauth.GrantLost
        item = rows[wallet]
        if item["id"] != wallet or item["state"] != "READY":
            raise oauth.GrantLost
        if item["vaultAddresses"] == []:
            receiver = await unindexed_receiver(session.token, wallet)
        else:
            with checking(ReadStage.VAULT):
                receiver = receiving_address(item["vaultAddresses"])
        return verified_mainnet(receiver)


def application():
    app = FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False
    )
    if os.environ.get("SOLSLOT_CNI_LOGIN_GENERATION") != oauth.GENERATION:
        return app
    app.state.intent = "login"
    app.state.consent_check = compatibility
    app.state.owner_check = owner_check
    app.state.runtime = Login()
    starts = deque()

    def gate(request: Request):
        # An explicit allowlist also prevents accidental route expansion.
        path = request.url.path
        verb = request.method
        if (path, verb) not in allowed:
            return False
        if owner_check.allow(request):
            request.state.compatibility = owner_check
            if verb == "GET" or path == oauth.PREFIX + "/select":
                return True
        elif compatibility.allow(request):
            request.state.compatibility = compatibility
            if verb == "GET":
                return True
        if path == oauth.PREFIX + "/start":
            now = monotonic()
            while starts and starts[0] <= now - 60:
                starts.popleft()
            if len(starts) >= 60:
                raise HTTPException(429, headers=oauth.HEADERS)
            starts.append(now)
        elif request.scope["query_string"]:
            return False
        return True

    allowed = {
        (oauth.PREFIX + "/" + part, method)
        for method, parts in (
            ("GET", ("session", "callback", "availability")),
            ("POST", ("start", "select", "disconnect")),
        )
        for part in parts
    }
    app.state.gate = gate
    app.add_middleware(oauth.CallbackPrivacy)
    app.include_router(oauth.router)

    @app.get(oauth.PREFIX + "/availability", dependencies=[Depends(oauth.client)])
    async def available():
        return JSONResponse(
            {"network": "mainnet", "login": True, "open": False}, headers=oauth.HEADERS
        )

    return app
