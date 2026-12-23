"""Mainnet Chia Cloud Wallet login. No order, chain, signer or ledger dependencies."""

import os
import re
from collections import deque
from contextlib import contextmanager
from enum import Enum
from time import monotonic

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from . import oauth

PRIMARY = """query SolslotLoginAddress {
  oAuthConsentedWallets { id name state vaultAddresses { index address } }
}"""

STANDARD = """query SolslotStandardAddress($id:ID!) {
  wallet(id:$id) {
    id state hasReceiveAddress address { address }
    custodyConfig { standardCustodyConfig { id } vaultCustodyConfig { id } }
  }
}"""


class ReadStage(Enum):
    GRANTS = "consented_list"
    EMPTY = "missing_derivations"
    CUSTODY = "wallet_shape"
    NO_RECEIVE = "receive_not_ready"
    STANDARD = "standard_address"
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
    return min(rows, key=lambda r: r["index"])["address"]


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
            # A standard wallet has no vault derivations. A generic puzzle
            # hash must never be presented as a vault's receive address.
            with checking(ReadStage.EMPTY):
                standard = (
                    await oauth.graphql(session.token, STANDARD, {"id": wallet})
                )["wallet"]
            if not standard or standard["id"] != wallet or standard["state"] != "READY":
                raise oauth.GrantLost
            with checking(ReadStage.NO_RECEIVE):
                if standard["hasReceiveAddress"] is not True:
                    raise oauth.Unavailable
            with checking(ReadStage.CUSTODY):
                custody = standard["custodyConfig"]
                if (
                    custody["vaultCustodyConfig"] is not None
                    or not custody["standardCustodyConfig"]
                ):
                    raise oauth.Unavailable
            with checking(ReadStage.STANDARD):
                address = standard["address"]["address"]
        else:
            with checking(ReadStage.VAULT):
                address = receiving_address(item["vaultAddresses"])
        with checking(ReadStage.MAINNET):
            if not re.fullmatch(r"xch1[023456789acdefghjklmnpqrstuvwxyz]{58}", address):
                raise oauth.Unavailable
        return {"address": address}


def application():
    app = FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False
    )
    if os.environ.get("SOLSLOT_CNI_LOGIN_GENERATION") != oauth.GENERATION:
        return app
    app.state.intent = "login"
    app.state.runtime = Login()
    starts = deque()

    def gate(request: Request):
        # An explicit allowlist also prevents accidental route expansion.
        path = request.url.path
        verb = request.method
        if (path, verb) not in allowed:
            return False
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
