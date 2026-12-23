"""One-time Mainnet consent check. Contains no offer mutation, signer, relayer or chain client."""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass
from html import escape

from chia.types.blockchain_format.program import Program
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_LAUNCHER_HASH,
    SINGLETON_MOD_HASH,
)
from chia_puzzles_py.programs import DELEGATED_PUZZLE_FEEDER, SINGLETON_MEMBER
from chia_rs.sized_bytes import bytes32
from starlette.responses import HTMLResponse, RedirectResponse

from . import oauth

PATH = oauth.PREFIX + "/session?view=compatibility"
COOKIE = oauth.CHECK_RESULT
PERMISSIONS = ("wallet.read", "offer.read", "offer.create")
# Query page metadata only. Never enumerate a person's offers.
GRANTED = """query SolslotCheckSelection { oAuthConsentedWallets { id state } }"""
READ = """query SolslotCheckOfferAccess($id:ID!){
 wallet(id:$id){ id state offers(first:1){pageInfo{hasNextPage}} }
}"""
LAUNCHER = """query SolslotCheckLauncher($id:ID!){
 wallet(id:$id){id state custodyConfig{vaultCustodyConfig{vaultLauncherId}}
 vaultAddresses{index address puzzleHash}}
}"""


def document(request):
    return request.headers.getlist("sec-fetch-mode") == [
        "navigate"
    ] and request.headers.getlist("sec-fetch-dest") == ["document"]


def allow(request):
    """Only these two explicit navigations can reach the diagnostic."""
    if not document(request):
        return False
    return (
        request.method == "GET"
        and request.url.path == oauth.PREFIX + "/session"
        and request.scope["query_string"] == b"view=compatibility"
    ) or (
        request.method == "POST"
        and request.url.path == oauth.PREFIX + "/start"
        and request.scope["query_string"] == b"intent=compatibility"
        and request.headers.getlist("sec-fetch-site") == ["same-origin"]
        and request.headers.getlist("sec-fetch-user") == ["?1"]
        and request.headers.getlist("origin") == [oauth.ORIGIN]
        and request.headers.getlist("content-type")
        == ["application/x-www-form-urlencoded"]
    )


def primary(launcher):
    if not isinstance(launcher, str) or not re.fullmatch(
        r"(?:0x)?[a-fA-F0-9]{64}", launcher
    ):
        raise ValueError
    lid = bytes32.fromhex(launcher.removeprefix("0x"))
    if lid == bytes32.zeros:
        raise ValueError
    struct = Program.to((SINGLETON_MOD_HASH, (lid, SINGLETON_LAUNCHER_HASH)))
    member = Program.from_bytes(SINGLETON_MEMBER).curry(struct)
    feeder = Program.from_bytes(DELEGATED_PUZZLE_FEEDER).curry(member)
    return Program.to([2, 5, 7]).curry(0, feeder).get_tree_hash()


def checked(row, wid):
    if row["id"] != wid or row["state"] != "READY":
        raise oauth.GrantLost
    return row


async def inspect(token):
    from .login import receiving_address, unindexed_receiver, verified_mainnet

    async def selection():
        rows = (await oauth.graphql(token, GRANTED, {}))["oAuthConsentedWallets"]
        if not isinstance(rows, list) or len(rows) != 1:
            return None
        (row,) = rows
        if row["state"] != "READY" or not re.fullmatch(
            r"Wallet_[A-Za-z0-9_-]{1,128}", row["id"]
        ):
            return None
        return row["id"]

    wid = await selection()
    if wid is None:
        return "choose"
    params = {"id": wid}
    try:
        row = checked((await oauth.graphql(token, READ, params))["wallet"], wid)
        if type(row["offers"]["pageInfo"]["hasNextPage"]) is not bool:
            return "read"
    except oauth.RESPONSE_FAILURES:
        return "read"
    try:
        row = checked((await oauth.graphql(token, LAUNCHER, params))["wallet"], wid)
        config = row["custodyConfig"]["vaultCustodyConfig"]
    except oauth.RESPONSE_FAILURES:
        return "details"
    if await selection() != wid:
        raise oauth.GrantLost
    if config is None:
        return "standard"
    if not config["vaultLauncherId"]:
        return "pending"
    ph = primary(config["vaultLauncherId"])
    items = row["vaultAddresses"]
    if items == []:
        receiver = await unindexed_receiver(token, wid)
    else:
        receiver = receiving_address(items)
        if receiver["index"] != 0:
            return "primary"
    verified_mainnet(receiver)
    if receiver["puzzleHash"].removeprefix("0x").lower() != ph.hex():
        return "primary"
    if await selection() != wid:
        raise oauth.GrantLost
    return "matched"


# Fixed outcomes only. Never store a token, address, wallet id or provider error in the receipt.
RESULTS = {
    "matched": (
        "Vault address matched",
        "Chia granted the requested permissions. The primary Mainnet address matches the vault launcher, and the offer list is readable. Signing and eligibility still need separate checks.",
    ),
    "standard": (
        "A Cloud vault is needed",
        "Offer access worked. Chia did not report a vault for this wallet. Select an existing Cloud vault to check its primary address.",
    ),
    "pending": (
        "Vault setup is incomplete",
        "Offer access worked. Chia has not supplied the vault launcher yet. Finish setup in Chia and try again.",
    ),
    "details": (
        "Vault details unavailable",
        "Offer access worked. Chia did not return the vault information needed to check its primary address.",
    ),
    "primary": (
        "Vault address could not be matched",
        "Offer access worked. The selected wallet did not provide a matching primary vault address.",
    ),
    "choose": (
        "Choose one ready vault",
        "Select exactly one vault in Chia so Solslot can check the correct account.",
    ),
    "read": (
        "Offer access unconfirmed",
        "Chia did not confirm access to the offer list. Check your permissions in Chia.",
    ),
    "denied": ("Check cancelled", "No further action is needed."),
    "unavailable": (
        "Check incomplete",
        "The grant or wallet could not be verified. Please try again.",
    ),
    "busy": (
        "Sign-in already active",
        "Return to Solslot and disconnect your current session before checking another grant.",
    ),
}


@dataclass(frozen=True)
class Result:
    outcome: str
    revoked: bool | None
    expires: float


def finish(db, outcome, revoked=None):
    response = RedirectResponse(PATH, status_code=303, headers=oauth.HEADERS)
    if len(db.check_results) >= 256:
        db.check_results.pop(next(iter(db.check_results)))
    receipt = Result(outcome, revoked, time.monotonic() + 180)
    key = oauth.remember(response, COOKIE, db.check_results, receipt)
    asyncio.get_running_loop().call_later(180, db.check_results.pop, key, None)
    return response


async def complete(db, key, flow, code):
    """A diagnostic token never enters the normal login or SOLS session store."""
    token = None
    revoked = None
    outcome = "unavailable"
    try:
        async with asyncio.timeout(18):
            async with oauth.transport() as http:
                reply = await http.post(
                    oauth.ISSUER + "/oauth2/token",
                    data={
                        "grant_type": "authorization_code",
                        "client_id": flow.client,
                        "redirect_uri": oauth.CALLBACK,
                        "code": code,
                        "code_verifier": flow.verifier,
                    },
                )
                reply.raise_for_status()
                data = reply.json()
            raw = data["access_token"]
            if type(raw) is not str or not re.fullmatch(r"[!-~]{1,8192}", raw):
                raise ValueError
            token = raw
            ttl = data.get("expires_in", oauth.SESSION_TTL)
            if (
                flow.scopes != PERMISSIONS
                or data["token_type"].lower() != "bearer"
                or sorted(data["scope"].split()) != sorted(PERMISSIONS)
                or "error" in data
                or data.get("refresh_token")
                or type(ttl) is not int
                or ttl <= 0
                or key not in db.exchanges
                or time.monotonic() >= flow.expires
            ):
                raise ValueError
            deadline = min(flow.expires, time.monotonic() + ttl)
            outcome = await inspect(token)
            if time.monotonic() >= deadline or key not in db.exchanges:
                outcome = "unavailable"
    except (oauth.GrantLost, *oauth.RESPONSE_FAILURES):
        outcome = "unavailable"
    finally:
        if token:
            revoked = False
            try:
                async with asyncio.timeout(4), oauth.transport() as http:
                    r = await http.post(
                        oauth.ISSUER + "/oauth2/revoke",
                        data={"client_id": flow.client, "token": token},
                    )
                    revoked = r.is_success
            except (TimeoutError, oauth.httpx.HTTPError):
                pass
    return finish(db, outcome, revoked)


def page(request, db):
    receipt = db.check_results.get(oauth.cookie_key(request, COOKIE))
    active = oauth.cookie_key(request, oauth.SESSION) in db.sessions
    if active:
        receipt = Result("busy", None, time.monotonic() + 1)
    heading = "Check your Cloud Wallet"
    body = "Choose one Chia vault. Solslot will compare its receiving address with its vault ID and check access to the offer list without reading individual offers."
    status = ""
    if receipt and receipt.expires > time.monotonic():
        heading, body = RESULTS[receipt.outcome]
        if receipt.revoked is not None:
            status = (
                "<p class='note'>"
                + (
                    "Temporary access ended."
                    if receipt.revoked
                    else "Solslot discarded the token. Chia did not confirm revocation. Review your connected apps in Chia."
                )
                + "</p>"
            )
    form = (
        ""
        if active
        else f"""
    <form method="post" action="{oauth.PREFIX}/start?intent=compatibility">
    <p><b>Permissions requested</b><br>View the wallet, read offers and create offers.</p>
    <p>This check creates no offer or credential. It cannot sign, move assets or submit an order. Solslot requests revocation after the check.</p>
    <button type="submit" name="review" value="permissions">Review permissions in Chia <span aria-hidden="true">↗</span></button></form>"""
    )
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="same-origin"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{escape(heading)} · Solslot</title><style>
    *{{box-sizing:border-box}}body{{margin:0;background:#f4f6ef;color:#103f33;font:16px/1.55 system-ui,sans-serif}}
    main{{max-width:36rem;margin:6vh auto;padding:1.25rem}}header{{display:flex;align-items:center;justify-content:space-between;margin:0 0 1.5rem}}
    header strong{{font:600 1.72rem Georgia,serif;letter-spacing:-.045em}}small{{font-size:.78rem;background:#dcece1;border-radius:2rem;padding:5px 12px}}
    section{{background:white;padding:clamp(20px,5vw,36px);border:1px solid #cbddd1;border-radius:22px;box-shadow:0 10px 24px #20523f09}}
    h1{{font:normal clamp(1.8rem,6vw,2.35rem)/1.12 Georgia,serif;letter-spacing:-.035em;margin:0}}p{{color:#375f54;margin:14px 0}}
    form{{margin-top:1.3rem;padding-top:.5rem;border-top:1px solid #d7e6dd}}button{{width:100%;border:0;padding:14px 16px;border-radius:12px;background:#145743;color:white;font:600 1rem/1.4 system-ui;cursor:pointer}}
    button:hover{{background:#093829}}.note{{font-weight:600}}a{{color:#155444;display:inline-block;margin:16px 0 0;padding:6px 0;text-underline-offset:4px}}
    :focus-visible{{outline:3px solid #bb671a;outline-offset:3px}}</style></head>
    <body><main><header><strong>Solslot</strong><small>Chia Mainnet</small></header><section><h1>{escape(heading)}</h1><p>{escape(body)}</p>{status}{form}
    <a href="/beta/buy-sols#chia-login">Return to Solslot</a></section></main></body></html>"""
    return HTMLResponse(
        html,
        headers={
            **oauth.HEADERS,
            "X-Frame-Options": "DENY",
            "X-Robots-Tag": "noindex, nofollow",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://api.vault.chia.net https://vault.chia.net",
        },
    )
