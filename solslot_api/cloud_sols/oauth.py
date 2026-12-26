"""Single-worker mainnet OAuth for one CNI vault. Separate read-only and offer grants.
The edge must suppress callback queries and enforce the release boundary.
No grants persist across restarts. No recovery, transfer or offline permissions.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.datastructures import QueryParams

ORIGIN = "https://solslot.com"
PREFIX = "/protocol-api/mainnet/customer/chia-cloud"
CALLBACK = ORIGIN + PREFIX + "/callback"
PROVIDER = "https://api.vault.chia.net"
ISSUER = PROVIDER + "/api/auth"
CLIENT = "hpf3m5ie15s0h02yut9540aj"
GENERATION = "0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63"
SCOPES = {
    "login": ("wallet.read",),
    "sols": ("wallet.read", "offer.read", "offer.create"),
}
FLOW = "__Host-solslot-cni-sols-flow"
SESSION = "__Host-solslot-cni-sols-session"
CHECK_RESULT = "__Host-solslot-compatibility"
OWNER_RESULT = "__Host-solslot-vault-check"
HEADERS = {
    "Cache-Control": "private, no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Vary": "Cookie",
}
FLOW_TTL, SESSION_TTL = 300, 900
MAX_FLOWS, MAX_SESSIONS = 128, 64

LIST = """query SolslotVaults {
  oAuthConsentedWallets { id name state }
}"""


@dataclass(frozen=True, repr=False)
class Flow:
    state: str
    verifier: str
    expires: float
    client: str
    scopes: tuple[str, ...]
    compatibility: bool = False
    owner: bool = False
    owner_reference: str | None = None


@dataclass(repr=False)
class Session:
    token: str
    expires: float
    client: str
    granted: frozenset[str]
    selected: str | None = None
    scopes: tuple[str, ...] = ("wallet.read",)
    participation: object | None = None
    previews: dict = field(default_factory=dict)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class CallbackPrivacy:
    """Keep callback parameters off ASGI request URLs, including Uvicorn access logs."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].rstrip("/").endswith(
            PREFIX + "/callback"
        ):
            query = scope.get("query_string", b"")
            scope["query_string"] = b""
            scope = {**scope, "chia.callback_params": QueryParams(query)}
        await self.app(scope, receive, send)


class Store:
    def __init__(self):
        self.flows: dict[bytes, Flow] = {}
        self.sessions: dict[bytes, Session] = {}
        self.exchanges: set[bytes] = set()
        self.check_results: dict = {}
        self.owner_checks: dict = {}
        self.owner_invites: dict = {}

    def cancel(self, key: bytes) -> None:
        self.flows.pop(key, None)
        self.exchanges.discard(key)


def store(request: Request) -> Store:
    if not hasattr(request.app.state, "chia_cloud"):
        request.app.state.chia_cloud = Store()
    return request.app.state.chia_cloud


def client(request: Request) -> str:
    gate = request.app.state.gate
    if (
        request.headers.getlist("host") != ["solslot.com"]
        or request.url.scheme != "https"
        or gate(request) is not True
    ):
        raise HTTPException(404, headers=HEADERS)
    if getattr(request.state, "compatibility", None) is not None:
        # Set only by the Mainnet login gate for a strict document request.
        return CLIENT
    if request.method == "POST":
        if (
            request.headers.getlist("origin") != [ORIGIN]
            or request.headers.get("sec-fetch-site", "same-origin") != "same-origin"
            or request.headers.get("content-type", "").split(";")[0]
            != "application/json"
        ):
            raise HTTPException(403, headers=HEADERS)
    elif not request.url.path.endswith("/callback") and (
        request.headers.get("sec-fetch-site", "same-origin") != "same-origin"
        or request.headers.get("origin", ORIGIN) != ORIGIN
    ):
        raise HTTPException(403, headers=HEADERS)
    return CLIENT


router = APIRouter(
    prefix=PREFIX, tags=["mainnet-chia-cloud"], dependencies=[Depends(client)]
)


def digest(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


def cookie_key(request: Request, name: str) -> bytes:
    values = [
        part.strip().partition("=")[2]
        for header in request.headers.getlist("cookie")
        for part in header.split(";")
        if part.strip().partition("=")[0] == name
    ]
    return (
        digest(values[0])
        if len(values) == 1 and re.fullmatch(r"[\w-]{43}", values[0])
        else b""
    )


def remember(response: Response, name, records, item):
    value = secrets.token_urlsafe(32)
    key = digest(value)
    ttl = max(0, item.expires - time.monotonic())
    records[key] = item
    if name == FLOW:
        asyncio.get_running_loop().call_later(ttl, records.pop, key, None)
    response.set_cookie(
        name,
        value,
        max_age=int(ttl),
        secure=True,
        httponly=True,
        samesite="lax" if name in {FLOW, CHECK_RESULT, OWNER_RESULT} else "strict",
        path="/",
    )
    return key


def clear(response, name):
    response.delete_cookie(
        name,
        secure=True,
        httponly=True,
        path="/",
        samesite="lax" if name in {FLOW, CHECK_RESULT, OWNER_RESULT} else "strict",
    )


class GrantLost(Exception):
    """The user must choose a valid vault again."""


class Unavailable(Exception):
    """Malformed or temporarily unavailable upstream response."""


def transport():
    # No redirects, browser cookies, shared cookie jar or caller-selected hosts.
    return httpx.AsyncClient(follow_redirects=False, timeout=6, trust_env=False)


async def graphql(token, query, variables):
    async with transport() as http:
        result = await http.post(
            PROVIDER + "/graphql",
            headers={"Authorization": "Bearer " + token},
            json={"query": query, "variables": variables},
        )
    if result.status_code in (401, 403):
        raise GrantLost
    result.raise_for_status()
    reply = result.json()
    if reply.get("errors"):
        if any(
            e.get("extensions", {}).get("code") in {"UNAUTHORIZED", "UNAUTHENTICATED"}
            for e in reply["errors"]
        ):
            raise GrantLost
        raise Unavailable
    data = reply["data"]
    if not isinstance(data, dict):
        raise GrantLost
    return data


async def grants(token):
    # OAuth grants can cover a subset of vaults. viewer.wallets is account-wide.
    return ready_wallets(await graphql(token, LIST, {}))


def ready_wallets(data):
    nodes = data["oAuthConsentedWallets"]
    if not isinstance(nodes, list) or len(nodes) > 500:
        raise Unavailable
    wallets = {}
    seen = set()
    for node in nodes:
        key = node["id"]
        if not re.fullmatch(r"Wallet_[A-Za-z0-9_-]{1,128}", key) or key in seen:
            raise Unavailable
        seen.add(key)
        if node["state"] == "READY":
            if node["name"] is not None and not isinstance(node["name"], str):
                raise Unavailable
            wallets[key] = (node["name"] or "Chia vault")[:100]
    if not wallets:
        raise GrantLost
    return wallets


async def revoke(client_id, token):
    try:
        async with asyncio.timeout(4), transport() as http:
            r = await http.post(
                PROVIDER + "/revoke", data={"client_id": client_id, "token": token}
            )
            return r.is_success
    except (TimeoutError, httpx.HTTPError):
        return False


def redirect(outcome):
    # Never send codes, upstream error descriptions or wallet details to the SPA.
    return RedirectResponse(
        "/beta/buy-sols#chia-" + outcome, status_code=303, headers=HEADERS
    )


@router.post("/start")
async def start(request: Request, client_id: str = Depends(client)):
    db = store(request)
    previous = cookie_key(request, FLOW)
    owner_check = getattr(request.app.state, "owner_check", None)
    if (
        owner_check is not None
        and getattr(request.state, "compatibility", None) is owner_check
    ):
        pending = db.flows.get(previous)
        if (
            pending and pending.owner and pending.expires > time.monotonic()
        ) or previous in db.exchanges:
            raise HTTPException(409, headers=HEADERS)
        receipt = db.owner_checks.get(cookie_key(request, OWNER_RESULT))
        if (
            isinstance(receipt, owner_check.CheckResult)
            and receipt.expires > time.monotonic()
        ):
            return owner_check.redirect()
    db.cancel(previous)
    if (
        len(db.flows) + len(db.exchanges) >= MAX_FLOWS
        or len(db.sessions) >= MAX_SESSIONS
    ):
        raise HTTPException(429, headers=HEADERS)
    check = getattr(request.state, "compatibility", None)
    owner = check is not None and check is getattr(
        request.app.state, "owner_check", None
    )
    if owner and check.active(request, db):
        raise HTTPException(409, headers=HEADERS)
    review = await request.body() if check else b""
    inspection = owner and review == b"review=inspection"
    for_offer = owner and review == b"review=offer"
    hosted = owner and review == b"review=hosted"
    if (
        check
        and not hosted
        and not for_offer
        and not inspection
        and review != (b"review=owner" if owner else b"review=permissions")
    ):
        raise HTTPException(400, headers=HEADERS)
    if cookie_key(request, SESSION) in db.sessions:
        if check:
            return check.finish(db, "busy")
        raise HTTPException(409, headers=HEADERS)
    if len(request.query_params.multi_items()) != 1:
        raise HTTPException(400, headers=HEADERS)
    intent = request.query_params.get("intent")
    if check:
        if (
            intent != ("owner" if owner else "compatibility")
            or request.app.state.intent != "login"
        ):
            raise HTTPException(400, headers=HEADERS)
        intent = "login"
    if intent not in SCOPES or intent != getattr(request.app.state, "intent", "sols"):
        raise HTTPException(400, headers=HEADERS)
    if not await request.app.state.runtime.ready(intent):
        raise HTTPException(503, detail="Service unavailable", headers=HEADERS)
    scopes = check.PERMISSIONS if check else SCOPES[intent]
    reference = None
    if inspection:
        reference, scopes = check.claim_inspection(request, db)
    elif hosted or for_offer:
        # Synchronous consumption before redirect. Caller input cannot select a reference.
        reference = check.claim_invite(request, db, for_offer=for_offer)
        scopes = check.control.SCOPES if for_offer else check.HOSTED
    flow = Flow(
        secrets.token_urlsafe(32),
        secrets.token_urlsafe(48),
        time.monotonic() + FLOW_TTL,
        client_id,
        scopes,
        compatibility=bool(check) and not owner,
        owner=owner,
        owner_reference=reference,
    )
    destination = (
        ISSUER
        + "/oauth2/authorize?"
        + urlencode(
            {
                "client_id": client_id,
                "response_type": "code",
                "redirect_uri": CALLBACK,
                "scope": " ".join(scopes),
                "state": flow.state,
                "code_challenge_method": "S256",
                "code_challenge": base64.urlsafe_b64encode(digest(flow.verifier))
                .rstrip(b"=")
                .decode(),
            }
        )
    )
    response = (
        RedirectResponse(destination, status_code=303, headers=HEADERS)
        if check
        else JSONResponse({"authorize": destination}, headers=HEADERS)
    )
    remember(response, FLOW, db.flows, flow)
    return response


RESPONSE_FAILURES = (
    TimeoutError,
    httpx.HTTPError,
    TypeError,
    ValueError,
    KeyError,
    IndexError,
    OverflowError,
    AttributeError,
    Unavailable,
)


@router.get("/callback")
async def callback(request: Request, client_id: str = Depends(client)):
    db = store(request)
    key = cookie_key(request, FLOW)
    flow = db.flows.get(key)
    params = request.scope.pop("chia.callback_params", QueryParams())
    if (
        not flow
        or flow.client != client_id
        or flow.expires <= time.monotonic()
        or len(params.getlist("state")) != 1
        or not secrets.compare_digest(params["state"].encode(), flow.state.encode())
    ):
        return redirect("invalid")
    # Atomic consumption happens before the first await, including on denial.
    db.flows.pop(key)
    if cookie_key(request, SESSION) in db.sessions:
        return redirect("invalid")
    check = (
        getattr(request.app.state, "consent_check", None)
        if flow.compatibility
        else None
    )
    if flow.owner:
        check = getattr(request.app.state, "owner_check", None)
    if (flow.compatibility or flow.owner) and not check:
        return redirect("invalid")
    if params.getlist("iss") != [ISSUER] or "error" in params:
        denied = params.getlist("iss") == [ISSUER] and params.getlist("error") == [
            "access_denied"
        ]
        response = (
            check.finish(db, "denied" if denied else "unavailable")
            if check
            else redirect("cancelled" if denied else "invalid")
        )
    elif len(params.getlist("code")) != 1 or not re.fullmatch(
        r"[!-~]{1,2048}", params["code"]
    ):
        response = check.finish(db, "unavailable") if check else redirect("invalid")
    else:
        db.exchanges.add(key)
        try:
            handler = check.complete if check else exchange
            response = await handler(db, key, flow, params["code"])
        finally:
            db.exchanges.discard(key)
    clear(response, FLOW)
    return response


async def exchange(db, key, flow, code):
    token = None
    try:
        async with asyncio.timeout(18):
            async with transport() as http:
                result = await http.post(
                    PROVIDER + "/token",
                    data={
                        "grant_type": "authorization_code",
                        "client_id": flow.client,
                        "redirect_uri": CALLBACK,
                        "code": code,
                        "code_verifier": flow.verifier,
                    },
                )
            result.raise_for_status()
            reply = result.json()
            raw = reply["access_token"]
            if not isinstance(raw, str) or not re.fullmatch(r"[!-~]{1,8192}", raw):
                raise GrantLost
            token = raw
            ttl = reply.get("expires_in", SESSION_TTL)
            if (
                reply["token_type"].lower() != "bearer"
                or type(ttl) is not int
                or ttl <= 0
                or sorted(reply.get("scope", " ".join(flow.scopes)).split())
                != sorted(flow.scopes)
                or reply.get("refresh_token")
                or "error" in reply
            ):
                raise GrantLost
            expires = time.monotonic() + min(ttl, SESSION_TTL)
            wallets = await grants(token)
            if key not in db.exchanges:
                raise GrantLost
            if expires <= time.monotonic() + 1 or len(db.sessions) >= MAX_SESSIONS:
                raise Unavailable
            session = Session(
                token,
                expires,
                flow.client,
                frozenset(wallets),
                next(iter(wallets)) if len(wallets) == 1 else None,
                scopes=flow.scopes,
            )
            response = redirect("connected")
            session_key = remember(response, SESSION, db.sessions, session)

            async def expire():
                if db.sessions.pop(session_key, None) is not None:
                    await revoke(flow.client, session.token)

            asyncio.get_running_loop().call_later(
                expires - time.monotonic(), lambda: asyncio.create_task(expire())
            )
            return response
    except GrantLost:
        outcome = "no-grant"
    except RESPONSE_FAILURES:
        outcome = "unavailable"
    if token:
        await revoke(flow.client, token)
    return redirect(outcome)


@router.get("/session")
async def status(request: Request, client_id: str = Depends(client)):
    check = getattr(request.state, "compatibility", None)
    if check:
        return check.page(request, store(request))
    return await read_session(request, client_id, None)


@router.post("/select")
async def select(request: Request, client_id: str = Depends(client)):
    check = getattr(request.state, "compatibility", None)
    if check is not None and check is getattr(request.app.state, "owner_check", None):
        return await check.verify(request, store(request))
    try:
        body = await request.json()
        wallet = body["wallet"]
        if (
            set(body) != {"wallet"}
            or not isinstance(wallet, str)
            or not re.fullmatch(r"Wallet_[A-Za-z0-9_-]{1,128}", wallet)
        ):
            raise ValueError
    except (TypeError, ValueError, KeyError):
        raise HTTPException(400, headers=HEADERS) from None
    return await read_session(request, client_id, wallet)


async def read_session(request, client_id, chosen):
    db = store(request)
    key = cookie_key(request, SESSION)
    session = db.sessions.get(key)
    if (
        not session
        or session.client != client_id
        or session.expires <= time.monotonic()
    ):
        data = {"connected": False}
        response = JSONResponse(
            data, status_code=401 if chosen else 200, headers=HEADERS
        )
        if key:
            clear(response, SESSION)
        return response
    try:
        async with asyncio.timeout(18), session.lock:
            if (
                db.sessions.get(key) is not session
                or session.expires <= time.monotonic()
            ):
                raise GrantLost
            runtime = request.app.state.runtime
            login = session.scopes == SCOPES["login"]
            if login:
                wallets, rows = await runtime.read_grants(session)
            else:
                wallets = await grants(session.token)
            # Bind this non-refreshable token to exactly the initially consented ready wallets.
            if session.granted != wallets.keys():
                raise GrantLost
            if session.participation and session.participation.until <= int(
                time.time()
            ):
                session.participation = None
            selected = chosen or session.selected
            if selected and selected not in wallets:
                raise GrantLost
            if (
                chosen
                and chosen != session.selected
                and session.participation is not None
            ):
                raise HTTPException(409, headers=HEADERS)
            account = None
            if selected:
                if login:
                    account = await runtime.account(session, selected, rows)
                else:
                    account = await runtime.account(session, selected)
            if (
                db.sessions.get(key) is not session
                or session.expires <= time.monotonic() + 1
            ):
                raise GrantLost
            if selected != session.selected:
                session.previews.clear()
            session.selected = selected
            return JSONResponse(
                {
                    "connected": True,
                    "network": "mainnet",
                    "expiresIn": int(session.expires - time.monotonic()),
                    "wallets": [
                        {"id": wid, "name": name} for wid, name in wallets.items()
                    ],
                    "selected": selected,
                    "account": account,
                    "pending": bool(session.participation),
                    "intent": "login" if session.scopes == SCOPES["login"] else "sols",
                },
                headers=HEADERS,
            )
    except GrantLost:
        if db.sessions.pop(key, None):
            await revoke(client_id, session.token)
        response = JSONResponse({"connected": False}, status_code=401, headers=HEADERS)
        clear(response, SESSION)
        return response
    except RESPONSE_FAILURES:
        if session.scopes == SCOPES["login"] and chosen is None:
            # A failed initial read leaves the user at Sign in. Do not leave
            # a hidden live session blocking that button with HTTP 409.
            if db.sessions.pop(key, None):
                await revoke(session.client, session.token)
            response = JSONResponse(
                {"connected": False}, status_code=503, headers=HEADERS
            )
            clear(response, SESSION)
            return response
        raise HTTPException(503, headers=HEADERS) from None


@router.post("/disconnect")
async def disconnect(request: Request, client_id: str = Depends(client)):
    db = store(request)
    db.cancel(cookie_key(request, FLOW))
    session = db.sessions.pop(cookie_key(request, SESSION), None)
    revoked = await revoke(client_id, session.token) if session else True
    response = JSONResponse({"connected": False, "revoked": revoked}, headers=HEADERS)
    clear(response, SESSION)
    clear(response, FLOW)
    return response
