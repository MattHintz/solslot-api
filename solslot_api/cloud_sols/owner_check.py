"""One-use Chia control checks. Operator-selected tests are distinct from login."""

from __future__ import annotations

import asyncio
import re
import secrets
import stat
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from pathlib import Path

from fastapi import HTTPException
from starlette.responses import HTMLResponse, RedirectResponse

from . import compatibility as compat
from . import oauth
from . import offer_compare as compare
from . import offer_control as control
from . import offer_denial as denial
from . import offer_inspection as inspection
from .network import Mainnet
from .vault import Vault, binary, require

PATH = oauth.PREFIX + "/session?view=owner"
COOKIE = oauth.OWNER_RESULT
PERMISSIONS = ("wallet.read",)
HOSTED = ("wallet.read", "transfer.create")
INVITE = "__Host-solslot-owner-invite"
SDK = Path(__file__).resolve().parent.parent / "verify_owner"
DOMAIN = "Solslot Mainnet | solslot.com | Check vault control only. "
READ = """query SolslotOwnerProof($id:ID!,$after:DateTime!){
 wallet(id:$id){id state transactions(first:1,types:[SIGN_MESSAGE],createdAfter:$after){
   edges{node{messageSignatureRequest{status wallet{id} messageProof}}}
 }}
}"""
# Only a privileged operator can select an individual diagnostic. Nothing
# provided in the form can set the reference, wallet, text or provider.
GATE = Path("/run/solslot-cloud-owner-20261225")
REQUEST = """mutation SolslotRequestOwnerProof($input:SignVaultMessageInput!){
 signVaultMessage(input:$input){signatureRequest{
   id status wallet{id} autoSubmit signMessageDetails{messages} messageProof
 }}
}"""
REVIEW = READ.replace("SolslotOwnerProof", "SolslotRequestedProof").replace(
    "status wallet{id}", "id status wallet{id} autoSubmit signMessageDetails{messages}"
)
WAITING = ("UNSIGNED", "AWAITING_REVIEW", "PROCESSING")
TTL = 600
VERIFY_LIMIT = asyncio.Semaphore(2)
CHAIN_LIMIT = asyncio.Semaphore(4)


def allow(request):
    if not compat.document(request):
        return False
    path = request.url.path
    query = request.scope["query_string"]
    if request.method == "GET":
        return path == oauth.PREFIX + "/session" and query == b"view=owner"
    return (
        request.method == "POST"
        and path in {oauth.PREFIX + "/start", oauth.PREFIX + "/select"}
        and query == b"intent=owner"
        and request.headers.getlist("sec-fetch-site") == ["same-origin"]
        and request.headers.getlist("sec-fetch-user") == ["?1"]
        and request.headers.getlist("origin") == [oauth.ORIGIN]
        and request.headers.getlist("content-type")
        == ["application/x-www-form-urlencoded"]
    )


@dataclass(frozen=True, repr=False)
class Grant:
    # Capture only the validated token response and server selection.
    # Registration, browser fields and offer scopes cannot fill in a missing grant.
    scopes: tuple[str, ...]
    vault: Vault
    expires: float
    binding: bytes


@dataclass(repr=False)
class Challenge:
    token: str
    vault: Vault
    after: str
    message: str
    expires: float
    checking: bool = False
    retry: float = 0.0
    pending: bool = False
    reference: str = field(default_factory=lambda: secrets.token_hex(16))
    attempted: bool = False
    request_id: str | None = None
    grant: Grant | None = None
    diagnostic: str = ""
    offer: control.TestState | None = None
    comparison: compare.Comparison | None = None
    denial: denial.Diagnostic | None = None


def message_block(item, margin=30):
    grant = item.grant
    if (
        type(grant) is not Grant
        or type(grant.scopes) is not tuple
        or grant.vault != item.vault
        or grant.expires != item.expires
        or not time.monotonic() + margin < grant.expires
        or not secrets.compare_digest(grant.binding, oauth.digest(item.token))
    ):
        return "changed"
    if "transfer.create" not in grant.scopes:
        return "transfer_required" if "wallet.read" in grant.scopes else "changed"
    if sorted(grant.scopes) != ["transfer.create", "wallet.read"]:
        return "changed"
    return None


def explicit_transfer_error(reply):
    # A field projection error or some text mentioning a scope is inconclusive.
    if not isinstance(reply, dict):
        return False
    data = reply.get("data")
    if data is not None and (
        not isinstance(data, dict) or data.get("signVaultMessage") is not None
    ):
        return False
    errors = reply.get("errors")
    if type(errors) is not list or len(errors) != 1:
        return False
    error = errors[0]
    if not isinstance(error, dict) or error.get("path") != ["signVaultMessage"]:
        return False
    details = error.get("extensions")
    if not isinstance(details, dict) or details.get("code") not in (
        "UNAUTHORIZED",
        "FORBIDDEN",
        "MISSING_SCOPE",
        "INSUFFICIENT_SCOPE",
        "PERMISSION_DENIED",
    ):
        return False
    for key in PERMISSION_FIELDS:
        value = details.get(key)
        if value == "transfer.create" or value == ["transfer.create"]:
            return True
    return False


@dataclass(frozen=True, repr=False)
class Invite:
    reference: str = field(default_factory=lambda: secrets.token_hex(16))
    expires: float = field(default_factory=lambda: time.monotonic() + TTL)


def claim_inspection(request, db):
    key = oauth.cookie_key(request, INVITE)
    invite = db.owner_invites.get(key)
    if invite and invite.expires > time.monotonic() + 30:
        spec = inspection.window(invite.reference)
        if spec and spec.until > time.time() + 30:
            db.owner_invites.pop(key)
            return invite.reference, spec.scopes
    raise HTTPException(403, headers=oauth.HEADERS)


def claim_invite(request, db, *, for_offer=False):
    key = oauth.cookie_key(request, INVITE)
    invite = db.owner_invites.get(key)
    if (
        not invite
        or invite.expires <= time.monotonic() + 30
        or not (invited_offer if for_offer else selected_reference)(invite.reference)
    ):
        raise HTTPException(403, headers=oauth.HEADERS)
    db.owner_invites.pop(key)
    return invite.reference


def armed(item):
    return (
        not item.attempted
        and item.expires > time.monotonic() + 30
        and selected_reference(item.reference)
    )


def diagnosing(reference):
    return marker(reference, denial.GATE)


def comparing(reference):
    return marker(reference, compare.GATE)


def invited_offer(reference):
    return diagnosing(reference) or comparing(reference) or offer_reference(reference)


def offer_reference(reference):
    return marker(reference, control.GATE)


def selected_reference(reference):
    return marker(reference, GATE)


def marker(reference, gate):
    if not reference:
        return False
    try:
        meta = gate.lstat()
        return (
            stat.S_ISREG(meta.st_mode)
            and meta.st_uid == 0
            and meta.st_mode & 0o022 == 0
            and meta.st_size == 64
            and secrets.compare_digest(
                gate.read_bytes(), oauth.digest(reference).hex().encode("ascii")
            )
        )
    except OSError:
        return False


def active(request, db):
    return isinstance(db.owner_checks.get(oauth.cookie_key(request, COOKIE)), Challenge)


def redirect():
    return RedirectResponse(PATH, status_code=303, headers=oauth.HEADERS)


@dataclass(frozen=True)
class CheckResult(compat.Result):
    diagnostic: str = ""


# A response can contain customer data even on an error. Return only classifications
# from this closed vocabulary to the same short-lived result cookie. Never log it.
ERRORS = frozenset(
    (
        "UNAUTHORIZED",
        "UNAUTHENTICATED",
        "FORBIDDEN",
        "INSUFFICIENT_SCOPE",
        "INSUFFICIENT_PERMISSIONS",
        "MISSING_PERMISSION",
        "MISSING_SCOPE",
        "PERMISSION_DENIED",
        "ACCESS_DENIED",
        "INVALID_TOKEN",
        "INVALID_SCOPE",
        "NOT_AUTHORIZED",
        "NOT_SUPPORTED",
        "NOT_IMPLEMENTED",
        "METHOD_NOT_ALLOWED",
        "FEATURE_DISABLED",
        "UNSUPPORTED_OPERATION",
        "WALLET_NOT_FOUND",
        "BAD_USER_INPUT",
        "GRAPHQL_VALIDATION_FAILED",
        "INTERNAL_SERVER_ERROR",
        "INVALID_INPUT",
        "RATE_LIMITED",
        "TOO_MANY_REQUESTS",
        "NOT_FOUND",
    )
)
SCOPES = (
    "wallet.read",
    "wallet.sign",
    "wallet.write",
    "signer.read",
    "signer.write",
    "signatureRequest.submit",
    "user.read",
    "transfer.create",
    "offer.create",
    "offer.read",
)
PERMISSION_FIELDS = (
    "requiredScope",
    "permissionKey",
    "missingScope",
    "scope",
    "permission",
    "requiredPermission",
    "requiredPermissions",
    "missingPermission",
    "requiredScopes",
    "missingScopes",
)


# Only report fixed categories for a top-level input refusal. These hints
# are informational. No provider string or hint can enable an operation.
INPUT_HINTS = (
    (
        "feature disabled",
        r"\b(?:not (?:yet )?enabled|disabled|turned off|feature (?:is )?off|not (?:yet )?rolled out|not (?:currently |yet )?available|not activated|feature flag)\b",
    ),
    (
        "plan or entitlement",
        r"\b(?:feature|tier|entitlement|plan|subscription|upgrade|enterprise|whitelist|allowlist|beta)\b",
    ),
    (
        "caller restriction",
        r"\b(?:oauth|third party|third-party|api key|api client|access token|session|external app|api access|web only|access denied)\b",
    ),
    (
        "account or organization",
        r"\b(?:account|user|org|organization|organisation|member)\b",
    ),
    (
        "message encoding",
        r"\b(?:hex(?:adecimal)?|0x|utf8|utf 8|encoding|decode|base64|malformed|even length)\b",
    ),
    (
        "message size or count",
        r"\b(?:bytes?|kilobytes?|characters?|length|between|minimum|maximum|too (?:long|short|large|many)|at (?:least|most)|empty|nonempty)\b",
    ),
    (
        "message format",
        r"\b(?:message format|invalid messages?|messages? invalid|messages? must|messages? cannot|messages? should|invalid input|invalid format|bad format|invalid payload|validation failed)\b",
    ),
    (
        "wallet identifier",
        r"\b(?:walletid|wallet id|global id|cuid|wallet not found|vault not found|unknown wallet|unknown vault)\b",
    ),
    (
        "pending operation",
        r"\b(?:pending|in progress|active request|already|unfinished|other transactions?|duplicate|outstanding|conflict|in flight)\b",
    ),
    (
        "vault state",
        r"\b(?:not ready|inactive|locked|archived|uninitialized|uninitialised|not initialized|not launched|not created|not activated|unconfirmed|unsynced|syncing|wallet state|vault state|recovering|recovery|not funded|unfunded|insufficient|balance)\b",
    ),
    (
        "custody configuration",
        r"\b(?:custody|nested|vault of vaults|multisig|threshold|spend key|controller|key type|single sig|custodian)\b",
    ),
    (
        "signer compatibility",
        r"\b(?:signer|version|signing key|passkey|webauthn|hardware key|device|mobile app)\b",
    ),
    (
        "unsupported",
        r"\b(?:unsupported|not (?:yet )?supported|does not support|not (?:yet )?implemented|currently unavailable)\b",
    ),
    (
        "authorization",
        r"\b(?:not allowed|not permitted|not authorized|unauthorized|permission|permissions|forbidden|requires access)\b",
    ),
    ("network", r"\b(?:mainnet|testnet|network|chain)\b"),
    ("vault", r"\b(?:vaults?|wallets?)\b"),
    ("signing", r"\b(?:signing|sign|signed|signatures?)\b"),
)


def input_hint(reply):
    if type(reply) is not dict or reply.get("data") not in (
        None,
        {"signVaultMessage": None},
    ):
        return ""
    errors = reply.get("errors")
    if type(errors) is not list or len(errors) != 1 or type(errors[0]) is not dict:
        return ""
    e = errors[0]
    ext = e.get("extensions")
    if (
        e.get("path") != ["signVaultMessage"]
        or type(ext) is not dict
        or ext.get("code") not in ("BAD_USER_INPUT", "INVALID_INPUT")
    ):
        return ""
    parts = [
        e.get("message"),
        ext.get("reason"),
        ext.get("errorCode"),
        ext.get("field"),
    ]
    # Bound work and ignore arbitrary objects, IDs and response metadata.
    message = " ".join(v[:1024] for v in parts if type(v) is str)
    message = re.sub("[^a-z0-9]+", " ", message.lower())
    hints = [label for label, pattern in INPUT_HINTS if re.search(pattern, message)]
    return " · input hints " + (", ".join(hints[:6]) or "unspecified")


def diagnostic(status, reply=None, challenge=""):
    def obj(v):
        return v if isinstance(v, dict) else {}

    def many(v):
        return v[:8] if type(v) is list else [v]

    errors = obj(reply).get("errors")
    stage = "HTTP"
    codes, scopes, mentions = set(), set(), set()
    if errors:
        stage = "GraphQL"
        for e in many(errors):
            path = obj(e).get("path")
            if type(path) is list and path[:1] == ["signVaultMessage"]:
                if len(path) > 1:
                    stage = "response field"
                elif stage == "GraphQL":
                    stage = "message request"
            details = obj(obj(e).get("extensions"))
            for source in (details, obj(details.get("exception")), obj(e)):
                code = source.get("code")
                if type(code) is str and code.upper() in ERRORS:
                    codes.add(code.upper())
                for key in PERMISSION_FIELDS:
                    for name in many(source.get(key)):
                        if type(name) is str and name in SCOPES:
                            scopes.add(name)
            message = obj(e).get("message")
            if type(message) is str:
                words = set(
                    re.findall(r"[a-zA-Z][a-zA-Z0-9]*[.][a-zA-Z0-9.]+", message[:1024])
                )
                mentions.update(words.intersection(SCOPES))
    elif obj(reply).get("data"):
        stage = "request response"
    if status in (401, 403):
        for key, val in re.findall(r'(error|scope)="([^"]{1,160})"', challenge[:1024]):
            if key == "error" and val.upper() in ERRORS:
                codes.add(val.upper())
            if key == "scope":
                scopes.update(set(val.split()).intersection(SCOPES))
    category = ", ".join(sorted(codes)) or (
        "unclassified" if errors else "no error code"
    )
    scope = ", ".join(sorted(scopes)) or "unspecified"
    note = ", ".join(sorted(mentions - scopes))
    return (
        f"HTTP {status} · {stage} · {category} · permission {scope}"
        + (f" · mentioned {note}" if note else "")
        + input_hint(reply)
    )


def finish(db, outcome, revoked=None, detail=""):
    response = redirect()
    if len(db.owner_checks) >= 256:
        for key, item in db.owner_checks.items():
            if isinstance(item, compat.Result):
                db.owner_checks.pop(key)
                break
        else:
            raise HTTPException(429, headers=oauth.HEADERS)
    key = oauth.remember(
        response,
        COOKIE,
        db.owner_checks,
        CheckResult(outcome, revoked, time.monotonic() + 180, detail),
    )
    asyncio.get_running_loop().call_later(180, db.owner_checks.pop, key, None)
    return response


async def revoke(token):
    try:
        async with asyncio.timeout(4), oauth.transport() as http:
            r = await http.post(
                oauth.ISSUER + "/oauth2/revoke",
                data={"client_id": oauth.CLIENT, "token": token},
            )
            return r.is_success
    except (TimeoutError, oauth.httpx.HTTPError):
        return False


def expire(db, key):
    # Single worker. Never keep a bearer token in a browser or result receipt.
    old = db.owner_checks.pop(key, None)
    if isinstance(old, Challenge):
        asyncio.create_task(revoke(old.token))


async def sole(token):
    rows = (await oauth.graphql(token, compat.GRANTED, {}))["oAuthConsentedWallets"]
    require(type(rows) is list and len(rows) == 1)
    row = rows[0]
    require(
        row["state"] == "READY"
        and re.fullmatch(r"Wallet_[A-Za-z0-9_-]{1,128}", row["id"])
    )
    return row["id"]


async def selected(token):
    from .login import receiving_address, unindexed_receiver, verified_mainnet

    wid = await sole(token)
    wallet = compat.checked(
        (await oauth.graphql(token, compat.LAUNCHER, {"id": wid}))["wallet"], wid
    )
    launcher = binary(wallet["custodyConfig"]["vaultCustodyConfig"]["vaultLauncherId"])
    primary = compat.primary(launcher.hex())
    addresses = wallet["vaultAddresses"]
    if addresses == []:
        receiver = await unindexed_receiver(token, wid)
    else:
        receiver = receiving_address(addresses)
        require(receiver["index"] == 0)
    verified_mainnet(receiver)
    require(primary == binary(receiver["puzzleHash"]))
    async with CHAIN_LIMIT:
        coin = await Mainnet().tip(launcher)
    require(coin.amount == 1 and await sole(token) == wid)
    return Vault(wid, launcher, primary, coin)


def utc(ts):
    return (
        datetime.fromtimestamp(ts, UTC)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


async def complete(db, key, flow, code):
    for_offer = bool(flow.owner_reference) and flow.scopes == control.SCOPES
    authorized = invited_offer if for_offer else selected_reference
    expected = control.SCOPES if for_offer else HOSTED
    spec = inspection.window(flow.owner_reference)
    if spec is not None:
        expected = spec.scopes

        def authorized(reference):
            return inspection.window(reference) == spec

    token = None
    outcome = "unavailable"
    try:
        async with asyncio.timeout(24):
            require(
                flow.owner
                and not flow.compatibility
                and flow.scopes == (expected if flow.owner_reference else PERMISSIONS)
                and (not flow.owner_reference or authorized(flow.owner_reference))
                and flow.client == oauth.CLIENT
            )
            async with oauth.transport() as http:
                r = await http.post(
                    oauth.ISSUER + "/oauth2/token",
                    data={
                        "grant_type": "authorization_code",
                        "client_id": flow.client,
                        "redirect_uri": oauth.CALLBACK,
                        "code": code,
                        "code_verifier": flow.verifier,
                    },
                )
                r.raise_for_status()
                data = r.json()
            raw = data["access_token"]
            require(type(raw) is str and re.fullmatch(r"[!-~]{1,8192}", raw))
            token = raw
            if flow.owner_reference:
                outcome = "grant"
                require("expires_in" in data)
            ttl = data.get("expires_in", oauth.SESSION_TTL)
            require(
                sorted(data["scope"].split()) == sorted(flow.scopes)
                and data["token_type"].lower() == "bearer"
                and "error" not in data
                and not data.get("refresh_token")
                and type(ttl) is int
                and ttl > 30
            )
            deadline = time.monotonic() + min(TTL, ttl - 5)
            outcome = "selection"
            if flow.owner_reference:
                require(authorized(flow.owner_reference))
                rows = (await oauth.graphql(token, oauth.LIST, {}))[
                    "oAuthConsentedWallets"
                ]
                require(
                    type(rows) is list
                    and len(rows) == 1
                    and rows[0]["name"] == "Original Vault"
                )
            vault = await selected(token)
            if flow.owner_reference:
                require(
                    rows
                    == [
                        {"id": vault.wallet, "name": "Original Vault", "state": "READY"}
                    ]
                )
                require(authorized(flow.owner_reference))
            require(
                time.monotonic() < min(flow.expires, deadline - 15)
                and key in db.exchanges
            )
            require(len(db.owner_checks) < 240)
            if spec is not None:
                outcome = "inspect_failed"
                label = (
                    await inspection.receipt(token, vault, spec)
                    if spec.receipt
                    else await inspection.inspect(
                        token, vault, spec.after, spec.before, spec.expiry
                    )
                )
                require(
                    authorized(flow.owner_reference) and await selected(token) == vault
                )
                require(
                    authorized(flow.owner_reference)
                    and key in db.exchanges
                    and time.monotonic() < min(flow.expires, deadline)
                )
                result = (
                    "inspect_offers"
                    if spec.scopes == inspection.READ_OFFERS
                    else "inspect_wallet"
                )
                return finish(db, result, await revoke(token), label)
            now = time.time()
            binding = oauth.digest(
                secrets.token_hex(32)
                + key.hex()
                + vault.launcher.hex()
                + vault.coin.name().hex()
            )
            message = (
                DOMAIN
                + "No payment, transfer, identity check or login. Expires "
                + utc(now + deadline - time.monotonic())
                + ". Challenge "
                + binding.hex()
            )
            item = Challenge(token, vault, utc(now), message, deadline)
            if flow.owner_reference:
                item.reference = flow.owner_reference
            item.grant = Grant(
                tuple(data["scope"].split()), vault, deadline, oauth.digest(token)
            )
            if for_offer:
                if diagnosing(item.reference):
                    item.denial = denial.Diagnostic()
                elif comparing(item.reference):
                    item.comparison = compare.Comparison()
                item.offer = control.TestState(control.Intent.make(item, binding))
                item.message = ""
            response = redirect()
            handle = oauth.remember(response, COOKIE, db.owner_checks, item)
            asyncio.get_running_loop().call_at(deadline, expire, db, handle)
            return response
    except (oauth.GrantLost, *oauth.RESPONSE_FAILURES, RuntimeError, OSError):
        return finish(db, outcome, await revoke(token) if token else None)


async def verify_sdk(vault, message, proof):
    require(type(proof) is str and re.fullmatch(r"vaultsig1[a-z0-9]{1,149991}", proof))
    fields = [
        vault.launcher.hex(),
        vault.coin.puzzle_hash.hex(),
        vault.primary.hex(),
        message,
        proof,
    ]
    payload = ("\n".join(fields) + "\n").encode("ascii")
    async with VERIFY_LIMIT:
        proc = await asyncio.create_subprocess_exec(
            str(SDK),
            env={},
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(payload), timeout=3)
            require(proc.returncode == 0 and stdout == b"verified\n")
        finally:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()


async def requests_after(item):
    wid = item.vault.wallet
    require(await sole(item.token) == wid)
    row = compat.checked(
        (
            await oauth.graphql(
                item.token,
                REVIEW if item.request_id else READ,
                {"id": wid, "after": item.after},
            )
        )["wallet"],
        wid,
    )
    edges = row["transactions"]["edges"]
    require(type(edges) is list and len(edges) <= 1)
    return edges


def match(item, sig):
    require(sig["wallet"]["id"] == item.vault.wallet and sig["autoSubmit"] is False)
    rid = sig["id"]
    require(type(rid) is str and re.fullmatch(r"[a-zA-Z0-9_-]{1,192}", rid))
    messages = sig["signMessageDetails"]["messages"]
    require(type(messages) is list and len(messages) == 1 and type(messages[0]) is str)
    require(
        messages[0].lower().removeprefix("0x") == item.message.encode("ascii").hex()
    )
    return rid


async def send_once(item):
    # Never retry a POST, including on timeout or an ambiguous response.
    if item.attempted:
        return "uncertain"
    block = message_block(item)
    if block:
        return block
    require(armed(item))
    item.attempted = True
    item.diagnostic = "No HTTP response · message request"
    raw = item.message.encode("ascii")
    require(1 <= len(raw) <= 1024 and item.message.startswith(DOMAIN))
    variables = {
        "input": {
            "walletId": item.vault.wallet,
            "messages": ["0x" + raw.hex()],
        }
    }
    try:
        async with oauth.transport() as http:
            if message_block(item, margin=0) or not selected_reference(item.reference):
                return "changed"
            result = await http.post(
                oauth.PROVIDER + "/graphql",
                headers={"Authorization": "Bearer " + item.token},
                json={"query": REQUEST, "variables": variables},
            )
    except (TimeoutError, oauth.httpx.HTTPError, OSError):
        return "uncertain"
    if message_block(item, margin=0):
        return "uncertain"
    # Only the operator-selected attempt can produce this diagnostic.
    challenge = result.headers.get("www-authenticate", "")
    try:
        reply = result.json()
    except ValueError:
        item.diagnostic = diagnostic(result.status_code, None, challenge)
        return "refused" if result.status_code in (401, 403) else "uncertain"
    item.diagnostic = diagnostic(result.status_code, reply, challenge)
    if result.status_code not in (400, 401, 403):
        result.raise_for_status()
    if input_hint(reply):
        return "input_refused"
    if explicit_transfer_error(reply):
        return "transfer_required"
    if reply.get("errors"):
        if (reply.get("data") or {}).get("signVaultMessage") is None:
            for err in reply["errors"]:
                detail = err.get("extensions", {})
                code = detail.get("code")
                for field_name in ("requiredScope", "permissionKey", "missingScope"):
                    if detail.get(field_name) == "wallet.sign":
                        return "sign_scope"
                    if detail.get(field_name) == "wallet.write":
                        return "write_scope"
                if code in (
                    "UNAUTHORIZED",
                    "UNAUTHENTICATED",
                    "FORBIDDEN",
                    "INSUFFICIENT_SCOPE",
                    "INSUFFICIENT_PERMISSIONS",
                    "MISSING_PERMISSION",
                    "MISSING_SCOPE",
                    "PERMISSION_DENIED",
                ):
                    return "refused"
        return "uncertain"
    if result.status_code in (401, 403):
        return "refused"
    result.raise_for_status()
    sig = reply["data"]["signVaultMessage"]["signatureRequest"]
    require(sig["status"] in WAITING and sig["messageProof"] is None)
    item.request_id = match(item, sig)
    return "requested"


async def latest(item):
    edges = await requests_after(item)
    if not edges:
        return None
    wid = item.vault.wallet
    sig = edges[0]["node"]["messageSignatureRequest"]
    require(sig["wallet"]["id"] == wid)
    if item.attempted:
        require(item.request_id is not None and match(item, sig) == item.request_id)
    if sig["status"] in WAITING and sig["messageProof"] is None:
        return None
    require(sig["status"] == "SIGNED" and sig["messageProof"])
    return sig["messageProof"]


async def verify(request, db):
    body = await request.body()
    if body not in (
        b"review=verify",
        b"review=cancel",
        b"review=request",
        b"review=prepare-offer",
        b"review=check-offer",
        compare.GUARDED,
        compare.STANDARD,
        denial.REQUEST,
    ):
        raise HTTPException(400, headers=oauth.HEADERS)
    key = oauth.cookie_key(request, COOKIE)
    item = db.owner_checks.get(key)
    if (
        not isinstance(item, Challenge)
        or item.checking
        or item.expires <= time.monotonic()
    ):
        return redirect()
    if item.denial is not None:
        return await denial.action(request, db, key, item, body)
    if body == denial.REQUEST:
        return redirect()
    if item.comparison is not None:
        return await compare.action(request, db, key, item, body)
    if body in (compare.GUARDED, compare.STANDARD):
        return redirect()
    if item.offer is not None:
        return await control.action(request, db, key, item, body)
    if body in (b"review=prepare-offer", b"review=check-offer"):
        return redirect()
    if body == b"review=verify" and item.retry > time.monotonic():
        return redirect()
    if body == b"review=request" and not armed(item):
        return redirect()
    item.checking = True
    if body == b"review=request":
        block = message_block(item)
        if block:
            db.owner_checks.pop(key, None)
            return finish(db, block, await revoke(item.token))
    outcome = "denied"
    try:
        if body == b"review=request":
            async with asyncio.timeout(25):
                outcome = "changed"
                require(oauth.cookie_key(request, oauth.SESSION) not in db.sessions)
                require(await selected(item.token) == item.vault)
                require(not await requests_after(item))
                rows = (await oauth.graphql(item.token, oauth.LIST, {}))[
                    "oAuthConsentedWallets"
                ]
                require(
                    rows
                    == [
                        {
                            "id": item.vault.wallet,
                            "name": "Original Vault",
                            "state": "READY",
                        }
                    ]
                )
                require(db.owner_checks.get(key) is item and armed(item))
                require(oauth.cookie_key(request, oauth.SESSION) not in db.sessions)
                outcome = "uncertain"
                outcome = await send_once(item)
                if outcome == "requested":
                    item.checking = False
                    item.pending = False
                    return redirect()
        elif body == b"review=verify":
            async with asyncio.timeout(min(25, item.expires - time.monotonic())):
                outcome = "access"
                require(oauth.cookie_key(request, oauth.SESSION) not in db.sessions)
                if item.grant and item.grant.scopes != PERMISSIONS:
                    require(item.attempted and item.request_id)
                if item.attempted:
                    require(not message_block(item, margin=0) and item.request_id)
                proof = await latest(item)
                if proof is None:
                    item.pending = True
                    item.retry = time.monotonic() + 3
                    item.checking = False
                    return redirect()
                outcome = "mismatch"
                await verify_sdk(item.vault, item.message, proof)
                outcome = "changed"
                require(await selected(item.token) == item.vault)
                require(
                    item.expires > time.monotonic() and db.owner_checks.get(key) is item
                )
                require(not item.attempted or not message_block(item, margin=0))
                outcome = "verified"
    except (oauth.GrantLost, *oauth.RESPONSE_FAILURES, RuntimeError, OSError):
        pass
    if db.owner_checks.pop(key, None) is not item:
        return redirect()
    return finish(
        db,
        outcome,
        await revoke(item.token),
        item.diagnostic if body == b"review=request" else "",
    )


RESULTS = {
    **control.RESULTS,
    "inspect_wallet": (
        "Read-only inspection",
        "Do not sign. This result verifies no ownership or payment.",
    ),
    "inspect_offers": (
        "Read-only inspection",
        "Do not sign. Remove Offer Read in Chia Settings. Keep Wallet Read.",
    ),
    "inspect_failed": (
        "Inspection stopped",
        "Leave the requests unsigned. Check your connected permissions in Chia.",
    ),
    **compare.RESULTS,
    "input_refused": (
        "Chia rejected the message request",
        "Do not sign. Solslot will not retry. The categories below describe the response and may not identify the cause.",
    ),
    "grant": (
        "Check stopped before requesting a message",
        "Chia did not return the exact temporary permissions and lifetime required. No message was requested.",
    ),
    "transfer_required": (
        "Vault control remains unverified",
        "Chia requires transfer.create to request a message. That permission can also initiate asset transfers. Solslot stopped this check without requesting more access. You can still sign in with read access.",
    ),
    "sign_scope": (
        "Chia reported wallet.sign",
        "The request stopped. Solslot did not ask for signing access. Do not approve any pending message.",
    ),
    "write_scope": (
        "Chia reported wallet.write",
        "The request stopped. Solslot did not ask for wallet management access. Do not approve any pending message.",
    ),
    "refused": (
        "Chia declined this request",
        "Chia did not authorize the message request with the current permissions. Solslot will not retry or ask for more permissions.",
    ),
    "uncertain": (
        "Request could not be confirmed",
        "Do not sign. A request may be pending in Chia. Cancel it there if present. Solslot will not retry.",
    ),
    "verified": (
        "Vault control verified",
        "The Chia signature matches this message and the selected vault’s current Mainnet custody. This check only verifies control. Private ID, purchases and transfers each need separate approval.",
    ),
    "denied": (
        "Check cancelled",
        "Solslot closed this check. Pending signature requests in Chia can be cancelled there.",
    ),
    "busy": compat.RESULTS["busy"],
    "unavailable": compat.RESULTS["unavailable"],
    "selection": (
        "Vault could not be confirmed",
        "Choose one ready Cloud vault. Solslot needs a matching primary address and a current Mainnet vault coin.",
    ),
    "access": (
        "Signature unavailable",
        "Solslot could not read a signed message request from the selected vault. No additional permission was requested.",
    ),
    "mismatch": (
        "Signature did not match",
        "Solslot could not verify this exact message against the selected vault. No access was granted.",
    ),
    "changed": (
        "Vault needs a fresh check",
        "The original selection, vault coin or time window could no longer be confirmed.",
    ),
}


def page(request, db):
    new_invite = None
    item = db.owner_checks.get(oauth.cookie_key(request, COOKIE))
    heading = "Check vault control"
    body = "Choose one Cloud vault. Solslot will request read access to verify its address, check its public coin history with Coinset and look up one new message signature when you ask."
    status = ""
    form = f"""<form method="post" action="{oauth.PREFIX}/start?intent=owner">
    <p>Only you can sign in Chia. Chia keeps the signed message. This check creates no offer or Private ID and moves no funds. Solslot discards temporary access after the check.</p>
    <button type="submit" name="review" value="owner">Choose vault in Chia <span aria-hidden="true">↗</span></button></form>"""
    if (
        isinstance(item, Challenge)
        and item.offer is not None
        and item.expires > time.monotonic()
    ):
        heading, body, form = (
            denial.page(item)
            if item.denial is not None
            else compare.page(item)
            if item.comparison is not None
            else control.page(item)
        )
    elif isinstance(item, Challenge) and item.expires > time.monotonic():
        heading = "Sign one message in Chia"
        body = "Copy the full message below. In Chia, open the same vault, choose Sign Message and review the exact text before approving. Return here to check the signature. If Sign Message is unavailable, cancel this check."
        action = ""
        ready = armed(item)
        hosted = item.grant and item.grant.scopes != PERMISSIONS
        blocked = message_block(item) if ready else None
        if hosted and not item.attempted and not ready:
            blocked = "changed"
        if item.request_id:
            status = f"<p role='status'>{escape(item.diagnostic)}</p>"
            heading = "Review the message in Chia"
            body = "Chia received the request for Original Vault. Check the complete text below against the message in Chia before signing. Then return here to check the signature."
        elif blocked:
            heading, body = RESULTS[blocked]
        elif ready:
            heading = "Request one message for Original Vault"
            body = "Review this text. Solslot can send it once to Chia for your approval. Chia may keep this request. Only you can sign it."
            action = '<button type="submit" name="review" value="request">Request one signature in Chia</button>'
        elif item.attempted:
            body = "Awaiting a response from Chia. Do not sign until Solslot confirms the request."
        note = (
            "<p class='note' role='status'>No completed signature yet. Finish approval in Chia, then check again.</p>"
            if item.pending
            else ""
        )
        form = f"""<label for="message">One-time message</label>
        <textarea readonly spellcheck="false" rows="7" id="message">{escape(item.message)}</textarea>
        <a href="https://vault.chia.net/" target="_blank" rel="noopener noreferrer">Open Chia Cloud Wallet ↗</a>
        <p>Chia retains signed messages. This message expires within ten minutes and cannot authorize a payment, transfer or identity check.</p>{note}
        <form method="post" action="{oauth.PREFIX}/select?intent=owner">
        {action or '<button type="submit" name="review" value="verify">Check signature</button>'}
        <button type="submit" class="cancel" name="review" value="cancel">Cancel this check</button></form><p>Check reference <code>{item.reference}</code></p>"""
        if blocked:
            form = f"""<form method="post" action="{oauth.PREFIX}/select?intent=owner">
            <button type="submit" name="review" value="cancel">End this check</button></form>"""
    elif oauth.cookie_key(request, oauth.SESSION) in db.sessions:
        heading, body = RESULTS["busy"]
        form = ""
    elif isinstance(item, compat.Result) and item.expires > time.monotonic():
        heading, body = RESULTS[item.outcome]
        if item.revoked is not None:
            status = (
                "<p class='note'>"
                + (
                    "Chia accepted the token revocation."
                    if item.revoked
                    else "Solslot discarded the token. Chia did not confirm revocation. Review your connected apps in Chia."
                )
                + "</p>"
            )
        if isinstance(item, CheckResult) and item.revoked is not None:
            if item.outcome.startswith("inspect_"):
                status += "<p>No request was created. No proof was issued.</p>"
            elif item.outcome.startswith("offer_"):
                status += "<p>Remove Offer Create and Offer Read in Chia Settings → OAuth Apps. Keep Wallet Read.</p>"
            else:
                status += "<p>Chia may keep the app permissions. Check Solslot under Settings → OAuth Apps and revoke Transfer Create if listed.</p>"
        if isinstance(item, CheckResult) and item.diagnostic:
            status += f"<p role='status'>{escape(item.diagnostic)}</p>"
        if isinstance(item, CheckResult):
            form = ""
    else:
        key = oauth.cookie_key(request, INVITE)
        invite = db.owner_invites.get(key)
        if not invite and len(db.owner_invites) < 256:
            new_invite = invite = Invite()
        if invite and invite.expires > time.monotonic() + 30:
            if spec := inspection.window(invite.reference):
                heading, body, form = inspection.invitation(spec)
            elif diagnosing(invite.reference):
                heading, body, form = denial.invitation()
            elif comparing(invite.reference):
                heading, body, form = compare.invitation()
            elif offer_reference(invite.reference):
                heading = "Check control with one offer"
                body = (
                    "Choose only Original Vault. This test requests wallet.read, offer.read and offer.create. "
                    "Normal login stays read-only. Solslot checks the public coin history with Coinset. "
                    "After connection, you can request one real offer for 1 mojo returned to this vault. "
                    "No fees or split. Chia may reserve a larger coin or the vault for up to nine minutes."
                )
                form = f"""<form method="post" action="{oauth.PREFIX}/start?intent=owner">
                <p>Wait for Solslot to check the proposed spend before signing in Chia. Never share or accept this offer.
                Chia may retain it. Revoke Offer Create and Offer Read after the test. Keep Wallet Read.</p>
                <button type="submit" name="review" value="offer">Review offer permissions in Chia</button></form>"""
            elif selected_reference(invite.reference):
                heading = "One off-chain message for Original Vault"
                body = (
                    "Chia requires wallet.read and transfer.create to request a signature. "
                    "That access also permits initiating transfers of XCH, tokens and NFTs. "
                    "Choose only Original Vault. This check can request one message and cannot send funds. "
                    "Normal login stays read-only."
                )
                form = f"""<form method="post" action="{oauth.PREFIX}/start?intent=owner">
                <p>Review the permissions in Chia. Solslot checks the public vault history with Coinset.
                Chia may retain the request. Solslot requests token revocation at completion or expiry. Chia can keep Transfer Create until you revoke it in OAuth Apps.
                This check does not grant Private ID or authorize a purchase.</p>
                <button type="submit" name="review" value="hosted">Review permissions in Chia</button></form>"""
            else:
                form += f"<p>Check reference <code>{invite.reference}</code></p>"
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="same-origin"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{escape(heading)} · Solslot</title><style>
    *{{box-sizing:border-box}}body{{margin:0;background:#f4f6ef;color:#103f33;font:16px/1.55 system-ui,sans-serif}}
    main{{max-width:36rem;margin:6vh auto;padding:1.25rem}}header{{display:flex;align-items:center;justify-content:space-between;margin:0 0 1.5rem}}
    header strong{{font:600 1.72rem Georgia,serif;letter-spacing:-.045em}}small{{font-size:.78rem;background:#dcece1;border-radius:2rem;padding:5px 12px}}
    section{{background:white;padding:clamp(20px,5vw,36px);border:1px solid #cbddd1;border-radius:22px;box-shadow:0 10px 24px #20523f09}}
    h1{{font:normal clamp(1.8rem,6vw,2.35rem)/1.12 Georgia,serif;letter-spacing:-.035em;margin:0}}p{{color:#375f54;margin:14px 0}}
    form{{margin-top:1.3rem;padding-top:.5rem;border-top:1px solid #d7e6dd}}button{{width:100%;border:0;padding:14px 16px;border-radius:12px;background:#145743;color:white;font:600 1rem/1.4 system-ui;cursor:pointer}}
    button:hover{{background:#093829}}.note{{font-weight:600}}a{{color:#155444;display:inline-block;margin:16px 0 0;padding:6px 0;text-underline-offset:4px}}
    code{{overflow-wrap:anywhere}}textarea{{width:100%;margin-top:8px;resize:vertical;padding:10px;font:14px/1.4 monospace;overflow-wrap:anywhere;color:#103f33;background:#f5faf6;border:1px solid #94b1a2;border-radius:10px}}.cancel{{margin-top:8px;color:#155444;background:#edf5f0}}.cancel:hover{{background:#dcece1}}
    :focus-visible{{outline:3px solid #bb671a;outline-offset:3px}}</style></head>
    <body><main><header><strong>Solslot</strong><small>Chia Mainnet</small></header><section><h1>{escape(heading)}</h1><p>{escape(body)}</p>{status}{form}
    <a href="/beta/buy-sols#chia-login">Return to Solslot</a></section></main></body></html>"""
    response = HTMLResponse(
        html,
        headers={
            **oauth.HEADERS,
            "X-Frame-Options": "DENY",
            "X-Robots-Tag": "noindex, nofollow",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://api.vault.chia.net https://vault.chia.net",
        },
    )
    if new_invite:
        handle = oauth.remember(response, INVITE, db.owner_invites, new_invite)
        asyncio.get_running_loop().call_at(
            new_invite.expires, db.owner_invites.pop, handle, None
        )
    return response
