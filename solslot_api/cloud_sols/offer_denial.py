"""One unsigned, operator-selected Mainnet diagnostic. Never a custody proof."""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass
from html import escape
from pathlib import Path

from . import compatibility, oauth, offer_compare, offer_control
from .vault import binary, require

GATE = Path("/run/solslot-cloud-denial-20261225")
REQUEST = b"review=default-primary"
GRANTABLE = """query SolslotGrantableOfferScopes($id:ID!,$scopes:[String!]!){
 wallet(id:$id){id state grantableOAuthScopes(requestedScopes:$scopes)}
}"""
ADDRESS = """query SolslotPrimaryIndex($id:ID!){
 wallet(id:$id){id state hasReceiveAddress vaultAddresses{index puzzleHash}}
}"""

# Never emit provider strings, request IDs, addresses, tokens, or values from an
# unknown extension. A mention is not an authorization decision.
SCOPE_NAMES = frozenset(
    [
        "airdrop.create",
        "asset.create",
        "asset.melt",
        "asset.revoke",
        "asset.snapshot.read",
        "asset.snapshot.write",
        "broadcastMessage.message.read",
        "broadcastMessage.subscription.read",
        "broadcastMessage.subscription.write",
        "broadcastMessage.write",
        "contact.read",
        "contact.write",
        "nft.create",
        "nft.read",
        "offer.accept",
        "offer.cancel",
        "offer.create",
        "offer.read",
        "organization.read",
        "signatureRequest.submit",
        "signer.delete",
        "signer.read",
        "signer.write",
        "transfer.create",
        "transfer.delete",
        "user.read",
        "user.vaultConfigTemplate.create",
        "vaultConfigTemplate.delete",
        "vaultConfigTemplate.read",
        "vaultConfigTemplate.signer.write",
        "vaultConfigTemplate.write",
        "wallet.create",
        "wallet.delete",
        "wallet.read",
        "wallet.recovery.write",
        "wallet.recoveryReview.read",
        "wallet.recoveryReview.write",
        "wallet.sign",
        "wallet.write",
    ]
)
KNOWN = {re.sub("[^a-z0-9]", "", name.lower()): name for name in SCOPE_NAMES}
CODES = frozenset(
    [
        "UNAUTHORIZED",
        "UNAUTHENTICATED",
        "FORBIDDEN",
        "PLAN_LIMIT_MET",
        "INSUFFICIENT_SCOPE",
        "INSUFFICIENT_PERMISSIONS",
        "MISSING_PERMISSION",
        "MISSING_SCOPE",
        "PERMISSION_DENIED",
        "FEATURE_DISABLED",
        "NOT_SUPPORTED",
        "ACCESS_DENIED",
        "INVALID_TOKEN",
        "INVALID_SCOPE",
        "BAD_USER_INPUT",
        "NOT_FOUND",
        "WALLET_NOT_FOUND",
        "GRAPHQL_VALIDATION_FAILED",
        "RATE_LIMIT_EXCEEDED",
        "CIRCUIT_BREAKER_ACTIVE",
        "UNSUPPORTED_OFFER",
        "INTERNAL_SERVER_ERROR",
        "RPC_ERROR",
    ]
)
TOPICS = (
    ("plan", r"\b(?:plans?|subscriptions?|tier|entitlements?|upgrade|pricing)\b"),
    (
        "feature gate",
        r"\b(?:flag|allowlist|whitelist|disabled|not enabled|not available|not supported|not allowed for|feature)\b",
    ),
    ("quota", r"\b(?:limits?|exceeded|quota|maximum)\b"),
    (
        "OAuth client",
        r"\b(?:oauth|app|third party|third-party|api key|client|integration)\b",
    ),
    (
        "permission",
        r"\b(?:permission[s]?|scope[s]?|granted|missing access|grant[s]?)\b",
    ),
    (
        "owner or role",
        r"\b(?:own|owner|ownership|admin|role|member|manager|administrator)\b",
    ),
    (
        "resource missing or hidden",
        r"\b(?:not found|not visible|does not exist|could not find|no such|inaccessible|unknown resource|not accessible)\b",
    ),
    (
        "access check",
        r"\b(?:access|authorization|authorised|authorized|allowed|denied|forbidden|privileges)\b",
    ),
    (
        "create offer",
        r"\b(?:createoffer|create offers?|offer creation|offer[._ ]create|make (?:an )?offer|creating offers?)\b",
    ),
    ("organization", r"\b(?:org|organization|organisation)\b"),
    ("wallet", r"\b(?:vault|wallet)s?\b"),
    ("asset", r"\b(?:asset|cat|token|nft)s?\b"),
    (
        "address or index",
        r"\b(?:address|index|derived|derivation|primary|receiver|fromaddressindex|puzzle hash)\b",
    ),
    (
        "coin or funds",
        r"\b(?:coins?|balance|spendable|insufficient funds|locked|split|amount|fee)\b",
    ),
    ("signature", r"\b(?:signature|signing|signer|custody|sign|passkey)\b"),
    ("expiry", r"\b(?:expired|expiration|expiry|deadline|expiresat)\b"),
)
PLAN_NAMES = ("Enterprise", "Pro", "Free")


@dataclass(repr=False)
class Diagnostic:
    sending: bool = False


def classify(status, reply):
    def obj(x):
        return x if type(x) is dict else {}

    errors = obj(reply).get("errors")
    if type(errors) is not list or not errors:
        return f"HTTP {status} · no structured error"
    codes, fields, mentions, topics, plans = set(), set(), set(), set(), set()
    from .owner_check import PERMISSION_FIELDS

    for err in errors[:8]:
        row = obj(err)
        message = row.get("message")
        ext = obj(row.get("extensions"))
        if type(message) is str:
            msg = message[:1500].lower()
            if msg.strip(" .!").lower() in (
                "unauthorized",
                "not authorized",
                "forbidden",
                "access denied",
                "you are not authorized",
                "you are not authorized to perform this action",
            ):
                topics.add("generic refusal")
            if not topics and msg.strip():
                topics.add("unclassified message")
            for word in re.findall(r"[a-zA-Z][a-zA-Z0-9_.-]{2,70}", msg):
                key = re.sub("[^a-z0-9]", "", word)
                if key in KNOWN:
                    mentions.add(KNOWN[key])
            topics.update(label for label, pattern in TOPICS if re.search(pattern, msg))
            if len(topics) > 1:
                topics.discard("unclassified message")
            if "plan" in topics:
                plans.update(
                    p for p in PLAN_NAMES if re.search(r"\b" + p.lower() + r"\b", msg)
                )
        for part in (ext, obj(ext.get("exception")), row):
            for key in (
                "reason",
                "reasonCode",
                "errorCode",
                "permissionType",
                "resourceType",
                "featureFlag",
                "requiredFeature",
            ):
                value = part.get(key)
                if type(value) is str:
                    normalized = re.sub("[^a-z0-9]+", " ", value[:190].lower())
                    topics.update(
                        label + " field"
                        for label, pattern in TOPICS
                        if re.search(pattern, normalized)
                    )
            code = part.get("code")
            if type(code) is str and code.upper() in CODES:
                codes.add(code.upper())
            for k in (
                *PERMISSION_FIELDS,
                "requiredPermissionKey",
                "permissionKeys",
                "missingPermissionKey",
                "permissions",
            ):
                value = part.get(k)
                if value is None:
                    continue
                for entry in value[:8] if type(value) is list else [value]:
                    if type(entry) is dict:
                        entry = entry.get("scope", entry.get("key"))
                    key = (
                        re.sub("[^a-z0-9]", "", entry[:100].lower())
                        if type(entry) is str
                        else ""
                    )
                    fields.add(KNOWN.get(key, "unrecognized field value"))
            for k in (
                "plan",
                "requiredPlan",
                "planName",
                "minimumPlan",
                "currentPlan",
                "tier",
            ):
                val = part.get(k)
                if val is not None:
                    topics.add("plan field")
                    if type(val) is str:
                        plans.update(p for p in PLAN_NAMES if p.lower() == val.lower())
            if any(
                k in part
                for k in ("featureFlag", "requiredFeature", "feature", "entitlement")
            ):
                topics.add("feature field")

    def show(items):
        return ", ".join(sorted(items)) or "none reported"

    return " · ".join(
        (
            f"HTTP {status}",
            offer_control.response_stage(reply),
            show(codes),
            "Permission fields " + show(fields),
            "Mentioned scopes " + show(mentions),
            "Plan names " + show(plans),
            "Reason clues " + show(topics),
        )
    )


async def preflight(item):
    wid = item.vault.wallet
    row = compatibility.checked(
        (await oauth.graphql(item.token, ADDRESS, {"id": wid}))["wallet"], wid
    )
    require(row["hasReceiveAddress"] is True and type(row["vaultAddresses"]) is list)
    entries = row["vaultAddresses"]
    if entries:
        (primary,) = [v for v in entries if type(v["index"]) is int and v["index"] == 0]
        require(binary(primary["puzzleHash"]) == item.vault.primary)
        state = "primary index verified"
    else:
        state = "verified receiver without an indexed address"
    scopes = list(offer_control.SCOPES)
    # This field describes what could be granted, not the token's current scopes.
    # Do not infer mutation authority from it or canViewerCreateOffer.
    try:
        result = await oauth.graphql(
            item.token, GRANTABLE, {"id": wid, "scopes": scopes}
        )
    except oauth.GrantLost:
        view = "scope view unavailable to this client"
    else:
        row = compatibility.checked(result["wallet"], wid)
        grantable = row["grantableOAuthScopes"]
        require(type(grantable) is list and set(grantable) <= set(scopes))
        view = ", ".join(k for k in scopes if k in grantable) or "empty list"
    return state + " · Grantable scope view " + view


def terms(item):
    # Chia documents primary index zero as the default. Hold everything else fixed.
    data = item.offer.intent.variables(item.vault.wallet)
    plan = data["input"]
    require(
        plan.pop("fromAddressIndex") == 0
        and plan["offered"] == [{"amount": "1"}]
        and plan["splitInputCoins"] is False
        and plan["autoSubmit"] is False
        and plan["fee"] == "0"
    )
    del plan["extraConditions"]
    plan["requested"] = [{"assetHash": offer_compare.BASE_USDC, "amount": "1000"}]
    return data


async def action(request, db, key, item, body):
    from . import owner_check as owner

    if body not in (REQUEST, b"review=cancel") or item.attempted:
        return owner.redirect()
    item.checking = True
    item.attempted = True
    outcome = "offer_compare_end"
    info = []

    def current():
        require(
            owner.diagnosing(item.reference)
            and offer_control.active(item)
            and db.owner_checks.get(key) is item
            and item.request_id is None
            and oauth.cookie_key(request, oauth.SESSION) not in db.sessions
        )

    try:
        if body == REQUEST:
            async with asyncio.timeout(40):
                outcome = "offer_changed"
                current()
                await offer_control.selected(item)
                current()
                outcome = "offer_visibility"
                info.append(await preflight(item))
                current()
                await offer_control.check_visibility(item)
                await offer_compare.empty(item)
                await offer_control.selected(item)
                current()
                data = terms(item)
                outcome = "offer_unknown"
                item.denial.sending = True
                try:
                    async with oauth.transport() as http:
                        current()
                        response = await http.post(
                            oauth.PROVIDER + "/graphql",
                            headers={"Authorization": "Bearer " + item.token},
                            json={"query": offer_control.MAKE, "variables": data},
                        )
                finally:
                    item.denial.sending = False
                info.append(f"HTTP {response.status_code} · response unreadable")
                reply = response.json()
                if type(reply) is not dict or reply.get("errors"):
                    info[-1] = classify(response.status_code, reply)
                    if offer_compare.root_denial(response.status_code, reply):
                        current()
                        await offer_compare.empty(item)
                        current()
                        outcome = "offer_compare_denied"
                else:
                    info[-1] = f"HTTP {response.status_code} · draft response"
                    require(response.status_code == 200)
                    sig = reply["data"]["createOffer"]["signatureRequest"]
                    require(
                        re.fullmatch(
                            r"SignatureRequest_[A-Za-z0-9_-]{1,128}", sig["id"]
                        )
                    )
                    current()
                    item.request_id = sig["id"]
                    outcome = "offer_compare_returned"
                    require(sig["status"] in (*offer_control.WAITING, "PROCESSING"))
                    row = (
                        await oauth.graphql(
                            item.token, offer_compare.DRAFT, {"id": item.request_id}
                        )
                    )["signatureRequest"]
                    offer_compare.draft(item, row)
                    require(
                        offer_control.active(item) and owner.diagnosing(item.reference)
                    )
                    outcome = "offer_compare_draft"
    except (
        oauth.GrantLost,
        *oauth.RESPONSE_FAILURES,
        RuntimeError,
        OSError,
        ArithmeticError,
    ):
        pass
    if db.owner_checks.pop(key, None) is not item:
        return owner.redirect()
    return owner.finish(db, outcome, await owner.revoke(item.token), " | ".join(info))


def invitation():
    return (
        "Check Chia offer access",
        "Choose only Original Vault. This one-session diagnostic uses wallet.read, offer.read and offer.create. Normal login stays read-only.",
        f"""<p>{offer_compare.LIMITS} Solslot checks public custody through Coinset, grantable permissions and address status. Only diagnostic labels appear here.</p>
        <p>{offer_compare.STOP} Remove both offer permissions after the test.</p>
        <form method="post" action="{oauth.PREFIX}/start?intent=owner">
        <button name="review" value="offer">Review offer permissions in Chia</button></form>""",
    )


def page(item):
    from .owner_check import diagnosing, utc

    button = ""
    if (
        diagnosing(item.reference)
        and offer_control.active(item)
        and not item.attempted
        and time.time() + 60 < item.offer.intent.expires
    ):
        button = '<button name="review" value="default-primary">Request one unsigned draft</button>'
    return (
        "Review one diagnostic draft",
        "Chia chooses the default primary address. No extra conditions or return guarantee.",
        f"""<p>{offer_compare.LIMITS} Expires {escape(utc(item.offer.intent.expires))}.</p><p>{offer_compare.STOP}</p>
      <form method="post" action="{oauth.PREFIX}/select?intent=owner">{button}
      <button class="cancel" name="review" value="cancel">End this check</button></form>""",
    )
