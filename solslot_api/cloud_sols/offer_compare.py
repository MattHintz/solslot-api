"""Operator-selected, unsigned two-sided draft comparison. Never a control proof."""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass
from html import escape
from pathlib import Path

from . import oauth
from . import offer_control as control
from .vault import require

GATE = Path("/run/solslot-cloud-compare-20261225")
BASE_USDC = "fa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d"
GUARDED = b"review=compare-guarded"
STANDARD = b"review=compare-standard"
EMPTY = """query SolslotNoOtherDraft($id:ID!){
 wallet(id:$id){id state
  offers(first:1){edges{node{__typename}}}
  pinnedTransactions(first:1,types:[CREATE_OFFER]){edges{node{__typename}}}
  transactions(first:1,types:[CREATE_OFFER]){edges{node{__typename}}}
 }
}"""
DRAFT = """query SolslotUnsignedDraft($id:ID!){
 signatureRequest(id:$id){id status wallet{id} transaction{id}
  autoSubmit splitDetails{__typename}
  offerDetails{fee expiresAt nfts{__typename} assets{type amount royalty asset{assetHash}}}
 }
}"""


@dataclass(repr=False)
class Comparison:
    # A second form is available only after a specific denial and an empty readback.
    first_denied: bool = False
    plan: bytes | None = None
    diagnostic: str = ""
    sending: bool = False


def terms(item, standard):
    data = item.offer.intent.variables(item.vault.wallet)
    plan = data["input"]
    plan["requested"] = [{"assetHash": BASE_USDC, "amount": "1000"}]
    digest = oauth.digest(json.dumps(plan, sort_keys=True))
    state = item.comparison
    if standard:
        require(state.first_denied and state.plan == digest)
        del plan["extraConditions"]
    else:
        require(state.plan is None and not item.attempted)
        state.plan = digest
    return data


def root_denial(status, reply):
    if (
        status != 200
        or type(reply) is not dict
        or reply.get("data") not in (None, {"createOffer": None})
    ):
        return False
    errors = reply.get("errors")
    if type(errors) is not list or len(errors) != 1 or type(errors[0]) is not dict:
        return False
    err = errors[0]
    ext = err.get("extensions")
    return (
        err.get("path") == ["createOffer"]
        and type(ext) is dict
        and ext.get("code") == "UNAUTHORIZED"
    )


async def empty(item):
    result = await oauth.graphql(item.token, EMPTY, {"id": item.vault.wallet})
    row = control.compatibility.checked(result["wallet"], item.vault.wallet)
    require(
        all(
            row[k]["edges"] == []
            for k in ("offers", "pinnedTransactions", "transactions")
        )
    )


def draft(item, row):
    control.match(item, row)
    require(
        row["status"] in control.WAITING
        and row["autoSubmit"] is False
        and row["splitDetails"] is None
    )
    details = row["offerDetails"]
    control.check_expiry(details["expiresAt"], item.offer.intent)
    require(str(details["fee"]) == "0" and details["nfts"] == [])
    assets = details["assets"]
    require(len(assets) == 2 and all(str(a["royalty"]) == "0" for a in assets))
    require(
        {(a["type"].upper(), a["asset"]["assetHash"], str(a["amount"])) for a in assets}
        == {("OFFERED", None, "1"), ("REQUESTED", BASE_USDC, "1000")}
    )


async def action(request, db, key, item, body):
    from . import owner_check as owner

    state = item.comparison
    standard = body == STANDARD
    cancel = body == b"review=cancel"
    if not cancel and (
        body not in (GUARDED, STANDARD)
        or standard != state.first_denied
        or item.attempted != standard
        or time.monotonic() < item.retry
    ):
        return owner.redirect()
    item.checking = True
    outcome = "offer_compare_end"
    label = "Standard" if standard else "With extra conditions"

    def check():
        require(
            owner.comparing(item.reference)
            and control.active(item)
            and db.owner_checks.get(key) is item
            and item.request_id is None
            and oauth.cookie_key(request, oauth.SESSION) not in db.sessions
        )

    try:
        if not cancel:
            async with asyncio.timeout(36):
                outcome = "offer_changed"
                check()
                await control.selected(item)
                check()
                outcome = "offer_visibility"
                await control.check_visibility(item)
                await empty(item)
                check()
                data = terms(item, standard)
                item.attempted = True
                outcome = "offer_unknown"
                item.diagnostic = label + " · No response confirmed."
                state.sending = True
                try:
                    async with oauth.transport() as http:
                        check()
                        response = await http.post(
                            oauth.PROVIDER + "/graphql",
                            headers={"Authorization": "Bearer " + item.token},
                            json={"query": control.MAKE, "variables": data},
                        )
                finally:
                    state.sending = False
                reply = response.json()
                item.diagnostic = (
                    label + " · " + owner.diagnostic(response.status_code, reply)
                )
                check()
                if reply.get("errors"):
                    item.diagnostic += " · " + control.response_stage(reply)
                    if root_denial(response.status_code, reply):
                        await empty(item)
                        check()
                        outcome = "offer_compare_denied"
                        if (
                            not standard
                            and time.time() + 90 < item.offer.intent.expires
                        ):
                            state.first_denied = True
                            state.diagnostic = item.diagnostic
                            item.retry = time.monotonic() + 5
                            item.checking = False
                            return owner.redirect()
                else:
                    require(response.status_code == 200)
                    sig = reply["data"]["createOffer"]["signatureRequest"]
                    require(
                        re.fullmatch(
                            r"SignatureRequest_[A-Za-z0-9_-]{1,128}", sig["id"]
                        )
                    )
                    item.request_id = sig["id"]
                    outcome = "offer_compare_returned"
                    require(sig["status"] in (*control.WAITING, "PROCESSING"))
                    row = (
                        await oauth.graphql(item.token, DRAFT, {"id": item.request_id})
                    )["signatureRequest"]
                    draft(item, row)
                    require(control.active(item) and owner.comparing(item.reference))
                    outcome = "offer_compare_draft"
    except (
        oauth.GrantLost,
        *oauth.RESPONSE_FAILURES,
        RuntimeError,
        OSError,
        ArithmeticError,
    ):
        # Never guess that a failed read or lost response means nothing was created.
        pass
    if db.owner_checks.pop(key, None) is not item:
        return owner.redirect()
    detail = " | ".join(
        dict.fromkeys(x for x in (state.diagnostic, item.diagnostic) if x)
    )
    return owner.finish(db, outcome, await owner.revoke(item.token), detail)


STOP = "Do not sign, share, accept, submit or cancel. Let any draft expire. This check cannot prove ownership."
RESULTS = {
    "offer_compare_end": ("Draft check ended", STOP),
    "offer_compare_denied": (
        "Chia refused the draft",
        "No offer or draft was visible on readback. " + STOP,
    ),
    "offer_compare_returned": (
        "Chia returned a request",
        "Solslot could not confirm all draft details. " + STOP,
    ),
    "offer_compare_draft": (
        "Unsigned draft found",
        "Wallet, fee, expiry and asset amounts matched. " + STOP,
    ),
}
LIMITS = "Original Vault offers 1 mojo XCH for 1 wUSDC.b. Zero fees, no split or automatic submission. Chia may retain a record or reserve a larger coin or the vault for up to nine minutes."


def invitation():
    return (
        "Compare unsigned offers",
        "Select only Original Vault. This check uses wallet.read, offer.read and offer.create. Normal login stays read-only. Solslot checks public coin history through Coinset.",
        f"""<p>{LIMITS} The first request includes a same-vault return condition. A separate request without extra conditions is available only after a refusal and an empty history. Stop at the first draft.</p>
        <p>{STOP} Remove both offer permissions after the test.</p>
        <form method="post" action="{oauth.PREFIX}/start?intent=owner">
        <button name="review" value="offer">Review offer permissions in Chia</button></form>""",
    )


def page(item):
    from .owner_check import comparing, utc

    heading = "Review the guarded draft"
    body = "Includes the challenge and same-vault return condition."
    action = (
        '<button name="review" value="compare-guarded">Request guarded draft</button>'
    )
    if item.comparison.first_denied:
        heading = "Chia refused the guarded draft"
        body = "Chia showed no draft on readback. Confirm Offers and Original Vault activity are still empty in Chia. The second request removes the challenge and same-vault return condition. The price and expiry stay the same."
        action = '<button name="review" value="compare-standard">I checked Chia. Request standard draft</button>'
    if (
        not comparing(item.reference)
        or not control.active(item)
        or time.time() + 60 >= item.offer.intent.expires
    ):
        heading, body, action = (
            "Draft check closed",
            "No more requests are allowed.",
            "",
        )
    return (
        heading,
        body,
        f"""<p>{escape(item.comparison.diagnostic)}</p><p>{LIMITS} Expires {escape(utc(item.offer.intent.expires))}.</p>
    <p>{STOP}</p><form method="post" action="{oauth.PREFIX}/select?intent=owner">{action}
    <button class="cancel" name="review" value="cancel">End this check</button></form>""",
    )
