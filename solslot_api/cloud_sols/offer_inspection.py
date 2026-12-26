"""One-way diagnostic of an existing unsigned proposal. Never an authorization."""

from __future__ import annotations

import re
import secrets
import stat
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import oauth, signature_profile
from . import offer_control as control
from .vault import binary, full_hash, primary_hash, require

FIND = """query SolslotDraftWindow($id:ID!,$after:DateTime!){
 wallet(id:$id){id state transactions(first:2,types:[CREATE_OFFER],createdAfter:$after){
  pageInfo{hasNextPage}
  edges{node{id type createdAt state initiatingApplicationName signatureRequest{id}}}
 }}
}"""
DETAIL = """query SolslotReadExistingDraft($id:ID!){
 signatureRequest(id:$id){id status wallet{id}
 transaction{id type state initiatingApplicationName}
 autoSubmit splitDetails{__typename}
 offerDetails{fee expiresAt nfts{__typename} assets{type amount royalty asset{assetHash}}}
 vault{coinId custodyHash launcherId controlledVaults{__typename} delegatedSpend{puzzle solution}}
 coinSpends{coin{parentCoinInfo puzzleHash amount} puzzleReveal solution}
 }
}"""
RECEIPT = """query SolslotOfferReceipt($id:ID!){
 signatureRequest(id:$id){id status wallet{id} messages{signed}
 transaction{id state initiatingApplicationName type signatureProgress{requiredCount signedCount}}
 autoSubmit splitDetails{__typename}
 offerDetails{fee expiresAt nfts{__typename} assets{type amount royalty asset{assetHash}}}}
}"""
P = control.P
FAULTS = (
    ValueError,
    TypeError,
    IndexError,
    AttributeError,
    OverflowError,
    KeyError,
    RuntimeError,
    ArithmeticError,
)


def epoch(value):
    if type(value) is str and re.fullmatch(r"[0-9]{10}(?:[0-9]{3})?", value):
        return int(value) / (1000 if len(value) == 13 else 1)
    stamp = datetime.fromisoformat(value)
    require(stamp.utcoffset() is not None)
    return stamp.timestamp()


class SelectionMismatch(ValueError):
    """Fixed categories only. Never include identifiers or provider strings."""


def selected(ok, label):
    if not ok:
        raise SelectionMismatch(label)


def locate(data, v, start, end, *, receipt=False):
    wallet = data["wallet"]
    selected(
        wallet["id"] == v.wallet and wallet["state"] == "READY",
        "wallet selection changed",
    )
    page = wallet["transactions"]
    selected(page["edges"], "unsigned request absent from the visible transaction list")
    selected(
        page["pageInfo"]["hasNextPage"] is False and len(page["edges"]) == 1,
        "ambiguous transaction list",
    )
    (edge,) = page["edges"]
    tx = edge["node"]
    selected(
        start <= epoch(tx["createdAt"]) < end,
        "creation time outside the selected interval",
    )
    selected(
        tx["type"] == "CREATE_OFFER" and (receipt or tx["state"] == "UNSIGNED"),
        "no longer an unsigned offer",
    )
    selected(
        tx["initiatingApplicationName"] == "Solslot",
        "initiating application missing or different",
    )
    selected(tx["signatureRequest"] is not None, "signature request link unavailable")
    rid = tx["signatureRequest"]["id"]
    require(re.fullmatch(r"SignatureRequest_[A-Za-z0-9_-]{1,128}", rid))
    require(re.fullmatch(r"WalletTransaction_[A-Za-z0-9_-]{1,128}", tx["id"]))
    return rid, tx["id"]


async def receipt(token, v, spec):
    """Read one expired transaction. No keys, signed payload, spend or proof requested."""
    from .owner_check import utc

    stage = "transaction list"
    try:
        require(
            spec.receipt
            and spec.scopes == READ
            and spec.expiry <= time.time() < spec.until
        )
        data = await oauth.graphql(
            token, FIND, {"id": v.wallet, "after": utc(spec.after)}
        )
        rid, tid = locate(data, v, spec.after, spec.before, receipt=True)
        stage = "signature progress"
        row = (await oauth.graphql(token, RECEIPT, {"id": rid}))["signatureRequest"]
        tx = row["transaction"]
        require(
            row["wallet"] == {"id": v.wallet}
            and row["id"] == rid
            and tx["id"] == tid
            and tx["initiatingApplicationName"] == "Solslot"
            and tx["type"] == "CREATE_OFFER"
        )
        require(
            tx["state"] == data["wallet"]["transactions"]["edges"][0]["node"]["state"]
        )
        stage = "expired proposal"
        details = row["offerDetails"]
        require(
            row["autoSubmit"] is False
            and row["splitDetails"] is None
            and epoch(details["expiresAt"]) == spec.expiry
            and str(details["fee"]) == "0"
            and details["nfts"] == []
        )
        (asset,) = details["assets"]
        require(
            asset["type"].upper() == "OFFERED"
            and asset["asset"]["assetHash"] is None
            and str(asset["amount"]) == "1"
            and str(asset["royalty"]) == "0"
        )
        require(
            row["status"]
            in (*control.WAITING, "PROCESSING", "SIGNED", "SUBMITTED", "CANCELLED")
            and tx["state"]
            in (
                "UNSIGNED",
                "SIGNED",
                "PENDING",
                "INVALID",
                "SETTLED",
                "MEMPOOL",
                "FINALIZED",
                "RE_ORG",
            )
        )
        return (
            f"Expired request {row['status']}. Transaction {tx['state']}. "
            + control.signature_progress(row)
        )
    except SelectionMismatch as exc:
        return str(exc)
    except oauth.GrantLost:
        return stage + " access refused"
    except (*FAULTS, *oauth.RESPONSE_FAILURES):
        return stage + " unavailable or selection mismatch"


async def inspect(token, v, after, before, expires):
    from .owner_check import utc

    stage = "offer list access"
    try:
        new = await oauth.graphql(token, FIND, {"id": v.wallet, "after": utc(after)})
        stage = "unique unsigned Solslot request in approved time window"
        request, tx = locate(new, v, after, before)
        stage = "signature request access"
        row = (await oauth.graphql(token, DETAIL, {"id": request}))["signatureRequest"]
        stage = "selected wallet and request binding"
        require(
            row["wallet"] == {"id": v.wallet}
            and row["id"] == request
            and row["transaction"]
            == {
                "id": tx,
                "type": "CREATE_OFFER",
                "state": "UNSIGNED",
                "initiatingApplicationName": "Solslot",
            }
        )
        require(row["status"] in control.WAITING)
        stage = "one-sided XCH terms"
        (offered,) = row["offerDetails"]["assets"]
        require(
            offered["type"].upper() == "OFFERED"
            and offered["asset"]["assetHash"] is None
            and str(offered["amount"]) == "1"
            and str(offered["royalty"]) == "0"
        )
        profile = []
        label = describe(v, row, expires, profile=profile)
        if profile:
            return await signature_profile.compare(token, v, request, tx, profile[0])
        return label
    except SelectionMismatch as exc:
        return str(exc)
    except oauth.GrantLost:
        return stage + " · provider access refused"
    except (*FAULTS, *oauth.RESPONSE_FAILURES):
        return stage + " · read unavailable or selection mismatch"


def describe(v, row, expires, *, profile=None):
    """Describe shape only. The original nonce is gone. Do not recover approval from a provider claim."""
    stage = "request settings"
    try:
        require(row["autoSubmit"] is False and row["splitDetails"] is None)
        d = row["offerDetails"]
        stage = "fee"
        require(str(d["fee"]) == "0")
        stage = "NFT list"
        require(d["nfts"] == [])
        stage = "expiry format or time"
        stamp = d["expiresAt"]
        require(stamp.endswith(("Z", "+00:00")))
        timestamp = epoch(stamp)
        stage = (
            "expiry earlier than requested"
            if timestamp < expires
            else "expiry later than requested"
        )
        require(timestamp == expires)
        stage = "launcher"
        vault = row["vault"]
        require(binary(vault["launcherId"]) == v.launcher)
        stage = "current vault coin differs from proposal"
        require(binary(vault["coinId"]) == v.coin.name())
        stage = "custody hash"
        custody = binary(vault["custodyHash"])
        require(full_hash(v.launcher, custody) == v.coin.puzzle_hash)
        stage = "nested custody"
        require(vault["controlledVaults"] == [])
        stage = "spend count"
        rows = row["coinSpends"]
        require(type(rows) is list and rows)
        stage = "spend count exceeds two"
        require(len(rows) <= 2)
        funding = []
        for spend in rows:
            stage = "input coin encoding"
            c = spend["coin"]
            require(re.fullmatch(r"[1-9][0-9]{0,19}", str(c["amount"])))
            coin = control.Coin(
                binary(c["parentCoinInfo"]),
                binary(c["puzzleHash"]),
                control.uint64(int(c["amount"])),
            )
            stage = "input puzzle encoding"
            puzzle = control.program(spend["puzzleReveal"])
            stage = "input puzzle hash"
            require(puzzle.get_tree_hash() == coin.puzzle_hash)
            if coin != v.coin:
                funding.append((coin, puzzle, spend))
        stage = "single funding coin"
        if not funding:
            return "no separate funding coin"
        (item,) = funding
        coin, puzzle, spend = item
        stage = "primary funding address"
        require(coin.puzzle_hash == v.primary == primary_hash(v.launcher))
        stage = "funding solution encoding"
        solution = control.program(spend["solution"])
        stage = "funding puzzle execution"
        conditions = list(control.evaluate(puzzle, solution).as_iter())
        require(len(conditions) <= 64)
        stage = "delegated funding conditions"
        labels = shape(v, coin, conditions, expires)
        stage = "vault delegated puzzle or solution"
        sub = vault["delegatedSpend"]
        stage = "vault delegated puzzle encoding"
        vp = control.program(sub["puzzle"])
        stage = "vault delegated puzzle solution encoding"
        vs = control.program(sub["solution"])
        stage = "vault delegated puzzle execution"
        effect = control.evaluate(vp, vs)
        stage = "vault delegated outputs"
        delegated = P((1, conditions[1:])).get_tree_hash()
        expected = [[51, custody, 1], [66, 23, delegated, coin.name()]]
        if bytes(effect) != bytes(P(expected)):
            if bytes(effect) == bytes(P(expected[::-1])):
                labels.append("vault output order")
            else:
                labels.append("vault delegated effects differ")
                effects = list(effect.as_iter())
                if len(effects) != len(expected):
                    labels.append("vault condition count")
                for effect_row, label in zip(
                    expected,
                    ("vault recreation", "vault authorization message"),
                    strict=True,
                ):
                    if not any(bytes(r) == bytes(P(effect_row)) for r in effects):
                        labels.append(label + " differs")
        if labels == ["additional AGG_SIG_ME"] and profile is not None:
            try:
                profile.append(
                    signature_profile.collect(v, coin, conditions, vp, vs, custody)
                )
            except signature_profile.FAIL:
                return (
                    "AGG_SIG_ME present · signature or delegated structure unconfirmed"
                )
        return (
            " · ".join(labels)
            or "shape consistent · original challenge cannot be verified"
        )
    except FAULTS:
        return stage + " · unavailable or mismatch"


def shape(v, coin, conditions, expires):
    labels = []
    if not 4 <= len(conditions) <= 9:
        labels.append("unexpected condition count")
    opcodes = []
    for row in conditions:
        code = row.first().as_int()
        opcodes.append(code)

    def rows(code):
        return [r for op, r in zip(opcodes, conditions, strict=True) if op == code]

    expected = [[51, control.OFFER_MOD_HASH, 1]]
    if coin.amount > 1:
        expected.append([51, v.primary, coin.amount - 1])
    effects = rows(51)
    if len(effects) != len(expected):
        labels.append("unexpected payment count")
    for i, output in enumerate(expected):
        variants = [output, [*output, []], [*output, [v.primary]]]
        if not any(bytes(x) == bytes(P(y)) for x in effects for y in variants):
            match = any(
                list(x.as_iter())[1:3] == list(P(output).as_iter())[1:] for x in effects
            )
            label = "settlement" if i == 0 else "change"
            labels.append(
                label + (" memo shape" if match else " destination or amount")
            )
    if [bytes(c) for c in rows(85)] != [bytes(P([85, expires]))]:
        labels.append("on-chain expiry differs")
    if any(bytes(c) != bytes(P([52, 0])) for c in rows(52)):
        labels.append("unexpected fee")
    for op, label in ((60, "challenge"), (63, "return assertion")):
        if len(rows(op)) != 1:
            labels.append(label + (" missing" if not rows(op) else " repeated"))
    if len(rows(60)) == len(rows(63)) == 1:
        challenge = rows(60)[0].at("rf").as_atom()
        if (
            type(challenge) is not bytes
            or len(challenge) != 32
            or bytes(rows(60)[0]) != bytes(P([60, challenge]))
        ):
            labels.append("challenge shape")
        else:
            payment = control.NotarizedPayment(
                v.primary,
                control.uint64(1),
                [v.primary],
                nonce=control.bytes32(challenge),
            )
            (proof,) = control.Offer.calculate_announcements({None: [payment]}, {})
            if bytes(rows(63)[0]) != bytes(proof.to_program()):
                labels.append("return not bound to observed challenge")
    delegated = P((1, conditions[1:])).get_tree_hash()
    if not conditions or bytes(conditions[0]) != bytes(
        P([67, 23, delegated, v.coin.puzzle_hash])
    ):
        labels.append("owner message or delegated program differs")
    if len(rows(67)) != 1:
        labels.append("owner message count differs")
    names = {
        1: "remark",
        50: "AGG_SIG_ME",
        61: "coin assertion",
        62: "puzzle announcement",
        64: "concurrent coin",
        65: "concurrent puzzle",
        66: "send message",
        70: "self coin",
        71: "parent",
        72: "puzzle",
        73: "amount",
        81: "absolute time",
        84: "relative expiry",
    }
    for op in sorted(set(opcodes) - {51, 52, 60, 63, 67, 85}):
        label = "additional " + names.get(op, "unrecognized condition")
        if label not in labels:
            labels.append(label)
    return labels


# One server-selected invitation, one time window. No transaction ID or wallet
# identifier comes from the browser. A different grant needs a fresh invitation.

GATE = Path("/run/solslot-cloud-inspect-existing")
READ = ("wallet.read",)
READ_OFFERS = READ + ("offer.read",)


@dataclass(frozen=True)
class Window:
    after: int
    before: int
    expiry: int
    until: int
    scopes: tuple[str, ...]
    receipt: bool = False


def window(reference):
    if not reference:
        return None
    try:
        m = GATE.lstat()
        if not (
            stat.S_ISREG(m.st_mode)
            and m.st_uid == 0
            and not m.st_mode & 0o022
            and m.st_size < 180
        ):
            return None
        digest, begin, end, deadline, until, mode = GATE.read_text(
            encoding="ascii"
        ).split()
        require(secrets.compare_digest(digest, oauth.digest(reference).hex()))
        require(mode in ("wallet", "offers", "receipt"))
        a, b, x, t = map(int, (begin, end, deadline, until))
        now = time.time()
        require(0 < a < b <= now < t <= now + 600 and b - a <= 30 and b < x <= a + 540)
        if mode == "receipt":
            require(x <= now)
            return Window(a, b, x, t, READ, True)
        return Window(a, b, x, t, READ if mode == "wallet" else READ_OFFERS)
    except (OSError, ValueError, TypeError, OverflowError):
        return None


def invitation(spec):
    if spec.receipt:
        return (
            "Check the expired offer",
            "Select only Original Vault. Wallet Read checks Chia’s record for the expired one-mojo offer. Do not sign again.",
            '<form method="post" action="' + oauth.PREFIX + '/start?intent=owner">'
            '<button name="review" value="inspection">Check signature receipt in Chia</button></form>',
        )
    scope = " and Offer Read" if spec.scopes == READ_OFFERS else ""
    return (
        "Inspect one unsigned request",
        f"Select only Original Vault. This check uses Wallet Read{scope} to inspect the existing guarded offer. It cannot create, sign or cancel a request.",
        "<p>Leave both drafts unsigned. This diagnostic cannot prove ownership.</p>"
        '<form method="post" action="' + oauth.PREFIX + '/start?intent=owner">'
        '<button name="review" value="inspection">Inspect existing request in Chia</button></form>',
    )
