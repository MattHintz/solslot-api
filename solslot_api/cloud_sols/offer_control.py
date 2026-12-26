"""One operator-selected vault control offer. No offer acceptance, relay, or publication."""

from __future__ import annotations

import asyncio
import re
import secrets
import time
import zlib
from dataclasses import dataclass
from datetime import datetime
from html import escape
from pathlib import Path

from chia.types.blockchain_format.program import Program
from chia.util.bech32m import bech32_decode, convertbits
from chia.wallet.trading.offer import OFFER_MOD_HASH, NotarizedPayment, Offer
from chia.wallet.util.puzzle_compression import LATEST_VERSION, zdict_for_version
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import Coin, G2Element
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from . import compatibility, oauth
from .network import Mainnet
from .vault import MAINNET, binary, full_hash, primary_hash, require

GATE = Path("/run/solslot-cloud-offer-20261225")
SCOPES = ("wallet.read", "offer.read", "offer.create")
MAKE = """mutation SolslotControlOffer($input:CreateOfferInput!){
 createOffer(input:$input){signatureRequest{id status}}
}"""
# Read the proposal independently of the single mutation. Never expose a wire offer in the browser.
PENDING = """query SolslotPlannedOffer($id:ID!){
 signatureRequest(id:$id){id status wallet{id} transaction{id}
  autoSubmit splitDetails{__typename}
  offerDetails{fee expiresAt nfts{__typename}}
  vault{coinId custodyHash launcherId controlledVaults{__typename} delegatedSpend{puzzle solution}}
  coinSpends{coin{parentCoinInfo puzzleHash amount} puzzleReveal solution}
 }
}"""
READ = """query SolslotApprovedOffer($id:ID!){
 signatureRequest(id:$id){id status wallet{id} transaction{id
 offer{id wallet{id} state isCreator isRequestOnly bech32 expiresAt}}}
}"""
P = Program.to
WAITING = ("UNSIGNED", "AWAITING_REVIEW")
LIMIT = 45_000_000


@dataclass(frozen=True, repr=False)
class Intent:
    expires: int
    challenge: bytes32
    refund: bytes32

    @classmethod
    def make(cls, item, seed):
        v = item.vault
        now = int(time.time())
        deadline = now + min(540, int(item.expires - time.monotonic()) - 12)
        require(
            now + 90 < deadline <= now + 540 and v.primary == primary_hash(v.launcher)
        )
        nonce = P(
            [
                b"solslot.com/owner-check-only/v1",
                MAINNET,
                seed,
                v.launcher,
                v.primary,
                v.coin.name(),
                deadline,
            ]
        ).get_tree_hash()
        payment = NotarizedPayment(v.primary, uint64(1), [v.primary], nonce=nonce)
        (proof,) = Offer.calculate_announcements({None: [payment]}, {})
        # Keep only the required announcement digest. No settlement or taker in this worker.
        return cls(deadline, nonce, bytes32(proof.to_program().at("rf").as_atom()))

    def extras(self):
        return [[60, self.challenge], [63, self.refund]]

    def variables(self, wallet):
        from .owner_check import utc

        require(time.time() + 60 < self.expires <= time.time() + 540)
        return {
            "input": {
                "walletId": wallet,
                # The verified primary may have no indexed entry. Use Chia's
                # default primary without referencing an absent derivation.
                "offered": [{"amount": "1"}],
                "requested": [],
                "fee": "0",
                "splitInputCoins": False,
                "autoSubmit": False,
                "expiresAt": utc(self.expires),
                "extraConditions": [bytes(P(c)).hex() for c in self.extras()],
            }
        }


@dataclass(repr=False)
class TestState:
    intent: Intent
    tx: str | None = None
    reviewed: Review | None = None


@dataclass(frozen=True, repr=False)
class Review:
    funding: Coin
    intent_hash: bytes32
    custody: bytes32


def check_expiry(raw, intent):
    require(
        isinstance(raw, str)
        and raw.endswith(("Z", "+00:00"))
        and datetime.fromisoformat(raw).timestamp() == intent.expires
    )


def program(raw):
    require(
        type(raw) is str
        and len(raw) <= 262144
        and re.fullmatch(r"(0x)?[a-fA-F0-9]+", raw)
    )
    wire = bytes.fromhex(raw.removeprefix("0x"))
    value = Program.from_bytes(wire)
    require(bytes(value) == wire)
    return value


def decode(wire):
    require(type(wire) is str and 5 < len(wire) <= 160000 and wire.isascii())
    prefix, data = bech32_decode(wire, max_length=160000)
    require(prefix == "offer" and data is not None)
    bits = convertbits(data, 5, 8, False)
    require(bits is not None)
    raw = bytes(bits)
    version = int.from_bytes(raw[:2], "big")
    require(0 < version <= LATEST_VERSION)
    dec = zlib.decompressobj(zdict=zdict_for_version(version))
    buf = dec.decompress(raw[2:], 262145)
    require(
        len(buf) <= 262144
        and dec.eof
        and not dec.unconsumed_tail
        and not dec.unused_data
    )
    require(buf[:4] == (2).to_bytes(4, "big"))
    bundle = WalletSpendBundle.from_bytes(buf)
    require(bytes(bundle) == buf and bundle.aggregated_signature == G2Element())
    return bundle.coin_spends


def evaluate(puzzle, solution):
    return puzzle.run_with_cost(LIMIT, solution)[1]


def funding_terms(v, coin, puzzle, solution, intent):
    require(
        coin.puzzle_hash
        == v.primary
        == primary_hash(v.launcher)
        == puzzle.get_tree_hash()
    )
    require(coin.amount >= 1 and coin != v.coin)
    result = evaluate(puzzle, solution)
    conditions = list(result.as_iter())
    require(4 <= len(conditions) <= 9)
    # Only an exact payment to the settlement puzzle, and exact same-vault change.
    # Require both challenge and return condition on the approved input itself.
    outputs = [[51, OFFER_MOD_HASH, 1]]
    if coin.amount > 1:
        outputs.append([51, v.primary, coin.amount - 1])
    remaining = [*intent.extras(), [85, intent.expires]]
    for condition in conditions[1:]:
        row = bytes(condition)
        for expected in tuple(outputs):
            if row in (
                bytes(P(expected)),
                bytes(P([*expected, []])),
                bytes(P([*expected, [v.primary]])),
            ):
                outputs.remove(expected)
                break
        else:
            if row == bytes(P([52, 0])):
                continue
            (entry,) = [x for x in remaining if row == bytes(P(x))]
            remaining.remove(entry)
    require(not remaining and not outputs)
    delegated = P((1, [*conditions[1:]])).get_tree_hash()
    require(bytes(conditions[0]) == bytes(P([67, 23, delegated, v.coin.puzzle_hash])))
    return delegated


def proposal(v, intent, row):
    require(row["autoSubmit"] is False and row["splitDetails"] is None)
    details = row["offerDetails"]
    require(str(details["fee"]) == "0" and details["nfts"] == [])
    check_expiry(details["expiresAt"], intent)
    vault = row["vault"]
    custody = binary(vault["custodyHash"])
    require(
        binary(vault["coinId"]) == v.coin.name()
        and binary(vault["launcherId"]) == v.launcher
    )
    require(
        vault["controlledVaults"] == []
        and full_hash(v.launcher, custody) == v.coin.puzzle_hash
    )
    rows = row["coinSpends"]
    # The platform may supply the pending vault separately in signatureRequest.vault.
    require(type(rows) is list and len(rows) in (1, 2))
    found = []
    for spend in rows:
        c = spend["coin"]
        require(re.fullmatch(r"[1-9][0-9]{0,19}", str(c["amount"])))
        coin = Coin(
            binary(c["parentCoinInfo"]),
            binary(c["puzzleHash"]),
            uint64(int(c["amount"])),
        )
        puzzle = program(spend["puzzleReveal"])
        require(puzzle.get_tree_hash() == coin.puzzle_hash)
        if coin == v.coin:
            continue
        found.append(
            (coin, funding_terms(v, coin, puzzle, program(spend["solution"]), intent))
        )
    ((coin, delegated),) = found
    control = vault["delegatedSpend"]
    effect = evaluate(program(control["puzzle"]), program(control["solution"]))
    require(
        bytes(effect) == bytes(P([[51, custody, 1], [66, 23, delegated, coin.name()]]))
    )
    return Review(coin, delegated, custody)


def signed(v, intent, review, offer):
    require(
        offer["isCreator"] is True
        and offer["isRequestOnly"] is False
        and offer["state"] == "OPEN"
    )
    require(
        offer["wallet"] == {"id": v.wallet}
        and re.fullmatch(r"WalletOffer_[A-Za-z0-9_-]{1,128}", offer["id"])
    )
    check_expiry(offer["expiresAt"], intent)
    spends = decode(offer["bech32"])
    require({cs.coin for cs in spends} == {v.coin, review.funding} and len(spends) == 2)
    for spend in spends:
        coin = spend.coin
        puzzle = Program.from_bytes(bytes(spend.puzzle_reveal))
        solution = Program.from_bytes(bytes(spend.solution))
        require(puzzle.get_tree_hash() == coin.puzzle_hash)
        if coin == v.coin:
            # Running the on-chain wallet puzzle verifies its embedded passkey witness.
            require(
                full_hash(v.launcher, review.custody) == coin.puzzle_hash
                and coin.amount == 1
            )
            effect = evaluate(puzzle, solution)
            require(
                bytes(effect)
                == bytes(
                    P(
                        [
                            [73, 1],
                            [71, coin.parent_coin_info],
                            [72, coin.puzzle_hash],
                            [51, coin.puzzle_hash, 1],
                            [66, 23, review.intent_hash, review.funding.name()],
                        ]
                    )
                )
            )
        else:
            require(
                funding_terms(v, coin, puzzle, solution, intent) == review.intent_hash
            )


async def current(coin):
    row = await Mainnet().get_coin_record_by_name(coin.name())
    require(row.coin == coin and row.confirmed_block_index > 0 and not row.spent)


def match(item, row):
    require(row["id"] == item.request_id and row["wallet"] == {"id": item.vault.wallet})
    tx = row["transaction"]["id"]
    require(
        time.time() < item.offer.intent.expires
        and re.fullmatch(r"WalletTransaction_[A-Za-z0-9_-]{1,128}", tx)
    )
    if item.offer.tx is None:
        # First read is tied to the exact request ID returned by the mutation.
        require(
            item.offer.reviewed is None and row["status"] in (*WAITING, "PROCESSING")
        )
        item.offer.tx = tx
    require(tx == item.offer.tx)


def active(item):
    from . import owner_check as owner

    g = item.grant
    return (
        type(g) is owner.Grant
        and sorted(g.scopes) == sorted(SCOPES)
        and g.vault == item.vault
        and secrets.compare_digest(g.binding, oauth.digest(item.token))
        and g.expires == item.expires
        and time.monotonic() < item.expires
        and time.time() < item.offer.intent.expires
    )


async def selected(item):
    from . import owner_check as owner

    require(active(item))
    rows = (await oauth.graphql(item.token, oauth.LIST, {}))["oAuthConsentedWallets"]
    require(
        rows == [{"id": item.vault.wallet, "name": "Original Vault", "state": "READY"}]
    )
    require(await owner.selected(item.token) == item.vault and active(item))


def response_stage(reply):
    """Use only fixed labels. Never echo an unknown path, returned object or error."""
    if type(reply) is not dict:
        return "unrecognized response"
    errors = reply.get("errors")
    if type(errors) is not list or not errors:
        return "no field information"
    labels = set()
    for error in errors[:8]:
        path = error.get("path") if type(error) is dict else None
        if path == ["createOffer"]:
            labels.add("createOffer operation")
        elif type(path) is list and path[:2] == ["createOffer", "signatureRequest"]:
            labels.add("signature request response field")
        elif type(path) is list and path[:1] == ["createOffer"]:
            labels.add("offer response field")
        else:
            labels.add("unknown field")
    data = reply.get("data")
    partial = type(data) is dict and type(data.get("createOffer")) is dict
    return ", ".join(sorted(labels)) + (" · partial data" if partial else "")


async def check_visibility(item):
    # Check offer.read independently. No individual offers or transaction details.
    wallet = item.vault.wallet
    result = await oauth.graphql(item.token, compatibility.READ, {"id": wallet})
    row = compatibility.checked(result["wallet"], wallet)
    require(type(row["offers"]["pageInfo"]["hasNextPage"]) is bool)


async def create(item):
    from . import owner_check as owner

    require(
        not item.attempted and active(item) and owner.offer_reference(item.reference)
    )
    data = item.offer.intent.variables(item.vault.wallet)
    item.diagnostic = "No response confirmed for this offer."
    item.attempted = True
    async with oauth.transport() as http:
        require(active(item) and owner.offer_reference(item.reference))
        result = await http.post(
            oauth.PROVIDER + "/graphql",
            headers={"Authorization": "Bearer " + item.token},
            json={"query": MAKE, "variables": data},
        )
    reply = result.json()
    item.diagnostic = owner.diagnostic(result.status_code, reply)
    if result.status_code != 200 or reply.get("errors"):
        item.diagnostic += " · " + response_stage(reply)
        errors = reply.get("errors")
        for e in errors[:5] if type(errors) is list else []:
            if not isinstance(e, dict):
                continue
            label = str(e.get("message", ""))[:1200].lower()
            categories = [
                name
                for name, pattern in (
                    ("extra conditions", r"extra.?condition|announcement|opcode|clvm"),
                    ("one-sided offer", r"one.?sided|requested|receiv"),
                    ("expiration", r"expir|time.?limit"),
                    ("amount", r"balance|amount|insufficient|available coin"),
                    ("access", r"permission|scope|access"),
                    ("unsupported", r"disabled|not supported|unavailable|not enabled"),
                )
                if re.search(pattern, label)
            ]
            if categories:
                item.diagnostic += " · offer details " + ", ".join(categories)
                break
        return False
    item.diagnostic = "Chia responded. The unsigned offer could not be identified."
    made = reply["data"]["createOffer"]
    sig = made["signatureRequest"]
    require(sig["status"] in (*WAITING, "PROCESSING"))
    require(re.fullmatch(r"SignatureRequest_[A-Za-z0-9_-]{1,128}", sig["id"]))
    item.request_id = sig["id"]
    return True


async def action(request, db, key, item, body):
    from . import owner_check as owner

    if body not in (b"review=prepare-offer", b"review=check-offer", b"review=cancel"):
        return owner.redirect()
    new = body == b"review=prepare-offer"
    if body != b"review=cancel" and (
        new == item.attempted or time.monotonic() < item.retry
    ):
        return owner.redirect()
    item.checking = True
    outcome = "denied"
    try:
        if body != b"review=cancel":
            async with asyncio.timeout(36):

                def check():
                    require(
                        active(item)
                        and db.owner_checks.get(key) is item
                        and oauth.cookie_key(request, oauth.SESSION) not in db.sessions
                    )

                outcome = "offer_changed"
                check()
                await selected(item)
                check()
                if new:
                    outcome = "offer_visibility"
                    await check_visibility(item)
                    check()
                    outcome = "offer_unknown"
                    require(await create(item))
                check()
                outcome = "offer_review"
                item.diagnostic = "Chia request readback"
                q = PENDING if not item.offer.reviewed else READ
                row = (await oauth.graphql(item.token, q, {"id": item.request_id}))[
                    "signatureRequest"
                ]
                item.diagnostic = "Request, wallet, transaction or expiry mismatch"
                match(item, row)
                if row["status"] in WAITING:
                    if not item.offer.reviewed:
                        item.diagnostic = "Check split and submission settings"
                        require(
                            row["autoSubmit"] is False and row["splitDetails"] is None
                        )
                        item.diagnostic = "Missing coin, vault or offer details"
                        require(
                            row.get("coinSpends")
                            and row.get("vault")
                            and row.get("offerDetails")
                        )
                        item.diagnostic = (
                            "Proposed coin, return, custody or expiry check failed"
                        )
                        review = proposal(item.vault, item.offer.intent, row)
                        item.diagnostic = "Funding coin status could not be verified"
                        await current(review.funding)
                        check()
                        item.offer.reviewed = review
                    item.pending = True
                elif row["status"] == "PROCESSING":
                    item.pending = True
                else:
                    item.diagnostic = "No reviewed and approved offer for this request"
                    require(
                        row["status"] in ("SIGNED", "SUBMITTED") and item.offer.reviewed
                    )
                    outcome = "offer_mismatch"
                    offer = row["transaction"]["offer"]
                    require(offer is not None)
                    item.diagnostic = "Signed offer did not match the approved plan"
                    signed(item.vault, item.offer.intent, item.offer.reviewed, offer)
                    await current(item.offer.reviewed.funding)
                    await selected(item)
                    check()
                    outcome = "offer_verified"
                    item.diagnostic = ""
                if item.pending and outcome == "offer_review":
                    check()
                    item.diagnostic = ""
                    item.retry = time.monotonic() + 2
                    item.checking = False
                    return owner.redirect()
    except oauth.GrantLost:
        if outcome == "offer_review":
            item.diagnostic = (
                "Chia denied the signature request readback. Do not sign or retry."
            )
    except (
        *oauth.RESPONSE_FAILURES,
        RuntimeError,
        OSError,
        zlib.error,
        AssertionError,
        ArithmeticError,
    ):
        # An ambiguous mutation is terminal. Never retry or expose exception details.
        item.checking = False
    if db.owner_checks.pop(key, None) is not item:
        return owner.redirect()
    return owner.finish(
        db,
        outcome,
        await owner.revoke(item.token),
        item.diagnostic if outcome.startswith("offer_") else "",
    )


RESULTS = {
    "offer_verified": (
        "Vault control verified by offer",
        "The signed offer matched the reviewed coins, current custody, one-time challenge and return condition. This result is only for this test. Let the offer expire. Do not share or accept it.",
    ),
    "offer_visibility": (
        "Offer access could not be confirmed",
        "Solslot stopped before requesting an offer. Check your wallet selection and permissions in Chia.",
    ),
    "offer_unknown": (
        "Offer request could not be confirmed",
        "Do not sign. Check Chia for the specific unsigned request. Solslot will not send another request.",
    ),
    "offer_review": (
        "Offer could not be verified",
        "Do not sign. Solslot could not confirm all required offer details. Check Chia for an unsigned offer. Do not share, accept or submit anything.",
    ),
    "offer_changed": (
        "Vault check stopped",
        "The time window, wallet, grant or custody could not be confirmed. Do not sign.",
    ),
    "offer_mismatch": (
        "Offer proof not verified",
        "The approval could not be matched to the complete current plan. No access granted. Do not share or accept the offer.",
    ),
}


def page(item):
    from .owner_check import utc

    heading = "Review the one-mojo offer"
    body = "Original Vault will offer 1 mojo (0.000000000001 XCH). Chia may display a one-sided offer. A required settlement condition demands the same amount back at this vault. No fees or split. Chia may reserve a larger coin or block other activity until expiry."
    action = '<button name="review" value="prepare-offer">Request one offer for review</button>'
    if item.attempted:
        heading = "Wait for the offer check"
        body = "Do not sign until Solslot confirms the proposed spend. Check again to read the same request."
        action = '<button name="review" value="check-offer">Check this offer</button>'
    if item.offer.reviewed:
        heading = "Offer ready for owner review"
        body = "Solslot checked the unsigned offer for Original Vault, including the return condition, change, zero fee and expiry. Only approve this one request in Chia if the details match. Never share or accept it."
        body += f" Chia selected {item.offer.reviewed.funding.amount:,} mojos to fund 1 mojo. Any change must return to the same vault."
        action = '<a href="https://vault.chia.net/" target="_blank" rel="noopener noreferrer">Open Chia Cloud Wallet ↗</a><button name="review" value="check-offer">Verify approved offer</button>'
    if not active(item):
        heading = "Offer check expired"
        body = "Do not sign or retry. Check your connected permissions in Chia."
        action = ""
    form = f"""<p>Expires {escape(utc(item.offer.intent.expires))}. No Private ID, payment, sale or transfer is authorized by Solslot.</p>
    <form method="post" action="{oauth.PREFIX}/select?intent=owner">{action}
    <button class="cancel" name="review" value="cancel">End this check</button></form>
    <p>Chia records a real offer if you sign. This check does not cancel it. Revoke Offer Read and Offer Create after the test.</p>"""
    return heading, body, form
