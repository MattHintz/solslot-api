import hashlib
import json
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx

from solslot_api.generation_sols_batch_assets import MAINNET_SOLS_TENDERS
from solslot_api.generation_sols_batches import (
    external_inputs,
    parse_signed_order,
    verify_order_signature,
)
from solslot_api.sunnymeade_sols import COLLECTION, GENERATION, SOLS
from solslot_api.sunnymeade_value import SUBTOTAL_MINOR

from . import oauth
from .vault import MAINNET, binary, require

BASE_USDC = "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d"
BASE_PROFILE = "base-usdc-v1"
TOKENS = {
    BASE_USDC: "Base USDC",
    "0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e": "Ethereum USDC",
    "0x634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c": "Ethereum USDT",
}
require(TOKENS.keys() == MAINNET_SOLS_TENDERS and GENERATION == oauth.GENERATION)
BALANCE = """query CniSpendable($id:ID!,$asset:String!){
 wallet(id:$id){id state asset(assetHash:$asset){assetHash spendableAmount}}
}"""
MAKE = """mutation CniSolsReview($input:CreateOfferInput!){
 createOffer(input:$input){offer{id} signatureRequest{id status autoSubmit wallet{id} transaction{id}}}
}"""
READ = """query CniSolsReviewStatus($id:ID!){
 signatureRequest(id:$id){id status autoSubmit wallet{id}
 transaction{id offer{id wallet{id} state isCreator isRequestOnly bech32}}}
}"""


@dataclass(frozen=True, repr=False)
class Terms:
    asset: str
    paid: int
    received: int
    expiry: int
    snapshot: str

    def check(self, now):
        require(
            self.asset in TOKENS
            and all(
                type(x) is int and 0 < x < 2**64 for x in (self.paid, self.received)
            )
            and type(self.expiry) is int
            and now < self.expiry <= now + 46
            and self.snapshot
        )

    def offer(self, vault, now):
        self.check(now)
        return {
            "input": {
                "walletId": vault.wallet,
                # The verified primary may have no indexed entry. Use Chia's
                # default primary without referencing an absent derivation.
                "offered": [{"assetHash": self.asset[2:], "amount": str(self.paid)}],
                "requested": [{"assetHash": SOLS.hex(), "amount": str(self.received)}],
                "autoSubmit": False,
                "splitInputCoins": False,
                "fee": "0",
                "expiresAt": datetime.fromtimestamp(self.expiry, UTC)
                .isoformat()
                .replace("+00:00", "Z"),
            }
        }


async def enough(session, vault, quote):
    node = (
        await oauth.graphql(
            session.token, BALANCE, {"id": vault.wallet, "asset": quote.asset[2:]}
        )
    )["wallet"]
    require(node["id"] == vault.wallet and node["state"] == "READY")
    a = node["asset"]
    if a is None:
        return False
    require(a["assetHash"] == quote.asset[2:])
    return units(a["spendableAmount"], zero=True) >= quote.paid


def units(raw, zero=False):
    # GraphQL BigInt can also be delivered as a decimal string.
    require(type(raw) in (str, int) and re.fullmatch(r"0|[1-9][0-9]{0,19}", str(raw)))
    n = int(raw)
    require((zero or n > 0) and n < 2**64)
    return n


def published_quotes(doc, now):
    """Use only the public snapshot of the authenticated, jointly approved order book."""
    require(
        doc["network"] == "mainnet"
        and doc["purpose"] == "MAINNET"
        and doc["enabled"] is True
        and doc["generationId"] == GENERATION
        and doc["solsAssetId"] == "0x" + SOLS.hex()
        and doc["identityRequiredForSols"] is False
        and doc["solsDecimals"] == 3
        and (doc["feeBps"], doc["sgtFeeBps"], doc["protocolFeeBps"]) == (100, 30, 70)
    )
    cat = doc["catalog"]
    checked, end = cat["lastCheckedAt"], cat["validUntil"]
    require(
        cat["ready"] is True
        and cat["errorCode"] is None
        and cat["generationId"] == GENERATION
        and type(checked) is int
        and type(end) is int
        and 0 <= now - checked <= 45
        and now < end <= checked + 46
        and cat["nativePaymentReady"] is False
    )
    # Only the order service can select the separately attested Base release.
    # Missing tenders in a joint release must keep checkout closed.
    if "paymentProfile" in doc:
        require(doc["paymentProfile"] == BASE_PROFILE)
        tenders = (BASE_USDC,)
    else:
        tenders = tuple(TOKENS)
    assets = cat["approvedPaymentAssets"]
    require(
        len(assets) == len(tenders)
        and {r["assetId"] for r in assets if r["decimals"] == 3} == set(tenders)
    )
    inv = cat["inventory"]
    require(
        isinstance(inv, list)
        and inv
        and all(
            row["collectionId"] == "0x" + COLLECTION.hex()
            and units(row["subtotalUsdMinor"]) == SUBTOTAL_MINOR
            for row in inv
        )
    )
    ref = cat["deedReference"]
    amounts = ref["paymentAtomicByAsset"]
    require(
        amounts.keys() == set(tenders) and ref["rateBasis"] in ("INITIAL", "RESERVE")
    )
    snapshot = hashlib.sha256(
        json.dumps(
            [GENERATION, tenders, inv, ref], sort_keys=True, separators=(",", ":")
        ).encode()
    ).hexdigest()
    return tuple(
        Terms(
            asset,
            units(amounts[asset]),
            units(ref["wholeDeedSolsAtomic"]),
            end,
            snapshot,
        )
        for asset in tenders
    )


async def published():
    async with httpx.AsyncClient(
        timeout=5, trust_env=False, follow_redirects=False
    ) as h:
        r = await h.get(
            oauth.ORIGIN + "/protocol-api/mainnet/sols/batches/status",
            headers={"Cache-Control": "no-cache"},
        )
        require(r.status_code == 200 and len(r.content) < 1_000_000)
        return r.json()


class Market:
    def __init__(self, chain, source=published):
        self.chain, self.source = chain, source

    async def quotes(self):
        doc = await self.source()
        return published_quotes(doc, int(time.time()))

    async def recheck(self, q):
        (current,) = [v for v in await self.quotes() if v.asset == q.asset]
        q.check(int(time.time()))
        require(
            (current.paid, current.received, current.snapshot)
            == (q.paid, q.received, q.snapshot)
            and current.expiry >= q.expiry
        )

    async def review(self, q, vault, encoded):
        require(type(encoded) is str and 10 <= len(encoded) <= 2_000_000)
        offer = inspect(encoded, q, vault, int(time.time()))
        for c in external_inputs(offer):
            row = await self.chain.get_coin_record_by_name(c.name())
            require(row.coin == c and row.confirmed_block_index > 0 and not row.spent)
        await self.recheck(q)
        return (
            "0x" + hashlib.sha256(bytes(binary(GENERATION)) + bytes(offer)).hexdigest()
        )


def inspect(encoded, q, vault, now):
    """Non-broadcast inspection of the exact maker offer. Require CAT change back to the same vault."""
    q.check(now)
    asset = binary(q.asset)
    offer = parse_signed_order(encoded)
    from solslot_puzzles.cni_cat_order import review_cat_controller

    require(
        offer.get_offered_amounts() == {asset: q.paid}
        and offer.get_requested_amounts() == {SOLS: q.received}
    )
    require(offer.absolute_valid_times_ban_relatives().max_time == q.expiry)
    require(
        review_cat_controller(
            offer, binary(GENERATION), SOLS, asset, vault.launcher, vault.primary
        )
        == vault.coin
    )
    verify_order_signature(offer, additional_data=bytes(MAINNET))
    return offer
