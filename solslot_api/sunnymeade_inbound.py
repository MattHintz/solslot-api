"""Read-only Sunnymeade Warp deposit review. No RPC, signing, persistence or order authority.

Callers must independently authenticate the owner, derive the order from server state
and obtain independent canonical reads, code and proxy provenance, and portal inclusion.
A valid deposit is only evidence of vault funding. An order still needs an authorized
offer, current unreserved inputs, signed prices, settlement and delivery proofs.
"""

import json
import re
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType

from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.condition_opcodes import ConditionOpcode
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD
from chia.wallet.util.compute_additions import compute_additions
from chia.wallet.util.curry_and_treehash import (
    calculate_hash_of_quoted_mod_hash,
    curry_and_treehash,
)
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from eth_abi import encode
from eth_utils import keccak
from solslot_puzzles.generation_registry import singleton_struct

from .generation_sols_batch_assets import active_batch_cats, require_batch_tender
from .sunnymeade_issuance.mint_preflight import GENERATION
from .sunnymeade_issuance.route_reviews import CARDS, verify

MAINNET_MODULE_HASH = bytes32.from_hexstr(
    "d981c8722ca90c4607aa522b4f57fc40c4366dc5077a099c1636c1c533ea0995"
)


def require(value, problem):
    if not value:
        raise ValueError(problem)


def hx(data):
    return "0x" + data.hex()


def checked(x, n=32):
    require(
        type(x) is str and bool(re.fullmatch(r"0x[0-9a-f]{%d}" % (2 * n), x)) and int(x, 16),
        "malformed identifier",
    )
    return bytes.fromhex(x[2:])


def integer(n, minimum=0, maximum=2**64 - 1):
    require(type(n) is int and minimum <= n <= maximum, "invalid unsigned integer")
    return n


def fingerprint(value):
    return sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


GEN = bytes32.from_hexstr(GENERATION)
PORTAL = bytes32.from_hexstr("46e2bdbbcd1e372523ad4cd3c9cf4b372c389733c71bb23450f715ba5aa56d50")
GENESIS = "0xccd5bb71183532bff220ba46c268991a3ff07eb358e8255a65c30a2dce0e5fbb"
TOLL = 10_000_000_000_000
TRANSFER = hx(keccak(text="Transfer(address,address,uint256)"))
SENT = hx(keccak(text="MessageSent(bytes32,address,bytes3,bytes32,bytes32[])"))
CALL = keccak(text="bridgeToChia(address,bytes32,uint256)")[:4]


@dataclass(frozen=True)
class Route:
    network: str
    symbol: str
    chain: int
    tag: bytes
    bridge: str
    portal: str
    contract: str
    asset: bytes32
    key: bytes32
    bridge_hash: str
    portal_hash: str
    token_hash: str

    def code_hashes(self):
        return {
            self.bridge: self.bridge_hash,
            self.portal: self.portal_hash,
            self.contract: self.token_hash,
        }


# Observed December 12. Drift requires new independent review. Matching proxy code
# alone cannot authenticate an implementation or prove an enacted settlement route.
_EVM = {
    (8453, "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"): (
        "Base",
        b"bse",
        "0x8412f06e811b858ea9edcf81a5e5882dbf70ac96",
        "0x382bd36d1de6fe0a3d9943004d3ca5ee389627ee",
        "0xaee065423a5ce7b711ed807f4d8f38894c8d75c9a97b1982c41233868268599d",
        "0x56dbeb276a89f058e02522c40e7076ff33553893ad9b7ebbf6bde56ea74f1075",
        "0xa6705a10bb756b5dea144591118be77d7af0c3eee3bf2dfe2583dcb0364fefab",
    ),
    (1, "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"): (
        "Ethereum",
        b"eth",
        "0x208b80e85dac3354dd80f72cc272297909ee81b7",
        "0x2593c582b7a24d94ba0056b493fd4048bd99fc3f",
        "0x7782d194f2304bc02970858986a129e926ace6668cab55f067e3cd17d0c7a6de",
        "0x944a981a046ab0078e5a7e84881e4566e44188e7307db45a5f5c8c88055b32dc",
        "0xd80d4b7c890cb9d6a4893e6b52bc34b56b25335cb13716e0d1d31383e6b41505",
    ),
    (1, "0xdac17f958d2ee523a2206206994597c13d831ec7"): (
        "Ethereum",
        b"eth",
        "0x208b80e85dac3354dd80f72cc272297909ee81b7",
        "0x2593c582b7a24d94ba0056b493fd4048bd99fc3f",
        "0x7782d194f2304bc02970858986a129e926ace6668cab55f067e3cd17d0c7a6de",
        "0x944a981a046ab0078e5a7e84881e4566e44188e7307db45a5f5c8c88055b32dc",
        "0xb44fb4e949d0f78f87f79ee46428f23a2a5713ce6fc6e0beb3dda78c2ac1ea55",
    ),
}


def _catalog():
    result = {}
    for card in CARDS:
        verify(card)
        row = card["binding"]
        key = row["chainId"], row["sourceToken"]
        network, tag, bridge, portal, *hashes = _EVM[key]
        require(
            row["sourceDecimals"] == 6 and row["chiaDecimals"] == 3 and key not in result, "wrong route"
        )
        result[key] = Route(
            network,
            row["symbol"],
            key[0],
            tag,
            bridge,
            portal,
            key[1],
            bytes32(checked(row["chiaAssetId"])),
            bytes32(checked(row["routeKey"])),
            *hashes,
        )
    require(result.keys() == _EVM.keys(), "incomplete deposit configuration")
    return MappingProxyType(result)


ROUTES = _catalog()
DRIVERS = {
    "portal": "ef546986145f2234667e2e6c49c31a6d71a8e97f5fa9f0fb465b51bc9b87528e",
    "erc20bridge": "8fbead6b424d0693d348da7c2ca6c8f589c76e258526e08d84eb5eeaf8302725",
}


def modules(runtime):
    """Read only the two exact source files from an operator-pinned local wallet build."""
    out = {}
    for driver, pin in DRIVERS.items():
        raw = (Path(runtime) / "drivers" / (driver + ".ts")).read_bytes()
        require(sha256(raw).hexdigest() == pin, "Warp driver drift")
        for label, code in re.findall(r'const (\w+) = "([0-9a-f]+)"', raw.decode()):
            if label in (
                "MESSAGE_COIN_PUZZLE_MOD",
                "CAT_BURNER_MOD",
                "CAT_MINTER_MOD",
                "BURN_INNER_PUZZLE_MOD",
                "BRIDGING_PUZZLE",
                "WRAPPED_TAIL_MOD",
                "CAT_MINT_AND_PAYOUT_MOD",
            ):
                out[label] = Program.from_bytes(bytes.fromhex(code))
    require(len(out) == 7, "incomplete Warp runtime")
    return out


def programs(mods, r):
    source = checked(r.bridge, 20)
    token = checked(r.contract, 20).rjust(32, b"\0")
    burn_inner = mods["BURN_INNER_PUZZLE_MOD"]
    cat = CAT_MOD.get_tree_hash()
    burner = mods["CAT_BURNER_MOD"].curry(
        cat, burn_inner.get_tree_hash(), mods["BRIDGING_PUZZLE"].get_tree_hash(), r.tag, source
    )
    first = burn_inner.curry(burner.get_tree_hash(), token)
    message = mods["MESSAGE_COIN_PUZZLE_MOD"].curry(singleton_struct(PORTAL))
    minter = mods["CAT_MINTER_MOD"].curry(
        message.get_tree_hash(),
        cat,
        mods["WRAPPED_TAIL_MOD"].get_tree_hash(),
        mods["CAT_MINT_AND_PAYOUT_MOD"].get_tree_hash(),
        Program.to(burner.get_tree_hash()).get_tree_hash(),
        burn_inner.get_tree_hash(),
        r.tag,
        source,
    )
    tail = mods["WRAPPED_TAIL_MOD"].curry(minter.get_tree_hash(), first.get_tree_hash())
    require(tail.get_tree_hash() == r.asset, "wrong derived CAT")
    return message, minter, tail


def singleton_hash(launcher, inner):
    quoted = calculate_hash_of_quoted_mod_hash(SINGLETON_MOD.get_tree_hash())
    return curry_and_treehash(quoted, Program.to(singleton_struct(launcher)).get_tree_hash(), inner)


def receiver(launcher):
    mod = MAINNET_MODULE_HASH
    return curry_and_treehash(
        calculate_hash_of_quoted_mod_hash(mod),
        Program.to(mod).get_tree_hash(),
        Program.to(singleton_struct(bytes32(checked(launcher)))).get_tree_hash(),
    )


def units(gross):
    # bridgeToChia takes thousandths. ERC-20 Transfer is in millionths.
    integer(gross, 2000)
    require(gross % 1000 == 0, "precision loss")
    milli = gross // 1000
    return milli, milli - max(1, milli * 30 // 10000)


def gross_for_target(target):
    integer(target, 1)
    lo, hi = 2, (target * 10_000 + 9969) // 9970 + 2
    while lo < hi:
        mid = (lo + hi) // 2
        if mid - max(1, mid * 30 // 10000) >= target:
            hi = mid
        else:
            lo = mid + 1
    amount = lo * 1000
    require(units(amount)[1] == target, "unreachable target")
    return amount


@dataclass(frozen=True)
class Deposit:
    """Server-selected deposit to review, never a customer payment authorization."""

    reference: str
    generation: str
    owner_kind: str
    launcher: str
    chain: int
    token: str
    asset: str
    payer: str
    gross_micro: int
    source_tx: str

    def route(self):
        checked(self.reference)
        checked(self.source_tx)
        checked(self.launcher)
        checked(self.payer, 20)
        checked(self.token, 20)
        require(
            self.generation == hx(GEN) and self.owner_kind == "chia_bls", "wrong generation or vault"
        )
        r = ROUTES.get((integer(self.chain, 1), self.token))
        require(r and self.asset == hx(r.asset), "unsupported chain, contract or asset")
        require(self.payer not in (r.bridge, r.portal, r.contract), "invalid payer")
        units(self.gross_micro)
        return r


def expected_wire(intent, r, inner, minter):
    gross_milli, net = units(intent.gross_micro)
    payload = [checked(r.contract, 20).rjust(32, b"\0"), bytes(inner), net.to_bytes(32, "big")]
    calldata = CALL + encode(["address", "bytes32", "uint256"], [r.contract, inner, gross_milli])
    data = encode(
        ["address", "bytes3", "bytes32", "bytes32[]"],
        [r.bridge, b"xch", minter.get_tree_hash(), payload],
    )
    return hx(calldata), hx(data), payload


def verify_source(intent, r, inner, minter, s):
    """Canonicalized RPC values from the transaction, receipt and historical block reads."""
    number = integer(s["block"], 1)
    checked(s["blockHash"])
    require(
        s["canonicalHash"] == s["blockHash"]
        and number <= integer(s["finalized"], 1) <= integer(s["tipBlock"], 1),
        "source not finalized",
    )
    require(s["sourceCodeHashes"] == s["currentCodeHashes"] == r.code_hashes(), "contract drift")
    require(
        integer(s["chainId"]) == r.chain
        and s["hash"] == intent.source_tx
        and s["from"] == intent.payer
        and s["to"] == r.bridge
        and integer(s["status"]) == 1,
        "source transaction",
    )
    require(
        integer(s["value"]) == integer(s["messageToll"]) == TOLL
        and integer(s["tipBps"]) == 30
        and integer(s["decimals"]) == 6
        and s["mintPuzzleHash"] == hx(minter.get_tree_hash()),
        "bridge parameters",
    )
    if r.tag == b"bse":
        require(s["originContract"] == "0x4200000000000000000000000000000000000015", "wrong L1 reader")
        depth = integer(s["l1OriginTip"], 1) - integer(s["l1OriginAtSource"], 1)
    else:
        depth = integer(s["tipBlock"], 1) - number
    require(depth >= 64, "source depth")
    calldata, data, payload = expected_wire(intent, r, inner, minter)
    require(s["input"] == calldata, "bridge input")
    events = []
    payer_debits = []
    seen = set()
    require(type(s["logs"]) is list and 1 <= len(s["logs"]) <= 256, "receipt log set")
    for log in s["logs"]:
        checked(log["address"], 20)
        index = integer(log["logIndex"])
        require(
            index not in seen
            and log["removed"] is False
            and log["transactionHash"] == s["hash"]
            and log["blockHash"] == s["blockHash"]
            and integer(log["blockNumber"]) == number,
            "receipt log identity",
        )
        seen.add(index)
        topics = log["topics"]
        require(type(topics) is list and len(topics) <= 4, "topics")
        for topic in topics:
            require(type(topic) is str and re.fullmatch(r"0x[0-9a-f]{64}", topic), "invalid topic")
        if log["address"] == r.portal and topics[:1] == [SENT]:
            require(len(topics) == 2 and log["data"] == data, "Warp event")
            events.append((index, checked(topics[1])))
        if log["address"] == r.contract and topics[:1] == [TRANSFER]:
            require(len(topics) == 3, "transfer encoding")
            if topics[1] == hx(encode(["address"], [intent.payer])):
                require(
                    topics[2] == hx(encode(["address"], [r.bridge]))
                    and log["data"] == hx(encode(["uint256"], [intent.gross_micro])),
                    "token debit",
                )
                payer_debits.append(index)
    require(len(events) == len(payer_debits) == 1, "expected one debit and one message")
    return events[0], payload


def reconstruct(mods, r, parts, inner, nonce, payload, portal_parent, portal_inner, funding_id):
    """Rebuild the actual Warp message, minter and first CAT spend in memory.
    No offer, signatures, private keys or spend bundle are produced.
    """
    message, minter, tail = parts
    amount = uint64(int.from_bytes(payload[-1], "big"))
    portal_coin = Coin(portal_parent, singleton_hash(PORTAL, portal_inner), uint64(1))
    mp = message.curry(
        (r.tag, nonce),
        checked(r.bridge, 20),
        minter.get_tree_hash(),
        Program.to(payload).get_tree_hash(),
    )
    msg = Coin(portal_coin.name(), mp.get_tree_hash(), uint64(0))
    mint = Coin(funding_id, minter.get_tree_hash(), amount)
    mint_sol = Program.to([nonce, payload, minter.get_tree_hash(), mint.name(), msg.parent_coin_info])
    msg_sol = Program.to([(mint.parent_coin_info, amount), (portal_parent, portal_inner), msg.name()])
    eve_inner = mods["CAT_MINT_AND_PAYOUT_MOD"].curry(inner)
    eve_puzzle = construct_cat_puzzle(CAT_MOD, r.asset, eve_inner)
    eve = Coin(mint.name(), eve_puzzle.get_tree_hash(), amount)
    eve_sol = Program.to(
        [
            [tail, amount, mint.parent_coin_info],
            [],
            eve.name(),
            [eve.parent_coin_info, eve.puzzle_hash, amount],
            [eve.parent_coin_info, eve_inner.get_tree_hash(), amount],
            0,
            0,
        ]
    )
    payout = Coin(
        eve.name(), construct_cat_puzzle(CAT_MOD, r.asset, inner).get_tree_hash_precalc(inner), amount
    )
    spends = [
        make_spend(coin, puzzle, solution)
        for coin, puzzle, solution in (
            (msg, mp, msg_sol),
            (mint, minter, mint_sol),
            (eve, eve_puzzle, eve_sol),
        )
    ]
    # The message and minter must explicitly cross-acknowledge one another.
    for spend, peer in ((spends[0], mint), (spends[1], msg)):
        conditions = (
            Program.from_bytes(bytes(spend.puzzle_reveal))
            .run(Program.from_bytes(bytes(spend.solution)))
            .as_python()
        )
        require(
            [ConditionOpcode.ASSERT_MY_COIN_ID.value, spend.coin.name()] in conditions
            and [ConditionOpcode.CREATE_COIN_ANNOUNCEMENT.value, peer.name()] in conditions
            and [
                ConditionOpcode.ASSERT_COIN_ANNOUNCEMENT.value,
                sha256(peer.name() + spend.coin.name()).digest(),
            ]
            in conditions,
            "message conditions",
        )
        if spend == spends[0]:
            require(
                [ConditionOpcode.ASSERT_MY_PARENT_ID.value, portal_coin.name()] in conditions,
                "portal singleton",
            )
    require(list(compute_additions(spends[1])) == [eve], "minter outputs")
    require(list(compute_additions(spends[2])) == [payout], "eve outputs")
    # Check the reconstructed CAT parent and its exact reveal before matching
    # both against the independent readers. This never creates a spendable input.
    parent = spends[2]
    reveal = Program.from_bytes(bytes(parent.puzzle_reveal))
    mod, curried = reveal.uncurry()
    require(
        parent.coin.name() == payout.parent_coin_info
        and reveal.get_tree_hash() == parent.coin.puzzle_hash
        and mod == CAT_MOD
        and curried == Program.to([CAT_MOD.get_tree_hash(), r.asset, eve_inner]),
        "CAT lineage",
    )
    return portal_coin, spends, payout


def coin_view(coin):
    return dict(
        id=hx(coin.name()),
        parent=hx(coin.parent_coin_info),
        puzzle=hx(coin.puzzle_hash),
        amount=int(coin.amount),
    )


def spend_view(spend):
    return dict(
        coin=coin_view(spend.coin),
        revealHash=sha256(bytes(spend.puzzle_reveal)).hexdigest(),
        solutionHash=sha256(bytes(spend.solution)).hexdigest(),
    )


def verify_claim(mods, r, parts, inner, nonce, payload, c):
    require(
        c["network"] == "mainnet" and c["genesis"] == GENESIS and c["synced"] is True, "Chia network"
    )
    height = integer(c["height"], 1)
    require(
        integer(c["peak"], 1) - height >= 32 and c["blockHash"] == c["canonicalHash"],
        "Chia depth or fork",
    )
    checked(c["blockHash"])
    require(c["portalLauncher"] == hx(PORTAL), "wrong Chia portal")
    portal, spends, payout = reconstruct(
        mods,
        r,
        parts,
        inner,
        nonce,
        payload,
        *[bytes32(checked(c[k])) for k in ("portalParent", "portalInner", "fundingId")],
    )
    require(c["portalCoin"] == hx(portal.name()), "portal lineage")
    # The zero-value message may already have been created in an earlier block.
    require(
        integer(c["messageCreated"], 1) <= height
        and integer(c["portalSpent"], 1) == c["messageCreated"],
        "message creation height",
    )
    require(c["messageBlock"] == c["canonicalMessageBlock"], "orphaned portal block")
    checked(c["messageBlock"])
    require((c["messageBlock"] == c["blockHash"]) == (c["messageCreated"] == height), "message block")
    for name, spend in zip(("message", "minter", "eve"), spends, strict=True):
        row = c[name]
        require(
            integer(row["spentHeight"], 1) == height and row["block"] == c["blockHash"],
            "claim spend height",
        )
        require(
            integer(row["createdHeight"], 1) == (c["messageCreated"] if name == "message" else height),
            "unexpected spend origin",
        )
        require(
            fingerprint(row["observed"]) == fingerprint(spend_view(spend)),
            "mismatched " + name + " spend",
        )
    require(
        integer(c["confirmed"], 1) == height
        and c["spent"] is False
        and c["reserved"] is False
        and fingerprint(c["payout"]) == fingerprint(coin_view(payout)),
        "payout not available",
    )
    return hx(payout.name()), hx(spends[0].coin.name())


@dataclass(frozen=True)
class Observation:
    reference: str
    generation: str
    launcher: str
    chain: int
    token: str
    payer: str
    source_tx: str
    log_index: int
    source_height: int
    source_block: str
    nonce: str
    message_coin: str
    payout_coin: str
    message_height: int
    message_block: str
    payout_height: int
    payout_block: str
    asset: str
    gross_micro: int
    credited_milli: int

    @property
    def id(self):
        return fingerprint(["offline-vault-observation-v1", vars(self)])


def _observe(intent, views, *, now, runtime):
    """Two *server-selected* independent readers, indexed by primary and witness.
    Inputs are normalized observations, never browser claims. Independence and chain
    canonicality need real server adapters. No caller-supplied evidence authorizes money.
    """
    integer(now, 1)
    require(type(intent) is Deposit, "deposit review required")
    r = intent.route()
    mods = modules(runtime)
    parts = programs(mods, r)
    inner = receiver(intent.launcher)
    require(type(views) is dict and set(views) == {"primary", "witness"}, "missing independent read")
    results = []
    require(
        all(type(v) is dict for v in views.values())
        and all(views["primary"][k] is not views["witness"][k] for k in ("source", "chia")),
        "shared observations",
    )
    for name in ("primary", "witness"):
        view = views[name]
        require(0 <= now - integer(view["observed"], 1) <= 60, "stale observation")
        s, c = view["source"], view["chia"]
        (index, nonce), payload = verify_source(intent, r, inner, parts[1], s)
        payout, message = verify_claim(mods, r, parts, inner, nonce, payload, c)
        results.append(
            Observation(
                intent.reference,
                intent.generation,
                intent.launcher,
                r.chain,
                r.contract,
                intent.payer,
                intent.source_tx,
                index,
                s["block"],
                s["blockHash"],
                hx(nonce),
                message,
                payout,
                c["messageCreated"],
                c["messageBlock"],
                c["height"],
                c["blockHash"],
                hx(r.asset),
                intent.gross_micro,
                units(intent.gross_micro)[1],
            )
        )
    require(results[0].id == results[1].id, "independent observations disagree")
    return results[0]


def _validated_observation(intent, views, *, now, runtime):
    """Fail closed on absent fields or non-canonical values. Never return a partial result."""
    try:
        return _observe(intent, views, now=now, runtime=runtime)
    except (KeyError, TypeError, AttributeError, OverflowError, IndexError) as ex:
        raise ValueError("incomplete normalized evidence") from ex


def _review_deposit(
    intent, views, *, runtime, settings, pool, routes, price_round, now, expiry, required_milli
):
    """Non-authoritative handoff into the existing SOLS CAT policy, never payment.
    The production matcher must verify signed prices, actual unspent offer inputs,
    buyer minimum, terms, inventory and delivery independently at the time of spend.
    """
    result = _validated_observation(intent, views, now=now, runtime=runtime)
    r = intent.route()
    require(
        r
        and result.asset == hx(r.asset)
        and result.generation == hx(GEN)
        and pool.generation == GEN
        and settings.network == "mainnet",
        "wrong policy scope",
    )
    routes = tuple(routes)
    related = [a for a in routes if a.active and (a.route_id == r.key or a.asset_id == r.asset)]
    require(
        len(related) == 1 and related[0].route_id == r.key and related[0].asset_id == r.asset,
        "no unique exact governed route",
    )
    approved = active_batch_cats(settings, pool, routes)
    require_batch_tender(r.asset, approved, price_round)
    require(
        type(price_round.asset_decimals) is int
        and price_round.network == "mainnet"
        and integer(price_round.valid_from, 1)
        <= integer(now, 1)
        < integer(expiry, 1)
        <= integer(price_round.valid_until, 1),
        "price window",
    )
    # One whole unit, including the technology fee once. Round up in CAT units.
    rate = integer(price_round.price_usd_minor_per_asset, 1)
    require(integer(required_milli, 1) == (75750 * 1000 + rate - 1) // rate, "whole-deed quote changed")
    require(
        integer(result.credited_milli, 1) >= integer(required_milli, 1), "insufficient confirmed units"
    )
    return dict(
        reviewOnly=True,
        observation=result.id,
        asset=result.asset,
        payout=result.payout_coin,
        creditedMilli=result.credited_milli,
        remainingMilli=result.credited_milli - required_milli,
        route=hx(r.key),
        paymentAuthorized=False,
        orderCreated=False,
    )


def review_deposit(
    intent, views, *, runtime, settings, pool, routes, price_round, now, expiry, required_milli
):
    """Compare one deposit with the current one-deed review. Never returns a spend authorization."""
    try:
        return _review_deposit(
            intent,
            views,
            runtime=runtime,
            settings=settings,
            pool=pool,
            routes=routes,
            price_round=price_round,
            now=now,
            expiry=expiry,
            required_milli=required_milli,
        )
    except (KeyError, TypeError, AttributeError, OverflowError, IndexError, OSError) as exc:
        raise ValueError("missing or invalid deposit evidence") from exc
