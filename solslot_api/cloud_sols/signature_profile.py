"""Read-only comparisons for an unsigned funding spend. Never issue consent."""

import re
from hashlib import sha256

from chia.consensus.condition_tools import pkm_pairs_for_conditions_dict
from chia.types.condition_opcodes import ConditionOpcode
from chia.types.condition_with_args import ConditionWithArgs
from chia.util.errors import ConsensusError
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    DEFAULT_HIDDEN_PUZZLE_HASH,
    calculate_synthetic_public_key,
)
from chia_rs import G1Element

from . import oauth
from . import offer_control as control
from .vault import MAINNET, binary, require

P = control.P
MESSAGES = """query SolslotExistingSigningData($id:ID!){
 signatureRequest(id:$id){id status wallet{id} transaction{id state}
 messages{curve publicKey message signed}}
}"""
CUSTODY = """query SolslotActiveCustodyKeys($id:ID!){
 wallet(id:$id){id state custodyConfig{vaultCustodyConfig{
 vaultLauncherId custodyKeys(first:32){pageInfo{hasNextPage} edges{node{curve publicKey}}}
 }}}
}"""
FAIL = (
    ValueError,
    TypeError,
    AttributeError,
    IndexError,
    KeyError,
    RuntimeError,
    OverflowError,
    ConsensusError,
)
CURVES = ("BLS12_381", "WEBAUTHN", "SECP256R1", "SECP256K1")


def raw(s):
    require(type(s) is str and re.fullmatch(r"(?:0x)?(?:[a-fA-F0-9]{2}){0,2048}", s))
    return bytes.fromhex(s.removeprefix("0x"))


def fingerprint(b):
    return sha256(b).hexdigest()[:16]


def signing_pair(coin, row):
    op, pk, msg = (x.as_atom() for x in row.as_iter())
    require(
        op == ConditionOpcode.AGG_SIG_ME.value and len(pk) == 48 and len(msg) <= 1024
    )
    require(bytes(row) == bytes(P([50, pk, msg])))
    key = G1Element.from_bytes(pk)
    require(key != G1Element() and bytes(key) == pk)
    opcode = ConditionOpcode.AGG_SIG_ME
    [(pub, full)] = pkm_pairs_for_conditions_dict(
        {opcode: [ConditionWithArgs(opcode, [pk, msg])]}, coin, MAINNET
    )
    require(pub == key and full == msg + coin.name() + MAINNET)
    return pk, msg, full


def message_kind(msg, v, coin, rows, vault_hash, custody):
    clean = [x for x in rows[1:] if x.first().as_int() != 50]
    hashes = [
        (b"", "empty"),
        (b"\x00", "zero byte"),
        (bytes(32), "zero hash"),
        (coin.name(), "funding coin ID"),
        (coin.parent_coin_info, "funding parent"),
        (v.coin.name(), "vault coin ID"),
        (v.launcher, "vault launcher"),
        (v.coin.puzzle_hash, "vault puzzle hash"),
        (custody, "custody hash"),
        (v.primary, "funding puzzle hash"),
        (MAINNET, "genesis"),
        (control.OFFER_MOD_HASH, "settlement puzzle hash"),
        (P((1, clean)).get_tree_hash(), "funding program excluding signature"),
        (P(clean).get_tree_hash(), "conditions excluding signature"),
        (P((1, rows[1:])).get_tree_hash(), "funding delegated hash"),
        (vault_hash, "vault delegated hash"),
    ]
    for r in clean:
        if r.first().as_int() in (60, 63):
            hashes.append(
                (
                    r.at("rf").as_atom(),
                    "challenge" if r.first().as_int() == 60 else "return assertion",
                )
            )
    for value, label in hashes:
        if value == msg:
            return label
    for value, label in hashes:
        if sha256(value).digest() == msg:
            return "SHA256 of " + label
    return "unclassified"


def collect(v, coin, conditions, vp, vs, custody):
    found = [(i, x) for i, x in enumerate(conditions) if x.first().as_int() == 50]
    require(0 < len(found) <= 4)
    vh = vp.get_tree_hash()
    expected = P(
        (
            1,
            [
                [51, custody, 1],
                [66, 23, P((1, conditions[1:])).get_tree_hash(), coin.name()],
            ],
        )
    )
    canonical = vp == expected and vs == P([])
    entries = []
    for i, row in found:
        pk, msg, full = signing_pair(coin, row)
        meaning = message_kind(msg, v, coin, conditions, vh, custody)
        position = "last" if i == len(conditions) - 1 else "position " + str(i + 1)
        entry = f"AGG_SIG_ME {position} · key SHA256 {fingerprint(pk)} · payload {meaning} ({len(msg)} bytes) · signing message SHA256 {fingerprint(full)}"
        if not canonical:
            entry += " · noncanonical vault program or solution"
        if pk == bytes(G1Element.generator()):
            entry += " · standard G1 generator"
        entries.append((pk, msg, full, entry))
    return entries, vh


def curves(rows):
    return (
        ", ".join(
            curve + " " + str(sum(x["curve"] == curve for x in rows))
            for curve in CURVES
            if any(x["curve"] == curve for x in rows)
        )
        or "none"
    )


def signing_labels(data, v, request, tx, entries, vh):
    r = data["signatureRequest"]
    require(
        r["id"] == request
        and r["wallet"] == {"id": v.wallet}
        and r["status"] in control.WAITING
    )
    require(r["transaction"] == {"id": tx, "state": "UNSIGNED"})
    rows = r["messages"]
    require(type(rows) is list and len(rows) <= 64)
    labels = []
    puzzle = vh + v.coin.puzzle_hash
    bound = vh + v.coin.name()
    for item in rows:
        require(item["curve"] in CURVES and type(item["signed"]) is bool)
        pk, content = raw(item["publicKey"]), raw(item["message"])
        if item["curve"] == "BLS12_381":
            for j, (key, msg, full, _) in enumerate(entries, 1):
                if key == pk:
                    kind = (
                        "full message"
                        if content == full
                        else "raw payload"
                        if content == msg
                        else "different message"
                    )
                    labels.append(
                        f"funding key {j} listed with "
                        + kind
                        + (" signed" if item["signed"] else " pending")
                    )
        for candidate, kind in (
            (puzzle, "puzzle"),
            (bound + MAINNET, "coin with genesis"),
            (bound, "coin"),
            (vh, "delegated"),
        ):
            if content == candidate or content == sha256(candidate).digest():
                labels.append(
                    item["curve"]
                    + " vault "
                    + kind
                    + (" digest" if content != candidate else " message")
                    + (" signed" if item["signed"] else " pending")
                )
    if not any(x.startswith("funding key ") for x in labels):
        labels.append("funding key absent from listed requests")
    return "listed " + curves(rows) + " · " + " · ".join(dict.fromkeys(labels))


def custody_labels(data, v, entries):
    wallet = data["wallet"]
    require(wallet["id"] == v.wallet and wallet["state"] == "READY")
    config = wallet["custodyConfig"]["vaultCustodyConfig"]
    require(binary(config["vaultLauncherId"]) == v.launcher)
    page = config["custodyKeys"]
    require(page["pageInfo"]["hasNextPage"] is False and len(page["edges"]) <= 32)
    rows = [x["node"] for x in page["edges"]]
    keys = []
    for row in rows:
        require(row["curve"] in CURVES)
        if row["curve"] == "BLS12_381":
            pk = G1Element.from_bytes(raw(row["publicKey"]))
            require(pk != G1Element())
            keys.append(pk)
    synthetic = [
        bytes(calculate_synthetic_public_key(k, DEFAULT_HIDDEN_PUZZLE_HASH))
        for k in keys
    ]
    labels = ["active custody " + curves(rows)]
    for j, (pk, _, _, _) in enumerate(entries, 1):
        kind = (
            "matches active BLS"
            if any(pk == bytes(k) for k in keys)
            else "matches synthetic active BLS"
            if pk in synthetic
            else "no direct or synthetic active BLS match"
        )
        labels.append(f"key {j} " + kind)
    return " · ".join(labels)


async def compare(token, v, request, tx, profile):
    entries, vh = profile
    result = [
        f"{len(entries)} funding signature condition(s)",
        *(e[3] for e in entries),
    ]
    for query, identity, fn, kind in [
        (
            MESSAGES,
            request,
            lambda d: signing_labels(d, v, request, tx, entries, vh),
            "signing data",
        ),
        (CUSTODY, v.wallet, lambda d: custody_labels(d, v, entries), "active custody"),
    ]:
        try:
            data = await oauth.graphql(token, query, {"id": identity})
            result.append(fn(data))
        except oauth.GrantLost:
            result.append(kind + " access refused")
            break
        except (*FAIL, *oauth.RESPONSE_FAILURES):
            result.append(kind + " unavailable or changed")
    return " · ".join([*result, "comparison only"])
