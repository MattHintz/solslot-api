"""Validate the mainnet singleton independently of the browser and OAuth grant."""

import re
from dataclasses import dataclass

from chia.types.blockchain_format.program import Program
from chia.util.bech32m import encode_puzzle_hash
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_LAUNCHER_HASH,
    SINGLETON_MOD,
    SINGLETON_MOD_HASH,
)
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia.wallet.util.curry_and_treehash import (
    calculate_hash_of_quoted_mod_hash,
    curry_and_treehash,
)
from chia_puzzles_py.programs import DELEGATED_PUZZLE_FEEDER, SINGLETON_MEMBER
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32

from . import oauth

MAINNET = bytes32.fromhex(
    "ccd5bb71183532bff220ba46c268991a3ff07eb358e8255a65c30a2dce0e5fbb"
)


def require(ok, reason="CNI_CHECK_FAILED"):
    if not ok:
        raise ValueError(reason)


def nonempty(*values):
    require(all(isinstance(v, bytes32) and v != bytes32.zeros for v in values))


def singleton_struct(launcher_id: bytes32) -> Program:
    # Keep public Mainnet reads usable by the standalone login service.
    return Program.to((SINGLETON_MOD_HASH, (launcher_id, SINGLETON_LAUNCHER_HASH)))


def primary_hash(launcher):
    member = Program.from_bytes(SINGLETON_MEMBER).curry(singleton_struct(launcher))
    feeder = Program.from_bytes(DELEGATED_PUZZLE_FEEDER).curry(member)
    return Program.to([2, 5, 7]).curry(0, feeder).get_tree_hash()


def full_hash(launcher, custody):
    return curry_and_treehash(
        calculate_hash_of_quoted_mod_hash(SINGLETON_MOD_HASH),
        singleton_struct(launcher).get_tree_hash(),
        custody,
    )


async def trace_tip(client, launcher):
    """Use a server-pinned mainnet chain reader. Custody is checked separately."""
    nonempty(launcher)
    row = await client.get_coin_record_by_name(launcher)
    require(
        row is not None
        and row.coin.name() == launcher
        and row.coin.amount == 1
        and row.coin.puzzle_hash == SINGLETON_LAUNCHER_HASH
        and row.spent,
        "bad launcher",
    )
    seen = []
    for i in range(128):
        seen.append(row)
        if not row.spent:
            break
        spend = await client.get_puzzle_and_solution(
            row.coin.name(), row.spent_block_index
        )
        require(
            spend.coin == row.coin
            and spend.puzzle_reveal.get_tree_hash() == row.coin.puzzle_hash,
            "bad parent spend",
        )
        if i:
            mod, args = Program.from_bytes(bytes(spend.puzzle_reveal)).uncurry()
            require(
                mod == SINGLETON_MOD and args.first() == singleton_struct(launcher),
                "launcher substitution",
            )
        children, _ = compute_additions_with_cost(spend, max_cost=1_000_000_000)
        odd = [c for c in children if c.amount % 2]
        require(len(odd) == 1 and odd[0].amount == 1, "broken continuity")
        child = await client.get_coin_record_by_name(odd[0].name())
        require(
            child is not None
            and child.coin == odd[0]
            and child.confirmed_block_index == row.spent_block_index,
            "unconfirmed child",
        )
        row = child
    else:
        raise ValueError("chain history exceeds limit")
    for previous in seen:
        require(
            await client.get_coin_record_by_name(previous.coin.name()) == previous,
            "chain changed",
        )
    return row.coin


SELECT = """query CniSelected($id:ID!){
 wallet(id:$id){id state custodyConfig{vaultCustodyConfig{vaultLauncherId}}
 vaultAddresses{index address puzzleHash}}
}"""


def binary(s):
    require(
        type(s) is str and re.fullmatch(r"(?:0x)?[a-fA-F0-9]{64}", s),
        "invalid commitment",
    )
    v = bytes32.fromhex(s.removeprefix("0x"))
    nonempty(v)
    return v


@dataclass(frozen=True, repr=False)
class Vault:
    wallet: str
    launcher: bytes32
    primary: bytes32
    coin: Coin


async def selected(session, wallet, chain):
    if (
        wallet not in session.granted
        or session.granted != (await oauth.grants(session.token)).keys()
    ):
        raise oauth.GrantLost
    row = (await oauth.graphql(session.token, SELECT, {"id": wallet}))["wallet"]
    require(row["id"] == wallet and row["state"] == "READY")
    launcher = binary(row["custodyConfig"]["vaultCustodyConfig"]["vaultLauncherId"])
    primary = primary_hash(launcher)
    addrs = row["vaultAddresses"]
    from .login import receiving_address, unindexed_receiver

    # An empty derivation list is distinct from an invalid one. In either
    # case the provider cannot choose a different launcher or destination.
    if addrs == []:
        receiver = await unindexed_receiver(session.token, wallet)
    else:
        receiver = receiving_address(addrs)
        require(receiver["index"] == 0)
    require(
        binary(receiver["puzzleHash"]) == primary
        and receiver["address"] == encode_puzzle_hash(primary, "xch")
    )
    tip = await chain.tip(launcher)
    require(tip.amount == 1)
    if session.granted != (await oauth.grants(session.token)).keys():
        raise oauth.GrantLost
    return Vault(wallet, launcher, primary, tip)
