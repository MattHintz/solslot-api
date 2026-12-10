"""Reconstruct the confirmed generation's native fungible-token custody."""
from chia.wallet.puzzles.singleton_top_layer_v1_1 import puzzle_for_singleton
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_vault import vault_inner, vault_module
from solslot_puzzles.vault_driver import AUTH_TYPE_BLS, one_leaf_merkle_root
from solslot_puzzles.vault_token_transfers import supported_vault_modules
from chia_rs.sized_bytes import bytes32

from .generation_coin_evidence import read_confirmed_coin
from .generation_registry_evidence import _spend
from .vault_token_support import hx, network_prefix


async def native_token_vault(
    snapshot, launcher, record, provider, pool_id, bridge_policy, *, pinned_module,
    network="testnet11",
):
    network_prefix(network)
    if snapshot["network"] != network:
        raise ValueError("The token account belongs to another network.")
    if snapshot["authType"] != "chia_bls":
        return None
    key = bytes.fromhex(snapshot["ownerPublicKey"].removeprefix("0x"))
    if snapshot["owner"].lower() != hx(key):
        raise ValueError("The enrolled owner and current vault key differ.")
    module = vault_module(network)
    if module.get_tree_hash() != pinned_module or pinned_module not in supported_vault_modules(network):
        raise ValueError("The pool's custody program cannot authorize token transfers.")
    inner = vault_inner(
        vault_launcher_id=launcher, owner_pubkey=key, auth_type=AUTH_TYPE_BLS,
        members_merkle_root=one_leaf_merkle_root(key), pool_launcher_id=pool_id,
        identity_attest_root=bytes32.from_hexstr(snapshot["vault"]["identityAttestRoot"]),
        zkpassport_bridge_policy_hash=bridge_policy, network=network,
    )
    if puzzle_for_singleton(launcher, inner).get_tree_hash() != record.coin.puzzle_hash:
        raise ValueError("The confirmed vault differs from the pool's custody program.")
    parent_id = record.coin.parent_coin_info
    parent = read_confirmed_coin(
        await provider.get_coin_record_by_name_primary(hx(parent_id)), parent_id,
    )
    if parent.spent_height != record.confirmed_height:
        raise ValueError("The vault parent differs from the current singleton.")
    spend = _spend(
        await provider.get_puzzle_and_solution_primary(hx(parent_id), parent.spent_height), parent.coin,
    )
    return SingletonTip(launcher, inner, record.coin, spend).validate()
