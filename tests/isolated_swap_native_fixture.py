"""Build an exchange test vector from the exact two confirmed transfer children.

The coordinated protocol checkout supplies its synthetic pool/statutes fixtures. The
asset, vault, beneficiary, coin lineage and signed network effects are checked by
its real CLVM builders. This fixture supplies native reads, not a public node.
"""

from dataclasses import replace
from pathlib import Path

from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import lineage_proof_for_coinsol
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
import solslot_puzzles
import tests as api_tests
from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_sols_reserve import reserve_inner
from solslot_puzzles.pool_economics_v2 import deed_metadata_commitment
from solslot_puzzles.sols_pool_v4 import prepare_deed_to_sols
from solslot_puzzles.sols_swap_v4_driver import prepare_unsigned_deed_to_sols_swap
from solslot_puzzles.vault_sols_v1 import puzzle_for_vault_sols_cat, puzzle_for_vault_sols_inner


def quote_after_transfer(chain, signed_transfer, expires, now, monkeypatch):
    from solslot_puzzles.vault_driver import puzzle_for_p2_vault
    from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD_HASH, SINGLETON_LAUNCHER_HASH

    protocol_tests = Path(solslot_puzzles.__file__).resolve().parent.parent / "tests"
    monkeypatch.setattr(api_tests, "__path__", [*api_tests.__path__, str(protocol_tests)])
    from tests import test_sols_swap_v4_driver as driver, test_generation_statutes_settlement as statutes

    vault = chain["recipient"]
    deed = chain["deed"]
    vault = vault.advanced(next(s for s in signed_transfer.coin_spends if s.coin == vault.coin), vault.inner)
    held = deed.advanced(
        next(s for s in signed_transfer.coin_spends if s.coin == deed.coin),
        puzzle_for_p2_vault(vault.launcher_id),
    )
    fields = list(vault.inner.uncurry()[1].as_iter())
    pool_id, bridge = bytes32(fields[7].as_atom()), bytes32(fields[5].as_atom())
    collection = replace(driver.COLLECTION, valid_after=now - 600, valid_until=now + 3600)
    config = replace(
        driver.CONFIG,
        pool_launcher_id=pool_id,
        deed_launcher_puzzle_hash=deed.launcher_puzzle.get_tree_hash(),
        permanent_rules=replace(driver.RULES, zkpassport_policy_hash=bridge),
    )
    commitment = deed_metadata_commitment(
        deed.launcher_id, driver.PAR_VALUE, 1, driver.PROPERTY_ID, collection.collection_id, driver.SHARE_PPM
    )
    # Only protocol test factories are parameterized. The application read, signature,
    # consensus and custody implementations are unmodified.
    for module in (driver, statutes):
        monkeypatch.setattr(module, "CONFIG", config)
        monkeypatch.setattr(module, "COLLECTION", collection)
    for name, value in dict(
        POOL_LAUNCHER=pool_id,
        VAULT_LAUNCHER=vault.launcher_id,
        DEED_LAUNCHER=deed.launcher_id,
        IDENTITY_ROOT=bytes32(fields[4].as_atom()),
        DEED_COMMITMENT=commitment,
        QUOTE_EXPIRES=expires,
    ).items():
        monkeypatch.setattr(driver, name, value)
    original_seed = statutes.b32
    monkeypatch.setattr(
        statutes, "b32", lambda seed: chain["generation"] if seed == 221 else original_seed(seed)
    )
    pool, authority, statute_coin, statute_lineage = statutes.source(restricted=True)
    assert pool.generation == chain["generation"]
    reserve = reserve_inner(
        generation=pool.generation,
        registry_id=pool.registry_id,
        pool_id=pool.launcher_id,
        component_id=pool.component_id,
        pool_kernel_version=2,
    )
    pool = replace(pool, permanent=replace(pool.permanent, reserve_puzzle_hash=reserve.get_tree_hash()))
    config = pool.config()
    args = driver._reverse_arguments(
        auth_type=3,
        owner_pubkey=fields[1].as_atom(),
        parameters=authority.statutes.economic_parameters(),
        config=config,
        statutes_state=authority.statutes.economic_view(),
    )
    cat = construct_cat_puzzle(CAT_MOD, config.permanent_rules.sols_tail_hash, reserve)
    parent = Coin(driver.b32(229), cat.get_tree_hash(), 1)
    args.update(
        statutes_coin=statute_coin,
        statutes_lineage_proof=statute_lineage,
        statutes_source=authority,
        reserve_inner_puzzle=reserve,
        reserve_cat_coin=Coin(parent.name(), cat.get_tree_hash(), 1),
        reserve_cat_lineage_proof=LineageProof(parent.parent_coin_info, reserve.get_tree_hash(), 1),
        vault_coin=vault.coin,
        vault_lineage_proof=lineage_proof_for_coinsol(vault.parent),
        vault_members_merkle_root=bytes32(fields[3].as_atom()),
        identity_attest_root=bytes32(fields[4].as_atom()),
        p2_vault_deed_coin=held.coin,
        p2_vault_deed_lineage_proof=lineage_proof_for_coinsol(held.parent),
    )
    old = args["receipt"]
    pool_custody = load_puzzle("p2_pool_v2.clsp").curry(
        config.p2_pool_v2_mod_hash, SINGLETON_MOD_HASH, pool_id, SINGLETON_LAUNCHER_HASH, commitment
    )
    transit = Coin(held.coin.name(), held.full(args["smart_deed_inner"]).get_tree_hash(), 1)
    pool_deed = Coin(transit.name(), held.full(pool_custody).get_tree_hash(), 1)
    receipt = prepare_deed_to_sols(
        pool_coin_id=old.pool_coin_id,
        state=old.current_state,
        inventory=old.inventory,
        deed_launcher_id=held.launcher_id,
        custody_coin_id=pool_deed.name(),
        deed_commitment=commitment,
        collection=collection,
        share_ppm=driver.SHARE_PPM,
        parameters=args["parameters"],
        statutes_state=args["statutes_state"],
        pause=None,
        vault_launcher_id=vault.launcher_id,
        vault_coin_id=vault.coin.name(),
        seller_sols_puzzle_hash=puzzle_for_vault_sols_inner(
            config=config, vault_launcher_id=vault.launcher_id
        ).get_tree_hash(),
        quote_expires_at=expires,
    )
    args["receipt"] = receipt
    unsigned = prepare_unsigned_deed_to_sols_swap(**args)
    assert receipt.vault_coin_id == vault.coin.name()
    assert unsigned.coin_spends[unsigned.spend_roles.index("held_deed")].coin == held.coin
    payout_hash = puzzle_for_vault_sols_cat(
        config=config, vault_launcher_id=vault.launcher_id
    ).get_tree_hash()
    return receipt, unsigned, authority, vault, held, payout_hash
