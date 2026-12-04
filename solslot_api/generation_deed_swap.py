"""Prepare a generation-native unsigned deed deposit from confirmed chain witnesses.

The caller supplies the registered owner's current vault, its delivered deed and
the reserve CAT parent from the primary node. Funding and signing are separate.
"""
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_MOD_HASH, SINGLETON_LAUNCHER_HASH, lineage_proof_for_coinsol)
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia_rs import Coin, G1Element
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_registry import PauseScope
from solslot_puzzles.generation_sols_reserve import reserve_inner
from solslot_puzzles.generation_statutes import GenerationStatutes
from solslot_puzzles.generation_statutes_settlement import GenerationStatutesSource
from solslot_puzzles.generation_transactions import MAX_NATIVE_COST
from solslot_puzzles.pool_economics_v2 import deed_metadata_commitment
from solslot_puzzles.protocol_statutes_v1 import keyed_root
from solslot_puzzles.sols_pool_v4 import prepare_deed_to_sols
from solslot_puzzles.sols_swap_v4_driver import prepare_unsigned_deed_to_sols_swap
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from solslot_puzzles.vault_sols_v1 import puzzle_for_vault_sols_inner


def reserve_kernel_version(pool_puzzle_version):
    # The sealed pool determines the sole permitted reserve address.
    versions = {6: 1, 7: 2, 8: 4, 9: 9}
    if type(pool_puzzle_version) is not int or pool_puzzle_version not in versions:
        raise ValueError('Unrecognized reserve custody version')
    return versions[pool_puzzle_version]


def _latest_witness(history, field, predicate):
    for event in reversed(history.transitions):
        if predicate(event):
            return getattr(event, field)
    return ()


def current_collections(history):
    rows = _latest_witness(history, 'statute_records', lambda event: event.statute_kind == 'COLLECTION')
    if keyed_root(rows) != history.state.collections_root:
        raise ValueError('Collection witnesses differ from confirmed statutes')
    return rows


def prepare_native_deposit(*, evidence, vault, held, mint_history, edition, mint_row,
                           reserve_coin, reserve_parent, now, expires, payout_mode=None):
    pool_history, = (c for c in evidence.economic_components.values() if isinstance(c.state, GenerationPool))
    statutes_history, = (c for c in evidence.economic_components.values() if isinstance(c.state, GenerationStatutes))
    pool, statutes, registry = pool_history.state, statutes_history.state, evidence.registry.state
    if registry.pause_mask & PauseScope.NEW_OFFERS:
        raise ValueError('SOLS exchange is paused')
    config = pool.config()
    if (not vault.identity_verified or vault.generation != pool.generation
            or not any(mint_history is c for c in evidence.economic_components.values())
            or mint_history.state.pool_id != pool.launcher_id or edition.generation != pool.generation
            or not any(t.edition == edition for t in mint_history.transitions)
            or type(mint_row) is not int or not 0 <= mint_row < len(edition.rows)):
        raise ValueError('Vault, mint or edition differs from the current generation')
    collection_rows = current_collections(statutes_history)
    matches = [r for r in collection_rows if r.collection_id == edition.collection]
    if len(matches) != 1:
        raise ValueError('The collection has no current governed valuation')
    collection, = matches
    if (type(now) is not int or type(expires) is not int or
            not collection.valid_after <= now < expires <= min(now + 600, collection.valid_until)):
        raise ValueError('Quote is outside the governed valuation window')
    transition, = (t for t in mint_history.transitions if t.edition == edition)
    minted = transition.before.inventories(edition)[mint_row]
    row, terms = edition.rows[mint_row], minted.terms
    held.validate()
    if (held.launcher_id != terms.deed_launcher_id or held.mint_launcher_id != mint_history.state.launcher_id
            or held.inner != puzzle_for_p2_vault(vault.launcher)
            or terms.deed_launcher_puzzle_hash != config.deed_launcher_puzzle_hash
            or minted.smart_deed.get_tree_hash() != terms.smart_deed_inner_hash):
        raise ValueError('Deed custody or sealed mint terms differ')
    commitment = deed_metadata_commitment(held.launcher_id, row.sealed_par_mojos, edition.asset_class,
        edition.property_id, edition.collection, row.share_ppm)
    pool_custody = load_puzzle('p2_pool_v2.clsp').curry(config.p2_pool_v2_mod_hash, SINGLETON_MOD_HASH,
        pool.launcher_id, SINGLETON_LAUNCHER_HASH, commitment)
    transfer = Coin(held.coin.name(), held.full(minted.smart_deed).get_tree_hash(), uint64(1))
    destination = Coin(transfer.name(), held.full(pool_custody).get_tree_hash(), uint64(1))
    inventory = _latest_witness(pool_history, 'inventory', lambda event: event.inventory is not None)
    if payout_mode is None:
        payout_inner=puzzle_for_vault_sols_inner(config=config,vault_launcher_id=vault.launcher).get_tree_hash()
    else:
        from solslot_puzzles.generation_transactions import SingletonTip
        from solslot_puzzles.vault_token_swap_payout_v1 import MODE, swap_payout_inner
        if payout_mode != MODE:
            raise ValueError('Unknown swap payout mode')
        payout_inner=swap_payout_inner(SingletonTip(vault.launcher,vault.inner,vault.coin,vault.parent_spend),config)
    receipt = prepare_deed_to_sols(pool_coin_id=pool_history.current.coin.name(), state=pool.economics,
        inventory=inventory, deed_launcher_id=held.launcher_id, custody_coin_id=destination.name(),
        deed_commitment=commitment, collection=collection, share_ppm=row.share_ppm,
        parameters=statutes.economic_parameters(), statutes_state=statutes.economic_view(), pause=None,
        vault_launcher_id=vault.launcher, vault_coin_id=vault.coin.name(),
        seller_sols_puzzle_hash=payout_inner,
        quote_expires_at=expires)
    reserve = reserve_inner(generation=pool.generation, registry_id=registry.launcher_id, pool_id=pool.launcher_id,
        component_id=pool.component_id, pool_kernel_version=reserve_kernel_version(config.pool_puzzle_version))
    tail = config.permanent_rules.sols_tail_hash
    parent_puzzle = Program.from_bytes(bytes(reserve_parent.puzzle_reveal))
    mod, args = parent_puzzle.uncurry()
    fields = list(args.as_iter())
    if (parent_puzzle.get_tree_hash()!=reserve_parent.coin.puzzle_hash or mod!=CAT_MOD or len(fields)!=3
            or fields[0].as_atom()!=CAT_MOD.get_tree_hash() or fields[1].as_atom()!=tail
            or reserve_coin.puzzle_hash!=construct_cat_puzzle(CAT_MOD,tail,reserve).get_tree_hash()
            or reserve_coin.parent_coin_info!=reserve_parent.coin.name()
            or reserve_coin not in compute_additions_with_cost(reserve_parent,max_cost=MAX_NATIVE_COST)[0]):
        raise ValueError('Reserve input differs from its confirmed SOLS parent')
    registry_tip = evidence.registry.verified_tip(registry.launcher_id, registry.inner())
    pool_tip = pool_history.verified_tip(pool.launcher_id, pool.inner())
    statute_tip = statutes_history.verified_tip(statutes.launcher_id, statutes.inner())
    owner = list(vault.inner.uncurry()[1].as_iter())
    candidate = prepare_unsigned_deed_to_sols_swap(receipt=receipt, config=config,
        parameters=statutes.economic_parameters(), collection=collection, pause=None, collections=collection_rows,
        pauses=(), statutes_state=statutes.economic_view(), statutes_coin=statute_tip.coin,
        statutes_launcher_id=statutes.launcher_id, statutes_lineage_proof=lineage_proof_for_coinsol(statute_tip.parent),
        statutes_source=GenerationStatutesSource(statutes,registry,registry_tip),
        pool_coin=pool_tip.coin, pool_lineage_proof=lineage_proof_for_coinsol(pool_tip.parent),
        vault_coin=vault.coin, vault_launcher_id=vault.launcher, vault_lineage_proof=lineage_proof_for_coinsol(vault.parent_spend),
        vault_owner_pubkey=owner[1].as_atom(), vault_auth_type=owner[2].as_int(),
        vault_members_merkle_root=bytes32(owner[3].as_atom()), identity_attest_root=vault.root,
        zkpassport_bridge_policy_hash=config.permanent_rules.zkpassport_policy_hash,
        p2_vault_deed_coin=held.coin, p2_vault_deed_lineage_proof=lineage_proof_for_coinsol(held.parent),
        smart_deed_inner=minted.smart_deed, par_value=row.sealed_par_mojos, asset_class=edition.asset_class,
        property_id=edition.property_id,reserve_cat_coin=reserve_coin, reserve_inner_puzzle=reserve,
        reserve_cat_lineage_proof=LineageProof(reserve_parent.coin.parent_coin_info,fields[2].get_tree_hash(),reserve_parent.coin.amount),
        quote_expires_at=expires)
    if payout_mode is not None:
        from solslot_puzzles.vault_token_swap_payout_v1 import payout_from_settlement
        checked_asset,_=payout_from_settlement(receipt,candidate)
        if checked_asset != tail:
            raise ValueError('wrong transferable SOLS asset')
    return receipt, candidate


def prepare_buyer_fee_spend(receipt, candidate, *, payer_coin, public_key, key_kind, fee_mojos):
    """Bind the buyer's standard XCH input to this one swap, with change to itself.

    Callers must verify the coin on the primary node and display its exact fee and
    CAT backing before asking the owner for a signature.
    """
    from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
        puzzle_for_pk, puzzle_for_synthetic_public_key)
    from .sols_swap_funding import funding_conditions

    if (receipt.deed_to_sols_quote is None or candidate.direction != 'DEED_TO_SOLS'
            or receipt.vault_coin_id != candidate.vault_coin_id
            or candidate.required_backing_mojos != receipt.deed_to_sols_quote.fresh_sols_mojos_minted
            or not isinstance(public_key, G1Element) or public_key == G1Element()
            or type(fee_mojos) is not int or not 0 <= fee_mojos < 2**64
            or key_kind not in ('raw', 'synthetic')):
        raise ValueError('Invalid buyer funding review')
    # The vault's own signed operation commits to the deed, payout, pool and deadline.
    from solslot_puzzles.vault_v2_driver import SPEND_AUTHORIZE_SOLS_SWAP
    vault_spend, = (s for s in candidate.coin_spends if s.coin.name() == candidate.vault_coin_id)
    inner_solution = list(Program.from_bytes(bytes(vault_spend.solution)).as_iter())[2]
    fields = list(inner_solution.as_iter())
    auth = list(fields[4].as_iter())
    if (fields[3].as_int() != SPEND_AUTHORIZE_SOLS_SWAP or auth[0].as_atom() != receipt.operation_hash
            or auth[1].as_int() != receipt.quote_expires_at):
        raise ValueError('Fee spend differs from the reviewed vault operation')
    puzzle = puzzle_for_pk(public_key) if key_kind == 'raw' else puzzle_for_synthetic_public_key(public_key)
    if (puzzle.get_tree_hash() != payer_coin.puzzle_hash
            or any(s.coin.name() == payer_coin.name() for s in candidate.coin_spends)):
        raise ValueError('A separate standard coin in the connected payment wallet is required')
    conditions = funding_conditions(candidate, payer_coin, fee_mojos, puzzle.get_tree_hash(), receipt.quote_expires_at)
    return make_spend(payer_coin, puzzle, Program.to([0, Program.to((1, conditions)), 0]))
