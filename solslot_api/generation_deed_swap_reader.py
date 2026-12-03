"""Read a single owner-bound native exchange preview without holding inputs."""
import time
from chia.wallet.cat_wallet.cat_utils import CAT_MOD,construct_cat_puzzle
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_sols_reserve import reserve_inner
from solslot_puzzles.generation_statutes import GenerationStatutes
from solslot_puzzles.vault_driver import puzzle_for_p2_vault

from .generation_chain_evidence import current_evidence_unchanged
from .generation_coin_evidence import read_confirmed_coin
from .generation_customer_context import current_customer_launch_bindings
from .generation_customer_portfolio import PrimarySingletonReader, _unspent, h
from .generation_customer_vault import resolve_native_identity_vault
from .generation_deed_swap import current_collections, prepare_native_deposit, reserve_kernel_version
from .generation_registry_evidence import _spend
from .sols_market import _singleton_tip


async def _parent(provider, record):
    parent_id = record.coin.parent_coin_info
    parent = read_confirmed_coin(await provider.get_coin_record_by_name_primary(h(parent_id)),parent_id)
    if parent.spent_height != record.confirmed_height:
        raise ValueError('The coin parent changed while preparing the swap')
    return _spend(await provider.get_puzzle_and_solution_primary(h(parent_id),parent.spent_height),parent.coin)


async def read_native_deposit(runtime, snapshot, deed_id, *, clock=time.time, quote_expires_at=None, payout_mode=None):
    now = int(clock())
    if snapshot['network'] != 'testnet11' or not snapshot['vault']['identityVerified']:
        raise ValueError('A verified Testnet11 vault is required for a swap')
    provider = runtime.provider
    bindings = current_customer_launch_bindings(runtime.settings,runtime.index,now=now)
    evidence = runtime.index.evidence
    launcher = bytes32.from_hexstr(snapshot['vault']['vaultLauncherId'])
    vault = await resolve_native_identity_vault(bindings=bindings, launcher=launcher, provider=provider)
    if vault.public() != snapshot['vault'] or not vault.identity_verified:
        raise ValueError('Verified vault custody changed')
    mint, = (c for c in evidence.economic_components.values() if isinstance(c.state,GenerationMint))
    statutes, = (c for c in evidence.economic_components.values() if isinstance(c.state,GenerationStatutes))
    pool, = (c.state for c in evidence.economic_components.values() if isinstance(c.state,GenerationPool))
    if payout_mode is not None and pool.config().pool_puzzle_version != 7:
        raise ValueError('The customer wallet cannot yet review this pool version for transferable payouts')
    active = {r.collection_id:r for r in current_collections(statutes) if r.status==1 and r.valid_after<=now<r.valid_until}
    selections = []
    for t in mint.transitions:
        if t.edition is None or t.edition.collection not in active: continue
        for idx, item in enumerate(t.before.inventories(t.edition)):
            if item.terms.deed_launcher_id == deed_id:
                selections.append((t.edition, idx, item))
    if len(selections) != 1:
        raise ValueError('This deed has no active governed swap valuation')
    edition, idx, item = selections[0]
    tip = await _singleton_tip(PrimarySingletonReader(provider), h(deed_id))
    if tip is None or h(item.coin.name()) not in {r.coin_id for r in tip.lineage}:
        raise ValueError('Deed lacks its confirmed mint ancestry')
    identity=bytes32.from_hexstr(tip.live.coin_id)
    current=read_confirmed_coin(await provider.get_coin_record_by_name_primary(h(identity)),identity)
    if current.spent_height:
        raise ValueError('Deed moved while preparing the swap')
    held=HeldSmartDeedTip(mint.state.launcher_id,deed_id,puzzle_for_p2_vault(launcher),
                         current.coin,await _parent(provider,current)).validate()
    config=pool.config()
    reserve=reserve_inner(generation=pool.generation,registry_id=pool.registry_id,pool_id=pool.launcher_id,
        component_id=pool.component_id,pool_kernel_version=reserve_kernel_version(config.pool_puzzle_version))
    reserve_ph=construct_cat_puzzle(CAT_MOD,config.permanent_rules.sols_tail_hash,reserve).get_tree_hash()
    # Only lineage-authenticated CAT children can be real reserves. Third parties
    # can send unrelated XCH dust to this puzzle hash on the public network.
    candidates=await _unspent(provider,reserve_ph)
    from chia.types.blockchain_format.program import Program
    matched=[]
    for rc in candidates:
        if rc.coin.amount != pool.economics.economics.reserve_sols_mojos: continue
        parent=await _parent(provider,rc)
        mod,args=Program.from_bytes(bytes(parent.puzzle_reveal)).uncurry()
        fields=list(args.as_iter())
        if mod==CAT_MOD and len(fields)==3 and fields[1].as_atom()==config.permanent_rules.sols_tail_hash:
            matched.append((rc,parent))
    if len(matched)!=1:raise ValueError('A single verified reserve input is required')
    rc,parent=matched[0]
    receipt,candidate=prepare_native_deposit(evidence=evidence,vault=vault,held=held,mint_history=mint,
        edition=edition,mint_row=idx,reserve_coin=rc.coin,reserve_parent=parent,now=now,
        **({"payout_mode":payout_mode} if payout_mode is not None else {}),
        expires=quote_expires_at if quote_expires_at is not None else min(now+600,active[edition.collection].valid_until))
    for checked in (current,rc):
        identity=checked.coin.name()
        if read_confirmed_coin(await provider.get_coin_record_by_name_primary(h(identity)),identity)!=checked:
            raise ValueError('Swap input moved before preview completed')
    if not await current_evidence_unchanged(evidence,provider=provider) or int(clock())>=receipt.quote_expires_at:
        raise ValueError('Swap authorities changed before preview completed')
    return receipt,candidate
