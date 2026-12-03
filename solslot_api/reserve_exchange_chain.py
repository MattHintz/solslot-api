"""Verified current-generation inventory and the owner's canonical CAT tender."""
from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_registry import PauseScope
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_statutes import GenerationStatutes
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_reserve_claim import custody_inner
from solslot_puzzles.generation_reserve_exchange import prepare
from solslot_puzzles.sols_pool_v4 import governed_deed_value
from solslot_puzzles.sols_economics_v3 import quote_sols_to_deed
from solslot_puzzles.vault_sols_v1 import puzzle_for_vault_sols_cat
from .secondary_chain import SecondaryChain,h
from .generation_customer_context import current_customer_launch_bindings
from .generation_customer_vault import resolve_native_identity_vault
from .generation_chain_evidence import current_evidence_unchanged
from .generation_coin_evidence import read_confirmed_coin
from .generation_deed_swap_reader import _parent
from .generation_deed_swap import current_collections,_latest_witness
from .generation_customer_portfolio import PrimarySingletonReader,_unspent
from .sols_market import _singleton_tip


class ReverseChain(SecondaryChain):
    def bindings(self):
        r=self.runtime
        if r.provider.config.network!="testnet11" or not r.provider.config.primary_required:
            raise ValueError("Requires the primary Chia Testnet11 node.")
        return current_customer_launch_bindings(r.settings,r.index,now=self.clock())

    async def market(self,snap):
        if (snap['network']!='testnet11' or snap['authType']!='chia_bls' or not snap['vault']['identityVerified']
                or h(await self.ready())!=snap['generationId']):
            raise ValueError('A verified Testnet11 Chia vault is required.')
        b=self.bindings();e=self.runtime.index.evidence;p=self.runtime.provider
        v=await resolve_native_identity_vault(bindings=b,launcher=bytes32.from_hexstr(snap['vault']['vaultLauncherId']),provider=p)
        if v.public()!=snap['vault'] or not v.identity_verified or h(list(v.inner.uncurry()[1].as_iter())[1].as_atom())!=snap['ownerPublicKey'].lower():
            raise ValueError('Vault ownership or verification changed.')
        def get(cls):
            component,=(x for x in e.economic_components.values() if isinstance(x.state,cls))
            return component
        ph,sh,mh=get(GenerationPool),get(GenerationStatutes),get(GenerationMint)
        pool,st,reg,gov=ph.state,sh.state,e.registry.state,e.governance.state
        if (pool.generation!=b.generation or pool.launcher_id!=b.pool_launcher or mh.state.pool_id!=pool.launcher_id
                or reg.pause_mask & PauseScope.NEW_OFFERS or pool.config().pool_puzzle_version!=9 or not gov.reserve_status
                or gov.sgt.governance_launcher_id!=pool.governance_id):
            raise ValueError('This reserve does not support new guarded deed purchases.')
        ts=await self.quote_time();cs=current_collections(sh);inventory=_latest_witness(ph,'inventory',lambda event:event.inventory is not None)
        pool.economics.validate(inventory);params=st.economic_parameters()
        active={r.collection_id:r for r in cs if r.status==1 and r.valid_after<=ts<r.valid_until
                and gov.funded_key(r.collection_id) not in gov.closed.keys}
        rows=[]
        for row in inventory:
            col=active.get(row.collection_id)
            if not col or row.nav_version!=col.nav_version or row.valid_until!=col.valid_until or governed_deed_value(col,row.share_ppm)!=row.deed_value_micro_usd:continue
            try:q=quote_sols_to_deed(pool.economics.economics,deed_value_micro_usd=row.deed_value_micro_usd,
                exchange_fee_bps=params.exchange_fee_bps,protocol_fee_bps=params.protocol_fee_bps,sgt_rewards_fee_bps=params.sgt_rewards_fee_bps)
            except ValueError:continue
            rows.append(dict(deed_id=h(row.deed_launcher_id),collection_id=h(row.collection_id),reserve_deed_coin_id=h(row.custody_coin_id),
                             paid_sols_mojos=str(q.buyer_total_sols_mojos),share_ppm=row.share_ppm,expires_at=col.valid_until))
        if not await current_evidence_unchanged(e,provider=p):raise ValueError("Reserve changed during verification.")
        return (ph,sh,mh,e,cs,inventory,v,ts),rows

    async def material(self,snap,deed,expires=None,coin_id=None):
        (ph,sh,mh,e,cs,inventory,v,ts),rows=await self.market(snap);p=self.runtime.provider
        selection,=(r for r in rows if r['deed_id']==deed);id=bytes32.from_hexstr(deed)
        row,=(r for r in inventory if r.deed_launcher_id==id)
        issued=[(t.edition,i,it) for t in mh.transitions if t.edition is not None for i,it in enumerate(t.before.inventories(t.edition)) if it.terms.deed_launcher_id==id]
        if len(issued)!=1: raise ValueError("Expected a single original mint issuance for this deed.")
        edition,offset,item=issued[0]
        t=await _singleton_tip(PrimarySingletonReader(p),deed)
        if not t or t.live.coin_id!=h(row.custody_coin_id) or h(item.coin.name()) not in {r.coin_id for r in t.lineage}:
            raise ValueError("The reserve does not hold this original deed.")
        rd=read_confirmed_coin(await p.get_coin_record_by_name_primary(t.live.coin_id),row.custody_coin_id)
        if rd.spent_height:raise ValueError('Deed is spent.')
        hp=ph.state;cfg=hp.config()
        held=HeldSmartDeedTip(mh.state.launcher_id,id,custody_inner(hp.launcher_id,row.deed_commitment),rd.coin,await _parent(p,rd)).validate()
        phash=puzzle_for_vault_sols_cat(config=cfg,vault_launcher_id=v.launcher).get_tree_hash()
        eligible=sorted((r for r in await _unspent(p,phash) if r.coin.amount>=int(selection['paid_sols_mojos'])
                       and (not coin_id or h(r.coin.name())==coin_id)),key=lambda r:(r.coin.amount,r.coin.name()))
        for rc in eligible:
            parent=await _parent(p,rc);m,f=Program.from_bytes(bytes(parent.puzzle_reveal)).uncurry();f=list(f.as_iter())
            if m==CAT_MOD and len(f)==3 and f[1].as_atom()==cfg.permanent_rules.sols_tail_hash:break
        else:raise ValueError('No single confirmed vault SOLS coin covers this deed and fees.')
        end=expires or min(ts+300,selection['expires_at'])
        def tip(history,launcher):return history.verified_tip(launcher,history.state.inner())
        gov=e.governance.state
        ret=prepare(pool=hp,pool_tip=tip(ph,hp.launcher_id),statutes=sh.state,statutes_tip=tip(sh,sh.state.launcher_id),registry=e.registry.state,
            registry_tip=tip(e.registry,e.registry.state.launcher_id),governance=gov,governance_tip=tip(e.governance,gov.sgt.governance_launcher_id),
            collections=cs,inventory=inventory,deed=held,edition=edition,minted=item,offset=offset,
            vault_tip=SingletonTip(v.launcher,v.inner,v.coin,v.parent_spend),owner_key=bytes.fromhex(snap['ownerPublicKey'][2:]),payment_coin=rc.coin,
            payment_parent=parent,now=self.clock(),expires=end)
        for checked in (rd,rc):
            if read_confirmed_coin(await p.get_coin_record_by_name_primary(h(checked.coin.name())),checked.coin.name())!=checked:
                raise ValueError("Input moved during review.")
        if not await current_evidence_unchanged(e,provider=p):raise ValueError("Authority moved during review.")
        return ret,cfg
