"""One verified holder's claim on an actually funded, permanent Chia allocation."""
import asyncio
import hashlib
import json
import secrets

from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD,construct_cat_puzzle
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD,SINGLETON_MOD_HASH
from chia.wallet.trading.offer import Offer
from chia.wallet.util.curry_and_treehash import calculate_hash_of_quoted_mod_hash,curry_and_treehash
from chia_rs import Coin,SpendBundle
from chia_rs.sized_bytes import bytes32

from solslot_puzzles.generation_reserve_funding_reader import OwnedFundingInterest,read_confirmed_owner_funding
from solslot_puzzles.generation_pool import GenerationPool,verify_cash_generation_authorities
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_statutes import GenerationStatutes
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_redemptions import treasury_inner
from solslot_puzzles.generation_vault_redemption import accept_funded_redemption
from solslot_puzzles.funded_redemption_v1 import CANONICAL_DEED_SETTLEMENT_INNER, build_permanent_redemption_offer,aggregate_direct_redemption
from solslot_puzzles.vault_driver import puzzle_for_p2_vault

from .generation_customer_vault import resolve_native_identity_vault
from .generation_customer_portfolio import _unspent,PrimarySingletonReader,MAX_DEEDS
from .generation_coin_evidence import read_confirmed_coin
from .generation_registry_evidence import _spend
from .generation_deed_swap_reader import _parent
from .holder_cash_journal import CashJournal,canonical
from .holder_cash import eligible_inputs,CashUnavailable
from .holder_reserve_chain import check_inputs,anchored_read
from .holder_reserve_collect import FundingReader
from .reserve_exchange import Exchange
from .reserve_exchange_chain import ReverseChain
from .secondary_chain import h
from .secondary_journal import signature,wire,exact_import
from .sols_market import _singleton_tip
from .sols_swap_execution import _primary_peak


def envelope(snap,claims,receipts,reason=None):
    return dict(network='testnet11',generation_id=snap['generationId'],vault_id=snap['vault']['vaultLauncherId'],
        available=bool(claims),reason=reason or (None if claims else 'No unclaimed funded deed was found in this vault.'),
        claims=claims,receipts=receipts)


class ClaimChain(ReverseChain):
    def __init__(self,runtime,asset):
        super().__init__(runtime)
        self.asset=asset

    async def discover(self,snap):
        if (not self.asset or h(await self.ready())!=snap['generationId'] or snap.get('authType')!='chia_bls'
                or snap.get('network')!='testnet11' or not snap['vault']['identityVerified']):
            raise CashUnavailable('A verified Chia Testnet11 vault and current settlement asset are required.')
        p=self.runtime.provider;e=self.runtime.index.evidence;anchor=self.runtime.index.anchor;b=self.bindings()
        start=await _primary_peak(p)
        vault=await resolve_native_identity_vault(bindings=b,launcher=bytes32.from_hexstr(snap['vault']['vaultLauncherId']),provider=p)
        if vault.public()!=snap['vault'] or not vault.identity_verified or h(list(vault.inner.uncurry()[1].as_iter())[1].as_atom())!=snap['ownerPublicKey'].lower():
            raise CashUnavailable('Vault owner or identity changed.')
        def one(cls):
            c,=(x for x in e.economic_components.values() if isinstance(x.state,cls));return c
        mint=one(GenerationMint);pool=one(GenerationPool).state;st=one(GenerationStatutes).state;gov=e.governance.state
        verify_cash_generation_authorities(pool,registry=e.registry.state,statutes=st,sgt=anchor.issuance.bindings(),admitted_asset=self.asset)
        if (pool.generation!=b.generation or pool.launcher_id!=b.pool_launcher or gov.sgt.governance_launcher_id!=pool.governance_id
                or mint.state.pool_id!=pool.launcher_id or mint.state.component() not in e.registry.state.components):
            raise CashUnavailable('Settlement authorities do not match the active generation.')
        originals=[item for t in mint.transitions if t.edition is not None for item in t.before.inventories(t.edition)]
        if len(originals)!=mint.state.issued_count or len(originals)>MAX_DEEDS or len({i.terms.deed_launcher_id for i in originals})!=len(originals):
            raise CashUnavailable('Incomplete or ambiguous mint history.')
        reader=PrimarySingletonReader(p);lim=asyncio.Semaphore(4);receive=puzzle_for_p2_vault(vault.launcher)
        async def held(item):
            async with lim:
                t=item.terms;did=t.deed_launcher_id
                structure=Program.to((SINGLETON_MOD_HASH,(did,t.deed_launcher_puzzle_hash)))
                full=SINGLETON_MOD.curry(structure,receive).get_tree_hash()
                candidates=await _unspent(p,full)
                if not candidates:return None
                tip=await _singleton_tip(reader,h(did))
                if not tip or h(item.coin.name()) not in {r.coin_id for r in tip.lineage}:raise CashUnavailable('Mint ancestry unavailable.')
                matches=[r for r in candidates if h(r.coin.name())==tip.live.coin_id]
                if not matches:return None
                r,=matches
                d=HeldSmartDeedTip(mint.state.launcher_id,did,receive,r.coin,await _parent(p,r)).validate()
                f=list(item.smart_deed.uncurry()[1].as_iter())
                commitment=Program.to([did,f[2],f[3],f[4],t.collection_id,t.share_ppm]).get_tree_hash()
                return OwnedFundingInterest(did,commitment,t.collection_id,t.share_ppm),d,r
        owned=[x for x in await asyncio.gather(*(held(item) for item in originals)) if x]
        funding_reader=FundingReader(p,start[0])
        observed=await read_confirmed_owner_funding(chain=funding_reader,initial=anchor.governance,expected_tip=e.governance.current.coin,
            pool=pool,owned=[x[0] for x in owned],limit=513) if owned else ()
        coins={x[0].deed_launcher_id:x[1] for x in owned}
        inputs=[(vault.coin.name(),None)]+[(r.coin.name(),r.confirmed_height) for _,_,r in owned]+[(f.leaf.name(),f.authorized_height) for f in observed]
        async def seal(height):await check_inputs(p,e,inputs,height)
        peak=await anchored_read(p,start,seal)
        tip=SingletonTip(vault.launcher,vault.inner,vault.coin,vault.parent_spend).validate()
        def row(f):
            a=f.allocation;d=coins[a.deed_launcher_id]
            return dict(deed_id=h(d.launcher_id),collection_id=h(f.plan.collection_id),settlement_id=h(f.plan.settlement_id),
                payout_asset_id=h(f.plan.payment_asset_id),payout_mojos=str(a.payment_amount),share_ppm=a.share_ppm,
                deed_coin_id=h(d.coin.name()),funding_coin_id=h(f.leaf.name()),funding_height=f.authorized_height,expires_at=None)
        return tip,gov,e,peak,[(row(f),coins[f.allocation.deed_launcher_id],f) for f in observed]

    async def material(self,snap,deed,end):
        v,gov,e,peak,rows=await self.discover(snap)
        match=[r for r in rows if r[0]['deed_id']==deed]
        if len(match)!=1:raise LookupError('No funded payout for this exact deed in this vault.')
        row,d,f=match[0];src=f.treasury.coin;asset=f.plan.payment_asset_id
        treasury=treasury_inner(gov,asset,d.launcher_puzzle.get_tree_hash())
        lineage=LineageProof(src.parent_coin_info,treasury.get_tree_hash(),src.amount)
        maker,_=build_permanent_redemption_offer(funding_coin=f.leaf,funding_lineage_proof=lineage,plan=f.plan,allocation=f.allocation,deed_singleton_struct=d.structure)
        recipient=puzzle_for_p2_vault(v.launcher_id)
        acc=accept_funded_redemption(vault=v,deed=d,leaf_coin=f.leaf,plan=f.plan,allocation=f.allocation,payment_destination=recipient.get_tree_hash())
        combined=aggregate_direct_redemption(maker_offer=maker,acceptance=acc)
        if not combined.is_valid() or combined.fees()!=0:raise ValueError('Funded payout is not balanced.')
        unsigned=combined.to_valid_spend()
        ph=construct_cat_puzzle(CAT_MOD,asset,recipient).get_tree_hash()
        rh=curry_and_treehash(calculate_hash_of_quoted_mod_hash(SINGLETON_MOD_HASH),d.structure.get_tree_hash(),CANONICAL_DEED_SETTLEMENT_INNER)
        rem={i.name() for i in unsigned.removals()};outputs=[coin for coin in unsigned.additions() if coin.name() not in rem]
        payout,=(coin for coin in outputs if coin.puzzle_hash==ph and coin.amount==f.allocation.payment_amount)
        retired,=(coin for coin in outputs if coin.puzzle_hash==rh and coin.amount==1)
        vault_child=Coin(v.coin.name(),v.coin.puzzle_hash,v.coin.amount)
        if len(outputs)!=3 or vault_child not in outputs:raise ValueError('Unreviewed funded-claim destination.')
        p=self.runtime.provider;ids=[s.coin.name() for s in eligible_inputs(unsigned)]
        if set(ids)!={v.coin.name(),f.leaf.name(),d.coin.name()}:raise ValueError('Unreviewed external input.')
        async def seal(height):await check_inputs(p,e,[(x,None) for x in ids],height,pending_ids=ids)
        await anchored_read(p,peak,seal)
        text=maker.to_bech32()
        summary=dict(**{**row,'expires_at':end},network='testnet11',generation_id=snap['generationId'],vault_id=h(v.launcher_id),
            vault_coin_id=h(v.coin.name()),recipient_puzzle_hash=h(recipient.get_tree_hash()),recipient_cat_puzzle_hash=h(ph),payout_coin_id=h(payout.name()),
            retirement_coin_id=h(retired.name()),retirement_puzzle_hash=h(rh),operation_hash=h(acc.operation_hash),
            vault_successor_coin_id=h(vault_child.name()),deed_commitment=h(f.allocation.deed_commitment),network_fee_mojos='0')
        s=list(unsigned.coin_spends)
        data=dict(wallet_request=dict(kind='chia_transaction',network='testnet11',purpose='FUNDED_HOLDER_CLAIM',coin_spends=[wire(x) for x in s]),
            summary=summary,expires_at=end,original_offer=text,original_offer_sha256=h(hashlib.sha256(bytes(maker)).digest()),
            original_offer_text_sha256=h(hashlib.sha256(text.encode('ascii')).digest()))
        return data,s,maker,[payout,retired,vault_child]


class FundedClaimJournal(CashJournal):
    """Concurrent tabs and distinct workers get one unsigned review for the same live coins."""
    def quote(self, terms, now):
        vault,gen,owner=terms['vaultLauncherId'],terms['generationId'],terms['owner']
        deed=terms['data']['summary']['deed_id']
        def content(t):
            d=t['data']
            return {**d,'expires_at':None,'summary':{**d['summary'],'expires_at':None}},t['outputs']
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM holder_cash_quotes WHERE expires < ? AND NOT EXISTS '
                       '(SELECT 1 FROM holder_cash_execution e WHERE e.quote_id=holder_cash_quotes.id)', (now-86400,))
            rows=db.execute("""SELECT q.terms,e.state FROM holder_cash_quotes q
                LEFT JOIN holder_cash_execution e ON e.quote_id=q.id
                WHERE q.vault=? AND q.generation=? AND json_extract(q.terms,'$.owner')=?
                AND json_extract(q.terms,'$.data.summary.deed_id')=?
                AND (q.expires>? OR e.state IN ('prepared','submitted'))
                ORDER BY q.rowid DESC""",(vault,gen,owner,deed,now))
            for row in rows:
                if row['state'] in ('prepared','submitted'):
                    raise ValueError('A signed payout is already saved. Open its receipt.')
                if row['state'] is None:
                    prior=json.loads(row['terms'])
                    if content(prior)==content(terms):return prior
            n=db.execute('SELECT COUNT(*) FROM holder_cash_quotes WHERE vault=? AND generation=? AND expires>?',
                         (vault,gen,now)).fetchone()[0]
            if n>=40:raise ValueError('Too many current reviews in this vault.')
            terms={**terms,'quoteId':h(secrets.token_bytes(32))}
            db.execute('INSERT INTO holder_cash_quotes(id,vault,generation,expires,terms) VALUES (?,?,?,?,?)',
                       (terms['quoteId'],vault,gen,terms['expiresAt'],canonical(terms)))
        return terms


class FundedClaims(Exchange):
    def recent(self,snap):
        with self.j.db() as db:
            rows=db.execute("""SELECT q.terms,q.id,e.bundle,e.state,e.height FROM holder_cash_quotes q LEFT JOIN holder_cash_execution e ON e.quote_id=q.id
                      WHERE q.vault=? AND q.generation=? ORDER BY q.rowid DESC LIMIT 30""",(snap['vault']['vaultLauncherId'],snap['generationId'])).fetchall()
        result=[]
        for r in rows:
            t=json.loads(r['terms'])
            if t['owner']!=snap['ownerPublicKey'].lower():continue
            st={'prepared':'SUBMISSION_PENDING','submitted':'SUBMITTED','confirmed':'CONFIRMED','conflict':'CONFLICT'}.get(r['state'])
            result.append(dict(review_id=r['id'],deed_id=t['data']['summary']['deed_id'],status=st or ('DRAFT' if self.c.clock()<t['expiresAt'] else 'EXPIRED'),
                transaction_id=h(SpendBundle.from_bytes(r['bundle']).name()) if r['bundle'] else None,confirmed_height=r['height']))
        return result

    async def status(self,snap):
        recent=self.recent(snap)
        _,_,_,_,rows=await self.c.discover(snap)
        return envelope(snap,[r[0] for r in rows],recent)

    async def review(self,snap,deed):
        end=self.c.clock()+300
        data,_,_,out=await self.c.material(snap,deed,end)
        now=self.c.clock()
        if now>=end:raise CashUnavailable('The node took too long to prepare the wallet review.')
        t=self.j.quote(dict(vaultLauncherId=snap['vault']['vaultLauncherId'],generationId=snap['generationId'],expiresAt=end,
            owner=snap['ownerPublicKey'].lower(),data=data,outputs=[h(v.name()) for v in out]),now)
        return dict(review_id=t['quoteId'],**t['data'])

    async def complete(self,snap,deed,rid,raw,original=None,submit=True):
        t=self.saved(snap,deed,rid)
        try:r=self.j.execution(t['vaultLauncherId'],t['generationId'],rid,by_quote=True)
        except LookupError:r=None
        if r:
            if h(bytes(SpendBundle.from_bytes(r['bundle']).aggregated_signature))!=raw.lower():raise ValueError('Reply differs from saved signature.')
            if original is not None:exact_import(original,bytes(Offer.from_bech32(t['data']['original_offer'])))
        else:
            if self.c.clock()>=t['expiresAt']:raise ValueError('Unsigned review expired.')
            data,s,maker,out=await self.c.material(snap,deed,t['expiresAt'])
            if self.c.clock()>=t['expiresAt'] or data!=t['data'] or [h(v.name()) for v in out]!=t['outputs']:raise ValueError('Funded claim review changed.')
            if original is not None:exact_import(original,bytes(maker))
            sb=SpendBundle(s,signature(s,self.c.signature_domain,raw))
            self.j.prepare(t,bytes(maker),sb,out[0])
        return await self.read(snap,deed,rid,submit=submit)

    async def read(self,snap,deed,rid,submit=False,export=False):
        if export:return await super().read(snap,deed,rid,export=True)
        t=self.saved(snap,deed,rid)
        try:r=self.j.execution(t['vaultLauncherId'],t['generationId'],rid,by_quote=True)
        except LookupError:return await super().read(snap,deed,rid,submit=submit)
        sb=SpendBundle.from_bytes(r['bundle']);p=self.c.runtime.provider
        def show(status,height=None):return dict(review_id=rid,summary=t['data']['summary'],transaction_id=h(sb.name()),confirmed_height=height,status=status)
        height=await self.c.height(sb,t['outputs'])
        if height is not None:
            self.j.record(r['id'],'confirmed',height);return show('CONFIRMED',height)
        for sp in eligible_inputs(sb):
            id=sp.coin.name();cr=read_confirmed_coin(await p.get_coin_record_by_name_primary(h(id)),id)
            if cr.spent_height:
                actual=await p.get_puzzle_and_solution_primary(h(id),cr.spent_height)
                if not actual:raise CashUnavailable('Waiting for the spent input record.')
                if _spend(actual,cr.coin)!=sp:
                    self.j.record(r['id'],'conflict');return show('CONFLICT')
                raise CashUnavailable('Checking the matching payout and deed retirement.')
        seen=await p.observe_exact_protocol_bundle(sb.to_json_dict())
        if seen and seen.get('status') in ('MEMPOOL','CONFIRMED'):
            self.j.record(r['id'],'submitted');return show('SUBMITTED')
        self.j.record(r['id'],'prepared')
        if submit:
            # The permanent funded Offer has no time-lock. This is a local admission horizon only.
            await self.c.push(sb,0,self.c.clock()+300)
            self.j.record(r['id'],'submitted');return show('SUBMITTED')
        return show('SUBMISSION_PENDING')
