"""Authenticated acquisition of a reserve-held deed with an original Chia offer."""
import hashlib
import json
import time
from dataclasses import dataclass

from chia.types.blockchain_format.program import Program
from chia.wallet.trading.offer import Offer
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_registry import PauseScope
from solslot_puzzles.generation_reserve_claim import custody_inner
from solslot_puzzles.generation_stable_reserve_sale import prepare_stable_reserve_sale
from solslot_puzzles.generation_statutes import GenerationStatutes
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver, smart_deed_singleton_driver
from solslot_puzzles.vault_driver import puzzle_for_p2_vault

from .chia_provider import ChiaProviderError
from .holder_reserve_chain import anchored_read, check_inputs
from .generation_coin_evidence import read_confirmed_coin
from .generation_customer_context import current_customer_launch_bindings
from .generation_customer_vault import resolve_native_identity_vault
from .generation_deed_swap import current_collections
from .generation_deed_swap_reader import _parent
from .generation_deed_swap_execution import _require_admission
from .generation_registry_evidence import _spend
from .generation_sols_batches import parse_signed_order
from .holder_cash import CashUnavailable, eligible_inputs, verified_destination
from .holder_cash_journal import canonical, hx
from .holder_reserve_collect import CollectJournal, read_sale_inventory
from .sols_swap_execution import execution_confirmation_height
from .sols_swap_funding import public_spend


def seal(data):
    return hx(hashlib.sha256(canonical(data).encode()).digest())


async def read_rows(runtime,snap,asset,now):
    if snap['authType']!='chia_bls' or not snap['vault']['identityVerified']:
        raise CashUnavailable('A verified Chia vault with a native receipt signature is required.')
    view=await read_sale_inventory(runtime,snap['generationId'],asset)
    e=runtime.index.evidence
    if (view.pool.config().pool_puzzle_version!=9 or not view.governance.reserve_status
            or e.registry.state.pause_mask & PauseScope.NEW_OFFERS):
        raise CashUnavailable('This reserve is closed to stablecoin deed purchases.')
    sh,=(h for h in e.economic_components.values() if isinstance(h.state,GenerationStatutes))
    values=current_collections(sh); current={v.collection_id:v for v in values}
    rows=[r for r in view.inventory if (v:=current.get(r.collection_id)) and v.status==1
        and v.valid_after<=now<min(v.valid_until,r.valid_until) and r.nav_version==v.nav_version
        and view.governance.funded_key(r.collection_id) not in view.governance.closed.keys]
    return view,sh,values,rows


async def read_sale(runtime,snap,asset,deed_id,now):
    node=runtime.provider; e=runtime.index.evidence
    view,sh,values,rows=await read_rows(runtime,snap,asset,now)
    row=next((r for r in rows if hx(r.deed_launcher_id)==deed_id),None)
    if row is None:raise CashUnavailable('This deed is unavailable for sale. It may have moved or its payout may have been funded.')
    vh=await resolve_native_identity_vault(bindings=current_customer_launch_bindings(runtime.settings,runtime.index,now=now),
        launcher=bytes32.from_hexstr(snap['vault']['vaultLauncherId']),provider=node)
    if not vh.identity_verified or vh.public()!=snap['vault'] or vh.generation!=view.pool.generation:
        raise CashUnavailable('The registered delivery vault changed. Refresh first.')
    rec=read_confirmed_coin(await node.get_coin_record_by_name_primary(hx(row.custody_coin_id)),row.custody_coin_id)
    if rec.spent_height:raise CashUnavailable('The reserve deed has moved.')
    held=HeldSmartDeedTip(view.mint.launcher_id,row.deed_launcher_id,custody_inner(view.pool.launcher_id,row.deed_commitment),rec.coin,await _parent(node,rec)).validate()
    if e.current_records!=view.evidence.current_records:
        raise CashUnavailable('The reserve index changed. Check again.')
    async def current(h):
        await check_inputs(node,e,view.inputs+((rec.coin.name(),rec.confirmed_height),(vh.coin.name(),None)),h)
    await anchored_read(node,view.peak,current)
    return dict(pool=view.pool,pool_tip=view.pool_tip,inventory=view.inventory,deed=held,statutes=sh.state,
        statutes_tip=sh.verified_tip(sh.state.launcher_id,sh.state.inner()),registry=e.registry.state,
        registry_tip=e.registry.verified_tip(e.registry.state.launcher_id,e.registry.state.inner()),collections=values,
        vault_tip=SingletonTip(vh.launcher,vh.inner,vh.coin,vh.parent_spend).validate(),governance=view.governance,
        governance_tip=e.governance.verified_tip(view.pool.governance_id,view.governance.inner()))


def quote_terms(ctx,now,expires=None):
    pool=ctx['pool']; deed=ctx['deed'];v=ctx['vault_tip']; gov=ctx['governance'];asset=pool.cash_asset
    r,=(row for row in ctx['inventory'] if row.deed_launcher_id==deed.launcher_id and row.custody_coin_id==deed.coin.name())
    coll,=(c for c in ctx['collections'] if c.collection_id==r.collection_id)
    max_end=min(now+300,coll.valid_until,r.valid_until)
    end=max_end if expires is None else expires
    if (pool.config().pool_puzzle_version!=9 or not gov.reserve_status or gov.funded_key(coll.collection_id) in gov.closed.keys
            or not coll.valid_after<=now<end<=max_end or r.nav_version!=coll.nav_version or coll.status!=1
            or not 0<r.deed_value_micro_usd or r.deed_value_micro_usd%1000):
        raise CashUnavailable('This collection has no current unfunded reserve sale price.')
    par=ctx['statutes'].economic_parameters();n=r.deed_value_micro_usd//1000
    totalfee=(n*par.exchange_fee_bps+9999)//10000;company=min(totalfee,(n*par.protocol_fee_bps+9999)//10000)
    dest=puzzle_for_p2_vault(v.launcher_id).get_tree_hash()
    pay=chia_cat_driver(asset); nft=smart_deed_singleton_driver(deed.launcher_id,deed.launcher_puzzle.get_tree_hash())
    terms=dict(state='available',generationId=hx(pool.generation),vaultLauncherId=hx(v.launcher_id),deedLauncherId=hx(deed.launcher_id),
        collectionId=hx(coll.collection_id),assetId=hx(asset),deedAmount='1',principalMojos=str(n),companyFeeMojos=str(company),
        rewardsFeeMojos=str(totalfee-company),totalMojos=str(n+totalfee),networkFeeMojos='0',expiresAt=end,
        destinationPuzzleHash=hx(dest),offerDriver={hx(asset):pay.info,hx(deed.launcher_id):nft.info},requestedMemos=[hx(dest)],
        poolCoinId=hx(ctx['pool_tip'].coin.name()),governanceCoinId=hx(ctx['governance_tip'].coin.name()),
        registryCoinId=hx(ctx['registry_tip'].coin.name()),statutesCoinId=hx(ctx['statutes_tip'].coin.name()),
        deedCoinId=hx(deed.coin.name()),vaultCoinId=hx(v.coin.name()))
    return {**terms,'quoteId':seal(terms)}


class SaleJournal(CollectJournal):
    def __init__(self,path):
        super().__init__(path)
        with self.db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS reserve_sale_files(
                vault TEXT NOT NULL,generation TEXT NOT NULL,deed TEXT NOT NULL,id TEXT NOT NULL,
                original TEXT NOT NULL,matched TEXT NOT NULL,signature BLOB,complete TEXT,
                PRIMARY KEY(vault,generation,deed,id))""")

    def files(self,scope,ident):
        with self.db() as db:
            r=db.execute('SELECT * FROM reserve_sale_files WHERE vault=? AND generation=? AND deed=? AND id=?',(*scope,ident)).fetchone()
        if r is None:raise LookupError('Offer unavailable for this vault.')
        return dict(r)

    def recent(self,vault,generation):
        # Owners can find their receipt after losing the review URL, including
        # when admission is closed. Never include signed bearer files in a list.
        with self.db() as db:
            found=db.execute('''SELECT r.deed,r.id,r.state,r.height,(f.signature IS NOT NULL) AS signed
                FROM funded_reserve_receipt r JOIN reserve_sale_files f USING(vault,generation,deed,id)
                WHERE r.vault=? AND r.generation=? ORDER BY r.rowid DESC LIMIT 20''',(vault,generation))
            return [dict(operationId=r['id'],deedLauncherId=r['deed'],confirmationHeight=r['height'],
                state=('ready_to_submit' if r['signed'] else 'awaiting_vault_signature') if r['state']=='prepared' else r['state'])
                for r in found]

    def put(self,scope,orig,matched,bundle,terms):
        # All parts commit together so an interrupted write cannot leave a receipt without its original offer.
        ident=hx(bundle.name())
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT OR IGNORE INTO funded_reserve_receipt(vault,generation,deed,id,bundle,terms) VALUES(?,?,?,?,?,?)',
                    (*scope,ident,bytes(bundle),canonical(terms)))
            db.execute('INSERT OR IGNORE INTO reserve_sale_files(vault,generation,deed,id,original,matched) VALUES(?,?,?,?,?,?)',
                    (*scope,ident,orig,matched))
            r=db.execute('SELECT terms,bundle FROM funded_reserve_receipt WHERE vault=? AND generation=? AND deed=? AND id=?',(*scope,ident)).fetchone()
            f=db.execute('SELECT original,matched FROM reserve_sale_files WHERE vault=? AND generation=? AND deed=? AND id=?',(*scope,ident)).fetchone()
            if (r['terms'],r['bundle'],f['original'],f['matched'])!=(canonical(terms),bytes(bundle),orig,matched):
                raise ValueError('The original offer is already committed to a different review.')
        return self.get(scope,ident)

    def bind_signature(self,scope,ident,sig,completed):
        with self.db() as db:
            db.execute('UPDATE reserve_sale_files SET signature=?,complete=? WHERE vault=? AND generation=? AND deed=? AND id=? AND signature IS NULL',
                (bytes(sig),completed,*scope,ident))
            f=db.execute('SELECT signature,complete FROM reserve_sale_files WHERE vault=? AND generation=? AND deed=? AND id=?',(*scope,ident)).fetchone()
            if not f or f['signature']!=bytes(sig) or f['complete']!=completed:raise ValueError('The saved signature already differs.')


class SaleDesk:
    def __init__(self,journal,asset,reader=read_sale,clock=time.time):
        self.journal,self.asset,self.reader,self.clock=journal,asset,reader,clock

    async def quote(self,runtime,snap,deed,expires=None):
        now=int(self.clock());ctx=await self.reader(runtime,snap,self.asset,deed,now)
        q=quote_terms(ctx,now,expires)
        if q['destinationPuzzleHash']!=hx(verified_destination(snap['vault']['vaultLauncherId'],snap)):
            raise ValueError('Delivery vault mismatch.')
        return ctx,q

    def receipt(self,scope,ident):
        row=self.journal.get(scope,ident);f=self.journal.files(scope,ident);terms=json.loads(row['terms'])
        b=SpendBundle.from_bytes(row['bundle']);va,=(s for s in b.coin_spends if hx(s.coin.name())==terms['quote']['vaultCoinId'])
        return dict(**terms,operationId=ident,state=('ready_to_submit' if f['signature'] else 'awaiting_vault_signature')
            if row['state']=='prepared' else row['state'],ownerSpend=public_spend(va),
            spendBundleId=hx(Offer.from_bech32(f['complete']).to_valid_spend().name()) if f['complete'] else None,
            confirmationHeight=row['height'],submissionVerified=bool(row['observed'] or row['state']=='confirmed'))

    async def review(self,rt,snap,scope,quote_id,expires,original):
        orig=parse_signed_order(original)
        if orig._bundle.aggregated_signature==G2Element():raise ValueError('A signed original Chia offer is required.')
        ctx,q=await self.quote(rt,snap,scope[2],expires)
        if q['quoteId']!=quote_id:raise ValueError('This quote changed. Refresh the property and price.')
        sale=prepare_stable_reserve_sale(**ctx,original=orig,expires=expires)
        b=sale.bundle_for_wallet
        if (sum(c.amount for c in b.removals())!=sum(c.amount for c in b.additions())
                or [str(i) for i in sale.amounts]!=[q[k] for k in ('principalMojos','companyFeeMojos','rewardsFeeMojos')]):
            raise ValueError('Offer does not produce the reviewed price and fee.')
        proof=dict(quote=q,originalOfferSha256=hashlib.sha256(original.encode('ascii')).hexdigest(),
                   buyerDeedCoinId=hx(sale.buyer_deed.coin.name()),poolSuccessorId=hx(sale.pool_tip.coin.name()))
        # Retain the whole offer as supplied, including the buyer-authored change. Return no wallet keys.
        r=self.journal.put(scope,original,sale.matched_offer.to_bech32(),b,proof)
        return self.receipt(scope,r['id'])

    async def accept(self,rt,snap,scope,ident,signature):
        row=self.journal.get(scope,ident);files=self.journal.files(scope,ident);q=json.loads(row['terms'])['quote']
        if int(self.clock())>=q['expiresAt']:raise ValueError('This review expired.')
        if (await self.quote(rt,snap,scope[2],q['expiresAt']))[1]!=q:raise ValueError('The live reserve changed.')
        sig=G2Element.from_bytes(bytes.fromhex(signature.removeprefix('0x')))
        if sig==G2Element():raise ValueError('The holder signature is missing.')
        matched=Offer.from_bech32(files['matched']); base=matched._bundle
        signed=Offer(matched.requested_payments,WalletSpendBundle(base.coin_spends,AugSchemeMPL.aggregate([base.aggregated_signature,sig])),matched.driver_dict)
        encoded=signed.to_bech32();b=Offer.from_bech32(encoded).to_valid_spend(); old=SpendBundle.from_bytes(row['bundle'])
        # Exact input bytes, outputs and independently reconstructed spend must match before release.
        if {s.coin.name():bytes(s) for s in b.coin_spends}!={s.coin.name():bytes(s) for s in old.coin_spends}:
            raise ValueError('Completed offer changes the reviewed spends.')
        await _require_admission(rt.provider,dict(feeTargetSeconds=300,spendBundle=b.to_json_dict(),feeMojos='0'),b,q['expiresAt'])
        self.journal.bind_signature(scope,ident,sig,encoded)
        return self.receipt(scope,ident)

    def export(self,scope,ident):
        f=self.journal.files(scope,ident);r=self.receipt(scope,ident)
        pending = r['state']=='awaiting_vault_signature'
        original_review = SpendBundle.from_bytes(self.journal.get(scope,ident)['bundle']) if pending else None
        if original_review is not None and hx(original_review.name())!=ident:
            raise ValueError('The saved offer does not match this signing review.')
        return {**r,'network':'testnet11','originalOffer':f['original'],'matchedOffer':f['complete'],
                'unsignedCoinSpends':[public_spend(s) for s in original_review.coin_spends] if pending else None,
                'matchedOfferSha256':hashlib.sha256(f['complete'].encode('ascii')).hexdigest() if f['complete'] else None,
                'spendBundle':Offer.from_bech32(f['complete']).to_valid_spend().to_json_dict() if f['complete'] else None}

    async def reconcile(self,rt,snap,scope,ident,*,submit=False):
        f=self.journal.files(scope,ident);r=self.receipt(scope,ident)
        if f['complete'] is None:
            if submit:raise ValueError('The receiving vault must sign first.')
            return r
        b=Offer.from_bech32(f['complete']).to_valid_spend();node=rt.provider
        height=await execution_confirmation_height(node,b,r['buyerDeedCoinId'],concurrent_inputs=True)
        if height is not None:
            rec=read_confirmed_coin(await node.get_coin_record_by_name_primary(r['poolSuccessorId']),bytes32.from_hexstr(r['poolSuccessorId']))
            if rec.confirmed_height!=height:raise CashUnavailable('Waiting for both reserve and delivery records.')
            self.journal.set_state(scope,ident,'confirmed',height=height)
        else:
            observed=await node.observe_exact_protocol_bundle(b.to_json_dict())
            if observed:self.journal.set_state(scope,ident,'submitted',observed=True)
            else:
                for sp in eligible_inputs(b):
                    raw=await node.get_coin_record_by_name_primary(hx(sp.coin.name()))
                    if raw is None:raise CashUnavailable('A required spend is still being checked.')
                    rec=read_confirmed_coin(raw,sp.coin.name())
                    if rec.spent_height:
                        got=await node.get_puzzle_and_solution_primary(hx(sp.coin.name()),rec.spent_height)
                        if got is not None and _spend(got,rec.coin)!=sp:
                            self.journal.set_state(scope,ident,'conflict');return self.receipt(scope,ident)
                        raise CashUnavailable('A related spend is confirming. Retain your original offer.')
                if int(self.clock())>=r['quote']['expiresAt']:self.journal.set_state(scope,ident,'expired')
                elif submit:
                    await _require_admission(node,dict(feeTargetSeconds=300,spendBundle=b.to_json_dict(),feeMojos='0'),b,r['quote']['expiresAt'])
                    self.journal.set_state(scope,ident,'submitted',attempted=True)
                    try:
                        await node.push_tx_confirmed_in_primary_mempool(b.to_json_dict(),required_coin_id=r['quote']['poolCoinId'],
                            required_spend_bundle_id=hx(b.name()),timeout_seconds=8,poll_seconds=0.25)
                        self.journal.set_state(scope,ident,'submitted',observed=True)
                    except ChiaProviderError:pass
        return self.receipt(scope,ident)
