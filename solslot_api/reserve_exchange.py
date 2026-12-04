"""Signed reserve outside-in recovery. Authenticated GET never submits."""
import hashlib,json
from chia.types.coin_spend import make_spend
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import solution_for_conditions
from chia.wallet.trading.offer import Offer
from chia_rs import G1Element,SpendBundle
from solslot_puzzles.holder_resale import wallet_puzzle
from .secondary_chain import h
from .secondary_journal import wire,signature,exact_import
from .sols_swap_funding import funding_conditions


def view(snap,rows,reason=None):
    return dict(network='testnet11',generation_id=snap['generationId'],vault_id=snap['vault']['vaultLauncherId'],
        available=bool(rows),inventory=rows,reason=reason or (None if rows else 'No eligible reserve deeds have a current quote.'))


class Exchange:
    def __init__(self,journal,chain):
        self.j=journal;self.c=chain

    async def status(self,snap):
        _,rows=await self.c.market(snap)
        return view(snap,rows)

    async def reconstruct(self,snap,deed,fee,*,expires=None,coin_id=None,fee_id=None):
        if not 0<=fee<2**64:raise ValueError('Invalid fee.')
        x,cfg=await self.c.material(snap,deed,expires,coin_id)
        r=x.receipt;q=r.sols_to_deed_quote
        s=list(x.candidate.coin_spends)
        payment=s[x.candidate.spend_roles.index('sols_payment')].coin
        fee_coin=None
        if fee:
            key=bytes.fromhex(snap['ownerPublicKey'][2:]);fee_coin=await self.c.funding(key,fee,fee_id)
            if fee_coin.name() in {i.coin.name() for i in s}:raise ValueError('Fee input overlaps the exchange.')
            cond=funding_conditions(x.candidate,fee_coin,fee,fee_coin.puzzle_hash,r.quote_expires_at)
            s.append(make_spend(fee_coin,wallet_puzzle(G1Element.from_bytes(key),fee_coin.puzzle_hash),solution_for_conditions(list(cond.as_iter()))))
        from solslot_puzzles.vault_driver import puzzle_for_p2_vault
        summary=dict(network='testnet11',generation_id=snap['generationId'],vault_id=h(r.vault_launcher_id),
            vault_coin_id=h(r.vault_coin_id),deed_id=deed,collection_id=h(r.record.collection_id),reserve_deed_coin_id=h(r.record.custody_coin_id),
            received_deed_coin_id=h(x.delivered.coin.name()),recipient_puzzle_hash=h(puzzle_for_p2_vault(r.vault_launcher_id).get_tree_hash()),
            sols_asset_id=h(cfg.permanent_rules.sols_tail_hash),sols_input_coin_id=h(payment.name()),paid_sols_mojos=str(q.buyer_total_sols_mojos),
            principal_sols_mojos=str(q.principal_sols_mojos),protocol_fee_sols_mojos=str(q.fee_split.protocol_fee_sols_mojos),
            rewards_fee_sols_mojos=str(q.fee_split.sgt_rewards_fee_sols_mojos),change_sols_mojos=str(x.change.amount if x.change else 0),
            change_puzzle_hash=h(payment.puzzle_hash),network_fee_mojos=str(fee),expires_at=r.quote_expires_at)
        outputs=[x.delivered.coin,*x.credit,x.candidate.expected_vault_successor]+([x.change] if x.change else [])
        if fee_coin:
            summary.update(fee_coin_id=h(fee_coin.name()),fee_change_mojos=str(fee_coin.amount-fee),fee_change_puzzle_hash=h(fee_coin.puzzle_hash))
            from chia.wallet.util.compute_additions import compute_additions
            outputs.extend(compute_additions(s[-1]))
        data=dict(wallet_request=dict(kind='chia_transaction',network='testnet11',purpose='SOLS_TO_DEED',coin_spends=[wire(i) for i in s]),
            summary=summary,expires_at=r.quote_expires_at,original_offer=x.original_offer.to_bech32(),
            original_offer_sha256=h(hashlib.sha256(bytes(x.original_offer)).digest()),
            original_offer_text_sha256=h(hashlib.sha256(x.original_offer.to_bech32().encode("ascii")).digest()))
        return data,s,x,outputs

    def saved(self,snap,deed,rid):
        terms=self.j.terms(snap['vault']['vaultLauncherId'],snap['generationId'],rid)
        if terms['owner']!=snap['ownerPublicKey'].lower() or terms['data']['summary']['deed_id']!=deed:
            raise LookupError('No matching review.')
        return terms

    async def review(self,snap,deed,fee):
        data,_,_,outputs=await self.reconstruct(snap,deed,fee)
        if self.c.clock()>=data['expires_at']:raise ValueError('This review expired.')
        terms=self.j.quote(dict(vaultLauncherId=snap['vault']['vaultLauncherId'],generationId=snap['generationId'],expiresAt=data['expires_at'],
                              owner=snap['ownerPublicKey'].lower(),data=data,outputs=[h(v.name()) for v in outputs]),self.c.clock())
        return dict(review_id=terms['quoteId'],**data)

    async def complete(self,snap,deed,rid,raw,original=None):
        t=self.saved(snap,deed,rid)
        try:r=self.j.execution(t['vaultLauncherId'],t['generationId'],rid,by_quote=True)
        except LookupError:r=None
        if r:
            sb=SpendBundle.from_bytes(r['bundle'])
            if h(bytes(sb.aggregated_signature))!=raw.lower():raise ValueError('A different reply was already saved.')
            if original is not None:exact_import(original,bytes(Offer.from_bech32(t['data']['original_offer'])))
            return await self.read(snap,deed,rid,submit=True)
        if self.c.clock()>=t['expiresAt']:raise ValueError('Review expired before signing.')
        summary=t['data']['summary']
        data,sp,x,outputs=await self.reconstruct(snap,deed,int(summary['network_fee_mojos']),expires=t['expiresAt'],
            coin_id=summary['sols_input_coin_id'],fee_id=summary.get('fee_coin_id'))
        if data!=t['data'] or [h(v.name()) for v in outputs]!=t['outputs']:raise ValueError('Signing request changed. Request a new review.')
        saved_bytes=bytes(x.original_offer)
        if original is not None:exact_import(original,saved_bytes)
        signature_checked=signature(sp,self.c.signature_domain,raw)
        sb=SpendBundle(sp,signature_checked)
        self.j.prepare(t,saved_bytes,sb,x.delivered.coin)
        return await self.read(snap,deed,rid,submit=True)

    async def read(self,snap,deed,rid,submit=False,export=False):
        t=self.saved(snap,deed,rid);result=dict(review_id=rid,summary=t['data']['summary'],transaction_id=None,confirmed_height=None)
        try:r=self.j.execution(t['vaultLauncherId'],t['generationId'],rid,by_quote=True)
        except LookupError:
            if submit:raise ValueError('No signed transaction to resume.')
            if export:return dict(review_id=rid,**t['data'])
            return dict(**result,status='EXPIRED' if self.c.clock()>=t['expiresAt'] else 'DRAFT')
        sb=SpendBundle.from_bytes(r['bundle'])
        if export:
            from chia.wallet.wallet_spend_bundle import WalletSpendBundle
            original=Offer.from_bech32(t['data']['original_offer'])
            file=Offer({},WalletSpendBundle(sb.coin_spends,sb.aggregated_signature),original.driver_dict)
            text=file.to_bech32()
            if bytes(Offer.from_bech32(text).to_valid_spend())!=r['bundle']:raise ValueError('Signed export differs from the saved transaction.')
            return dict(review_id=rid,**t['data'],signed_transaction_offer=text,
                signed_transaction_offer_sha256=h(hashlib.sha256(bytes(file)).digest()),
                signed_transaction_offer_text_sha256=h(hashlib.sha256(text.encode('ascii')).digest()),spend_bundle=dict(coin_spends=[wire(v) for v in sb.coin_spends],
                aggregated_signature=h(bytes(sb.aggregated_signature))),spend_bundle_hex=h(bytes(sb)),spend_bundle_id=h(sb.name()))
        result['transaction_id']=h(sb.name())
        height=await self.c.height(sb,t['outputs'])
        if height is not None:
            self.j.record(r['id'],'confirmed',height)
            return dict(**{**result,'confirmed_height':height},status='CONFIRMED')
        if r['state']=='confirmed':
            self.j.record(r['id'],'prepared');r['state']='prepared'
        if self.c.clock()>=t['expiresAt']:
            observed=await self.c.runtime.provider.observe_exact_protocol_bundle(sb.to_json_dict())
            if observed and observed.get('status') in ('MEMPOOL','CONFIRMED'):return dict(**result,status='SUBMITTED')
            self.j.record(r['id'],'expired');return dict(**result,status='EXPIRED')
        if submit:
            await self.c.push(sb,int(t['data']['summary']['network_fee_mojos']),t['expiresAt'])
            self.j.record(r['id'],'submitted')
            return dict(**result,status='SUBMITTED')
        return dict(**result,status='SUBMITTED' if r['state']=='submitted' else 'SUBMISSION_PENDING')
