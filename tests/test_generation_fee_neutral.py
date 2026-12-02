"""Use ordinary Testnet builders and signed synthetic wallets for two full fee-neutral rounds."""
import pytest
import asyncio
from types import SimpleNamespace as NS
from uuid import uuid4
from tests.fee_neutral_sim_primary import SimPrimary
from solslot_api.generation_fee_neutral import submit_fee_neutral, JointFeeNeutralAuthority, ACTION
from solslot_api.protocol_submission import ProtocolSubmissionError
from solslot_api import protocol_admission, generation_fee_neutral_closeout as closeout

from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from eth_keys import keys
from solslot_api.generation_chain_evidence import public_bill, resolve_generation_chain
from solslot_api.generation_consents import GenerationConsentStore, prepare_consent, sign_consent
from solslot_api.generation_execution import MaintenanceRequest, prepare_maintenance
from solslot_api.generation_holder_ballots import GenerationBallotStore, prepare_holder_ballot, assemble_holder_ballot, sign_holder_ballot
from solslot_api.generation_holder_evidence import preparation_custody_anchors
from solslot_api.generation_operations import GenerationOperationJournal, reconcile_saved_operation
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute
from tests.test_generation_consents import initialized, request, h
from tests.test_generation_holder_ballots import request as holder_request, sign
from tests.test_generation_genesis_core import core

CAP = 1_000_000_000
STEPS=['OPEN_PROPOSAL','ANCHOR_VOTE','FINALIZE_VOTE','APPLY_STATUTES','UNLOCK_STAKES']

@pytest.mark.asyncio
@pytest.mark.parametrize("grace_start", [None, "FINALIZE_VOTE", "APPLY_STATUTES"])
async def test_real_previous_record_to_same_signed_nav_with_no_treasury_inputs(core,tmp_path,monkeypatch,grace_start):
    c=core
    built,chain=await initialized(c)
    cs=GenerationConsentStore(str(tmp_path/'consent.db'),c.prep.generation_id)
    bs=GenerationBallotStore(str(tmp_path/'holder.db'),c.prep.generation_id)
    js=GenerationOperationJournal(str(tmp_path/'operations.db'),c.prep.generation_id)
    cid=built.anchor.economic_components[0].component_id
    original_owners={h(i.sgt_owner_puzzle_hash) if isinstance(i.sgt_owner_puzzle_hash,bytes) else i.sgt_owner_puzzle_hash for i in c.prep.administrators[:2]}
    async def readchain():
        return await resolve_generation_chain(built.anchor,provider=c.provider)
    def inputs(chain):
        return {name:h(getattr(chain,name).current.coin.name()) for name in ('registry','governance','holdings')}
    async def fresh_request(kind, proposal=None, **extra):
        view=await readchain()
        current=inputs(view)
        if kind=='APPLY_STATUTES':
            current['components']={h(cid):h(view.economic_components[cid].current.coin.name())}
        doc=dict(kind=kind,generationId=c.prep.generation_id,requestKey=maintenance_keys[kind] if version==2 else f'{version}-{kind}',expectedInputs=current,feeCapMojos=0 if version==2 else CAP,**extra)
        if proposal:doc['proposalId']=proposal
        req=MaintenanceRequest.model_validate(doc)
        args=dict(anchor=built.anchor,provider=c.provider,journal=js,clock=lambda:int(c.sim.timestamp))
        receipt=await prepare_maintenance(req,**args)
        assert receipt['operationId']==(await prepare_maintenance(req,**args))['operationId']
        return js.protocol_bundle(receipt['operationId']),receipt
    async def confirm(kind,bundle,receipt):
        removals={h(x.name()):int(x.amount) for x in bundle.removals()}
        additions={h(x.name()):int(x.amount) for x in bundle.additions()}
        assert len(removals)==len(bundle.coin_spends) and not seen.intersection(removals)
        assert sum(removals.values())==sum(additions.values())
        before_height=c.sim.block_height
        if version==1:
            assert await c.client.push_tx(bundle)==(Status.SUCCESS,None)
        else:
            nonlocal authority
            if kind == grace_start:
                if int(c.sim.timestamp) < closeout.START:
                    c.sim.pass_time(uint64(closeout.START-int(c.sim.timestamp)+1))
                    await c.sim.farm_block()
                authority=closeout.CloseoutAuthority(authority)
                await closeout.verify_originals(state_for_gate,authority)
            api_body=NS(generation_id=authority.generation_id,intent_hash=receipt['intentHash'],fee_cap_mojos=int(receipt['feeCapMojos']))
            async def send():
                return await submit_fee_neutral(state_for_gate,receipt['operationId'],api_body,authority,clock=clock)
            if isinstance(authority, closeout.CloseoutAuthority):
                with pytest.raises(ValueError,match='window closed'):
                    await submit_fee_neutral(state_for_gate,receipt['operationId'],api_body,authority,clock=lambda:closeout.END)
            if kind=='OPEN_PROPOSAL':
                from dataclasses import replace
                invalid=NS(**{**vars(api_body),'fee_cap_mojos':0})
                with pytest.raises(ValueError,match='differs from scope'):
                    await submit_fee_neutral(state_for_gate,receipt['operationId'],invalid,authority,clock=clock)
                with pytest.raises(ValueError,match='window closed'):
                    await submit_fee_neutral(state_for_gate,receipt['operationId'],api_body,authority,clock=lambda:authority.open_before)
                with pytest.raises(ValueError,match='two saved|Two saved',):
                    await submit_fee_neutral(state_for_gate,receipt['operationId'],api_body,replace(authority,proposal_id='0x'+'66'*32),clock=clock)
                provider.minimum=1
                with pytest.raises(ValueError,match='positive minimum fee'):await send()
                assert not provider.pushes and js.saved_funding(receipt['operationId']) is None
                provider.minimum=0
                provider.used=99_000_000_000
                with pytest.raises(ValueError,match='insufficient room'):await send()
                assert not provider.pushes and js.saved_funding(receipt['operationId']) is None
                provider.used=0
            if kind=='ANCHOR_VOTE':
                provider.reject_next=True
                with pytest.raises(ProtocolSubmissionError):await send()
                assert js.status(receipt['operationId'])['stage']=='RECONCILING'
            if kind=='OPEN_PROPOSAL':
                replies=await asyncio.gather(send(),send())
                assert all(r['stage'] in ('DISPATCHING','SUBMITTED') for r in replies)
            dispatched=await send()
            assert dispatched['stage']=='SUBMITTED' and provider.pushes.count(h(bundle.name()))==1
            assert (await send())['stage']=='SUBMITTED' and provider.pushes.count(h(bundle.name()))==1
            retained=js.saved_funding(receipt['operationId'])
            assert retained['feeCoinId'] is None and retained['feeMojos']==retained['backingMojos']=='0'
            if isinstance(authority,closeout.CloseoutAuthority):
                assert retained['originalAuthority']==authority.original.fingerprint and retained['action']==closeout.ACTION
            assert retained['authority']==authority.fingerprint

        item=c.sim.mempool_manager.get_mempool_item(bundle.name())
        assert item and item.fee==0 and item.cost>0
        await c.sim.farm_block()
        for coin_id in set(removals)-set(additions):
            cr=await c.client.get_coin_record_by_name(bytes32.from_hexstr(coin_id))
            assert cr and cr.spent_block_index==c.sim.block_height and cr.spent_block_index>before_height
        if version==2:
            if kind=='OPEN_PROPOSAL' and grace_start is not None:
                monkeypatch.setattr(closeout,'OPENING_ID',h(bundle.name()))
                monkeypatch.setattr(closeout,'OPENING_HEIGHT',int(c.sim.block_height))
                output=next(coin for coin in bundle.additions() if coin not in set(bundle.removals()))
                record=await c.client.get_coin_record_by_name(output.name())
                monkeypatch.setattr(closeout,'OPENED_AT',int(record.timestamp))
            restored_journal=GenerationOperationJournal(str(tmp_path/'operations.db'), c.prep.generation_id)
            state_for_gate.generation_operations=restored_journal
            ordinary=await reconcile_saved_operation(restored_journal,receipt['operationId'],provider,clock=clock)
            assert ordinary['stage']=='CONFIRMED' and ordinary['confirmedHeight']==c.sim.block_height
            confirmed=await send()
            assert confirmed['stage']=='CONFIRMED' and confirmed['confirmedHeight']==c.sim.block_height
            assert provider.pushes.count(h(bundle.name()))==1
        rows.append(dict(kind=kind,operationId=receipt['operationId'],transactionId=h(bundle.name()),cost=int(item.cost),
                         feeMojos=int(item.fee),height=int(c.sim.block_height),
                         inputCount=len(removals),outputCount=len(additions),netMojos=sum(removals.values())-sum(additions.values())))
        seen.update(removals)
    provider=SimPrimary(c)
    state_for_gate=NS(generation_index=NS(anchor=built.anchor),coinset=provider,generation_operations=js,
                      generation_consents=cs,generation_ballots=bs)
    clock=lambda:int(c.sim.timestamp)
    monkeypatch.setattr(protocol_admission,'time',NS(time=clock))
    prior_records=()
    maintenance_keys={kind:str(uuid4()) for kind in STEPS[1:]}
    collection = '0x' + '83' * 32
    initial = [collection, 75000000000, 75000000000, 1, 1796083200, 1796169600, 1]
    latest = [collection, 75000000000, 75000000000, 2, 1796191200, 1796277600, 1]
    for version,raw in enumerate((initial,latest),1):
        seen=set()
        rows=[]
        when=raw[4]+5000 if version==1 else 1796244117
        assert int(c.sim.timestamp)<when
        c.sim.pass_time(uint64(when-int(c.sim.timestamp)));await c.sim.farm_block()
        now=int(c.sim.timestamp)-1
        chain=await readchain()
        state=chain.economic_components[cid].state
        entry=CollectionStatute(bytes32.from_hexstr(raw[0]),*raw[1:])
        bill,updated,recordset=state.record_change('COLLECTION',prior_records,entry)
        native=public_bill(bill)['statutes']
        public_intent=dict(native,currentRecords=[] if version==1 else [initial])
        pins=inputs(chain)
        pins['components']={h(cid):h(chain.economic_components[cid].current.coin.name())}
        consent=request(built.anchor,chain,key=f'publication-v{version}',proposalKind='STATUTES',upgrade=None,
                        statutes=public_intent,expectedInputs=pins,feeCapMojos=CAP)
        publication=await prepare_consent(consent,anchor=built.anchor,provider=c.provider,store=cs,clock=lambda:now)
        for challenge in publication['challenges']:
            slot=challenge['slot']
            sig=keys.PrivateKey(bytes([slot+1])*32).sign_msg_hash(bytes32.from_hexstr(challenge['digest'])).to_bytes()
            await sign_consent(publication['packageId'],slot,sig,anchor=built.anchor,provider=c.provider,store=cs,clock=lambda:now)
        selected=holder_request(c,chain,publication['proposalId'],[1,2],key=f'holders-v{version}',consent_id=publication['packageId']).model_copy(update={'fee_cap_mojos':CAP})
        ballot=await prepare_holder_ballot(selected,anchor=built.anchor,provider=c.provider,store=bs,consents=cs,
                                           custodies=preparation_custody_anchors(c.prep),clock=lambda:now)
        assert ballot['requiredVotes']==15000 and ballot['selectedWeight']==20000
        parents={r.coin_id for r in selected.selected}
        if version==2:
            bindings=tuple((r.coin_id,r.vault_launcher_id,next(x.sgt_owner_puzzle_hash for x in
                c.prep.administrators if x.custody.launcher_id==r.vault_launcher_id)) for r in selected.selected)
            authority=JointFeeNeutralAuthority(ACTION,c.prep.generation_id,publication['proposalId'],publication['packageId'],
                ballot['packageId'],publication['billHash'],bindings,('ballot:'+ballot['packageId'],*(maintenance_keys[kind] for kind in STEPS[1:])),
                tuple(raw),now+400,closeout.START if grace_start else now+8000)
        for participant in ballot['holders']:
            slot=next(i.slot for i in c.prep.administrators if i.custody_owner_public_key==participant['context']['owner']['publicKey'])
            await sign_holder_ballot(ballot['packageId'],participant['request']['sgtCoinId'],sign(participant,keys.PrivateKey(bytes([slot])*32)),
                                     provider=c.provider,store=bs,clock=lambda:now)
        args=dict(anchor=built.anchor,provider=c.provider,store=bs,consents=cs,journal=js,clock=lambda:now)
        op=await assemble_holder_ballot(ballot['packageId'],**args)
        assert op['operationId']==(await assemble_holder_ballot(ballot['packageId'],**args))['operationId']
        await confirm(STEPS[0],js.protocol_bundle(op['operationId']),op)
        bundle,op=await fresh_request(STEPS[1])
        await confirm(STEPS[1],bundle,op)
        view=(await readchain()).public_status(int(c.sim.timestamp))
        prop=view['proposal']
        assert prop['yesWeight']==20000 and prop['requiredVotes']==15000 and prop['votingClosesAt']-prop['openedAt']==3600
        premature=None
        try:
            early,_=await fresh_request(STEPS[2])
        except ValueError as exc:
            premature=str(exc)
        else:
            outcome=await c.client.push_tx(early)
            assert outcome[0]!=Status.SUCCESS
            premature=str(outcome[1])
        deadline=prop['votingClosesAt']
        c.sim.pass_time(uint64(deadline-int(c.sim.timestamp)+1));await c.sim.farm_block()
        bundle,op=await fresh_request(STEPS[2])
        await confirm(STEPS[2],bundle,op)
        bundle,op=await fresh_request(STEPS[3],proposal=publication['proposalId'],statutes=public_intent)
        await confirm(STEPS[3],bundle,op)
        view=(await readchain()).public_status(int(c.sim.timestamp))
        assert view['statutesWitnesses'][h(cid)]['COLLECTION']==[raw] and view['approvedActionCount']==0
        locked=view['closedStakes']
        assert len(locked)==2 and {r['ownerPuzzleHash'] for r in locked}==original_owners
        assert all(r['proposalId']==publication['proposalId'] and r['amount']==10000 for r in locked)
        locations={}
        for row in locked:
            record=await c.client.get_coin_record_by_name(bytes32.from_hexstr(row['coinId']))
            assert h(record.coin.parent_coin_info) in parents and record.spent_block_index==0
            locations[row['coinId']]=dict(original=h(record.coin.parent_coin_info),owner=row['ownerPuzzleHash'])
        ids=sorted(locations)
        bundle,op=await fresh_request(STEPS[4],stakes={'coinIds':ids})
        await confirm(STEPS[4],bundle,op)
        final=await readchain()
        returns=[]
        for coin in bundle.additions():
            parent=h(coin.parent_coin_info)
            if parent not in locations:continue
            holding=final.holdings.state[0].holdings[coin.name()]
            assert h(holding.owner_hash)==locations[parent]['owner'] and coin.amount==holding.amount==10000
            recovered=await c.client.get_coin_record_by_name(coin.name())
            assert recovered and recovered.spent_block_index==0 and recovered.confirmed_block_index==c.sim.block_height
            returns.append(dict(**locations[parent],locked=parent,returned=h(coin.name()),amount=10000))
        assert len(returns)==2 and len({r['returned'] for r in returns})==2 and len({r['original'] for r in returns})==2
        assert final.public_status(int(c.sim.timestamp))['supply']['locked']==0
        assert [r['kind'] for r in rows]==STEPS and len({r['transactionId'] for r in rows})==5
        assert final.economic_components[cid].state.state()==updated.state()
        prior_records=recordset
