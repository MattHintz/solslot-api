"""Synthetic, no-network regression. Never construct or submit a real ballot."""
from tests.test_mainnet_valuation_export import fixture
from unittest.mock import AsyncMock
from types import SimpleNamespace as NS
from solslot_api import mainnet_valuation_export as fee
import pytest

@pytest.mark.asyncio
@pytest.mark.parametrize('case',[
    'normal','bad-parent','bad-middle','wrong-fork','wrong-tip','wrong-index','missing-middle','moved-while-checking',
    'over-limit','unpaid','occupied','other-operation','wider-gap','on-retry','cost-change'])
async def test_quote_superseded_twice(fixture,case):
    f=fixture
    original=f.state['blockchain_state']['peak']
    height=original['height']
    mid=dict(height=height+1,header_hash='02'*32,prev_hash=original['header_hash'])
    end=dict(height=height+2,header_hash='03'*32,prev_hash=mid['header_hash'])
    if case=='wider-gap':end['height']+=2
    def state(record):
        return dict(f.state,blockchain_state=dict(f.state['blockchain_state'],peak=record))
    first=dict(original)
    if case=='wrong-fork':first['header_hash']='09'*32
    if case=='bad-parent':mid['prev_hash']='09'*32
    if case=='bad-middle':mid['header_hash']='08'*32
    if case=='wrong-index':mid['height']=height+6
    if case=='wrong-tip':end['prev_hash']='07'*32
    def block(n):
        assert n in [height,height+1]
        if n==height+1 and case=='missing-middle':return dict(success=False)
        return dict(success=True,block_record=first if n==height else mid)
    f.node.primary=NS(get_block_record_by_height=AsyncMock(side_effect=block))
    f.node.get_blockchain_state_primary.side_effect=[f.state,f.state,state(end),state(end)]
    f.bundle.removals=lambda:[NS(amount=1 if case=='unpaid' else 6)]
    f.fee['peak_height']=height+1
    f.fee['estimates']=[6 if case=='over-limit' else 0 if case=='unpaid' else 5]
    if case=='occupied':f.node._primary_inputs_clear.return_value=False
    if case=='cost-change':fee.admission_conditions.side_effect=[f.conditions,NS(cost=1001)]
    opts=dict(expected_fee=0 if case=='unpaid' else 5,max_cost=1000,detect_advance=case!='other-operation')
    if case=='on-retry':opts.update(retry_tip=(height,original['header_hash']))
    with pytest.raises(ValueError) as stop:
        await fee.check_network_fee(f.bundle, f.node, 300, **opts)
    if case=='over-limit':assert type(stop.value) is fee.QuoteOverCap
    elif case=='occupied':assert type(stop.value) is fee.QuoteInputUnavailable
    elif case not in ('normal','moved-while-checking'):
        assert type(stop.value) is ValueError
    else:
        assert type(stop.value) is fee.QuoteAdvanced
        assert stop.value.tip==(height+2,'03'*32)
        assert f.node.get_fee_estimate.await_count==1
        f.fee['peak_height']=height+2
        if case=='moved-while-checking':end['header_hash']='04'*32
        f.node.get_blockchain_state_primary.side_effect=[state(end)]*4
        if case=='moved-while-checking':
            with pytest.raises(fee.QuoteAdvanced):
                await fee.check_network_fee(f.bundle,f.node,300,**opts,retry_tip=stop.value.tip)
            assert f.node.get_fee_estimate.await_count==1
        else:
            result=await fee.check_network_fee(f.bundle,f.node,300,**opts,retry_tip=stop.value.tip)
            assert result['feeMojos']==5 and result['quoteHeight']==height+2
            assert f.node.get_fee_estimate.await_count==2

@pytest.mark.asyncio
@pytest.mark.parametrize('variant',['advancing','offer-changed','invalidated','advance-again','tip-replaced','fee-too-high','new-pending','closing'])
async def test_click_has_only_one_new_quote_and_stops_at_fake_reservation(fixture,monkeypatch,variant):
    """Real holder delivery control flow. No wallets, journal writes or transport."""
    from solslot_api import customer_committee as cc
    from unittest.mock import Mock
    from fastapi import HTTPException
    f=fixture
    package='placeholder'
    token=object()
    now=1234
    doc={'expiresAt':now+(35 if variant=='closing' else 500)}
    runtime=NS(provider=f.node,clock=lambda: now,index=NS(anchor=None))
    # No path beyond this boundary exists in this test.
    class ReachedGate(Exception):pass
    journal=NS(saved=Mock(return_value=None),pending_for=Mock(return_value=None),
        reserve=Mock(side_effect=ReachedGate()),status=Mock(return_value=dict(stage='READY')))
    board=NS(journal=journal,accepting=True)
    count=0
    def recheck(*a):
        nonlocal count
        count+=1
        if variant=='invalidated':board.accepting=False
        if variant=='new-pending':journal.pending_for.return_value={'pending':True}
    monkeypatch.setattr(cc,'ballot_inputs_unchanged',AsyncMock(side_effect=recheck))
    monkeypatch.setattr(cc,'unchanged',Mock())
    monkeypatch.setattr(cc,'build_holder_operation',AsyncMock(return_value=NS(bundle=lambda:f.bundle)))
    monkeypatch.setattr(cc.holder_fee,'current',Mock(return_value=None if variant=='offer-changed' else token))
    cap=cc.holder_fee.FEE
    f.bundle.removals=lambda:[NS(amount=cap+1)]
    h=f.state['blockchain_state']['peak']['height']
    def state(i):
        head={'height':h+i,'header_hash':('%02x'%(i+1))*32,'prev_hash':('%02x'%i)*32}
        return dict(f.state,blockchain_state=dict(f.state['blockchain_state'],peak=head))
    def fetch(n):
        return dict(success=True,block_record=state(n-h)['blockchain_state']['peak'])
    f.node.primary=NS(get_block_record_by_height=AsyncMock(side_effect=fetch))
    f.node.get_blockchain_state_primary.side_effect=[state(x) for x in (0,0,2,2,2,
        3 if variant=='tip-replaced' else 2,2,3 if variant=='advance-again' else 2)]
    f.fee.update(peak_height=h+1,estimates=[cap+1 if variant=='fee-too-high' else cap])
    async def preflight(b,offer,p,retry_tip=None):
        assert b is f.bundle and offer is token and p is f.node
        if retry_tip is not None:f.fee['peak_height']=h+2
        return b,await fee.check_network_fee(b,p,300,expected_fee=cap,max_cost=1000,
                                            detect_advance=True,retry_tip=retry_tip)
    monkeypatch.setattr(cc.holder_fee,'preflight',preflight)
    if variant=='advancing':
        with pytest.raises(ReachedGate):
            await cc._deliver(board,runtime,None,doc,package,'gov','holder',sponsor=token)
        assert count==2 and f.node.get_fee_estimate.await_count==2
        journal.reserve.assert_called_once()
        return
    with pytest.raises(HTTPException) as stop:
        await cc._deliver(board,runtime,None,doc,package,'gov','holder',sponsor=token)
    assert stop.value.status_code==409
    code='VOTE_NETWORK_PRICE' if variant=='fee-too-high' else 'VOTE_NETWORK_MOVED'
    assert stop.value.detail==code
    assert f.node.get_fee_estimate.await_count==(2 if variant=='advance-again' else 1)
    journal.reserve.assert_not_called()
