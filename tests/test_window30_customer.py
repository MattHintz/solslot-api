"""Synthetic customer review only. No real signature, key, chain transaction or network."""
from copy import deepcopy
from pathlib import Path
from fastapi import HTTPException
import json
import pytest
from chia.types.blockchain_format.program import Program
from chia_rs.sized_bytes import bytes32
from solslot_api.customer_committee import allowed, personal
from solslot_api.generation_chain_evidence import public_bill

def cid(i):
    return '0x'+('%02x'%i)*32

def sample():
    p=json.loads((Path(__file__).parent/'fixtures/window30-public.json').read_bytes())
    assert p['comparisonOnly'] and not p['canOpen'] and not p['canSign']
    return p

def bill_program(params):
    return Program.to([b'PARAMETERS',bytes32.from_hexstr(params['componentId']),bytes32.from_hexstr(params['launcherId']),
                       params['revision'],bytes32.from_hexstr(params['previousValuesHash']),params['values']])

def test_exact():
    x=sample()
    bill,identity=x['bill'],x['projectedProposalId']
    assert bill==public_bill(bill_program(bill['parameters']))
    assert allowed(bill,identity) and not allowed(bill) and not allowed(bill,cid(42))
    assert not allowed(dict(bill,extra=True),identity)
    assert not allowed(dict(bill,billHash=cid(1)),identity)
    assert not allowed(dict(bill,kind='UPGRADE'),identity)
    assert not allowed(dict(bill,parameters={'values':[2592000]}),identity)

@pytest.mark.parametrize('k',['componentId','launcherId','revision','previousValuesHash',0,1,2,3,4,5])
def test_other_bills_even_when_rehashed(k):
    x=sample()
    bid=x['projectedProposalId']
    p=x['bill']['parameters']
    if type(k) is int:p['values'][k]+=1
    elif k=='revision':p[k]+=1
    else:p[k]=cid(21)
    assert not allowed(x['bill'],bid)
    assert not allowed(public_bill(bill_program(p)),bid)

@pytest.mark.parametrize('retained',[True,False])
@pytest.mark.parametrize('scheme',['chia_bls','evm'])
def test_active_and_read_only(retained,scheme):
    x=sample()
    pid=x['projectedProposalId']
    g=x['generationId']
    vault,current,coin=map(cid,[1,2,3])
    w=dict(owner='synthetic',ownerPublicKey='test-key',authType=scheme,generationId=g,
           vault=dict(vaultLauncherId=vault,currentCoinId=current))
    context=dict(vault=dict(launcherId=vault),network='mainnet',generationId=g,
                 owner=dict(address=w['owner'],publicKey=w['ownerPublicKey'],authType=1 if scheme=='chia_bls' else 3))
    req=dict(generationId=g,kind='CAST_VOTE',feeCapMojos=0,proposalId=pid,selected=[dict(vaultLauncherId=vault,coinId=coin)])
    review=dict(network='mainnet',proposal=x['bill'],proposalId=pid,snapshotRoot=x['snapshotRoot'],request=req,
                generationId=g,proposalNonce=1,eligibleSupply=30000,requiredVotes=15000,votingSeconds=259200)
    document=dict(review=review,request=req) if retained else review
    document['holders']=[dict(context=context,request=dict(action='LOCK',vaultCoinId=current,sgtCoinId=coin))]
    assert personal(document,w)==coin
    for k,v in [('proposalId',cid(1)),('snapshotRoot',cid(2)),('generationId',cid(7)),('proposalNonce',True),
                ('proposalNonce',2),('votingSeconds',259201),('requiredVotes',1),('eligibleSupply',0),
                ('requiredVotes',15000.0),('eligibleSupply',30000.0),('network','testnet11'),
                ('votingSeconds',259200.0)]:
        changed=deepcopy(document)
        changed.get('review',changed)[k]=v
        with pytest.raises(HTTPException):personal(changed,w)
    with pytest.raises(HTTPException):personal(document,w|dict(ownerPublicKey='another'))
    with pytest.raises(HTTPException):personal(document,w|dict(vault={'vaultLauncherId':vault,'currentCoinId':cid(33)}))
    bad=deepcopy(document)
    bad['request']['feeCapMojos']=1
    with pytest.raises(HTTPException):personal(bad,w)
    for key,value in [('proposalId',cid(2)),('generationId',cid(3)),('feeCapMojos',False)]:
        bad=deepcopy(document)
        bad['request']=dict(bad['request'],**{key:value})
        with pytest.raises(HTTPException):personal(bad,w)
    if retained:
        bad=deepcopy(document)
        bad['review']['request']=dict(bad['request'],proposalId=cid(2))
        with pytest.raises(HTTPException):personal(bad,w)
    review['proposal']['parameters']['values'][0]=60
    with pytest.raises(HTTPException):personal(document,w)
    assert personal(document,w,require_tip=False)==coin
    with pytest.raises(HTTPException):personal(document,w|dict(owner='another'),require_tip=False)
