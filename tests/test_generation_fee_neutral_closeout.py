from dataclasses import replace
from types import SimpleNamespace as NS
from uuid import uuid4

import pytest

from solslot_api import generation_fee_neutral as neutral
from solslot_api import generation_fee_neutral_closeout as closeout
from solslot_api import generation_fee_neutral_desk as desk

def ident(n):
    return '0x' + f'{n:064x}'

def scope():
    holder = ident(5)
    old = neutral.JointFeeNeutralAuthority(
        neutral.ACTION, ident(1), ident(2), ident(3), holder, ident(6),
        ((ident(7),ident(8),ident(9)),(ident(10),ident(11),ident(12))),
        ('ballot:'+holder, *(str(uuid4()) for _ in range(4))),
        (ident(13),75000000000,75000000000,2,1796191200,1796277600,1),
        closeout.START-3600, closeout.START)
    return closeout.CloseoutAuthority(old)

@pytest.mark.parametrize('change',['other action','early','late','extra kind','different original','missing original','extra value'])
def test_unapproved_overlay_rejected(change):
    document=dict(action=closeout.ACTION, startsAt=closeout.START, closesAt=closeout.END, kinds=list(closeout.KINDS), originalPolicy={})
    if change=='other action':
        document['action']='other'
        assert closeout.unwrap(document) is document  # Original reader then rejects the unknown action.
        with pytest.raises((KeyError,ValueError)): neutral.JointFeeNeutralAuthority(**{**scope().original.__dict__, 'action':'other'})
        return
    if change=='early': document['startsAt']-=1
    if change=='late': document['closesAt']+=1
    if change=='extra kind': document['kinds'].append('ANCHOR_VOTE')
    if change=='different original': document['originalPolicy']={'closesAt':closeout.END}
    if change=='missing original': del document['originalPolicy']
    if change=='extra value': document['amount']=1
    with pytest.raises(ValueError): closeout.unwrap(document)

@pytest.mark.parametrize('kind',neutral.KINDS)
def test_closeout_request_keys_are_limited(kind):
    s=scope()
    row=dict(kind=kind,generationId=s.generation_id,network='testnet11', review={'requestKey':s.request_keys[neutral.KINDS.index(kind)]})
    assert desk.requires_operation(s,row)==(kind in closeout.KINDS)
    assert not desk.requires_operation(s,{**row,'network':'mainnet'})
    assert not desk.requires_operation(s,{**row,'generationId':ident(99)})
    assert not desk.requires_operation(s,{**row,'review':{'requestKey':str(uuid4())}})
    for actual in (closeout.START-1, closeout.END):
        assert desk.next_step(NS(),s,actual)==(None,None)
    with pytest.raises(ValueError):replace(s,closes_at=closeout.END+1)

def test_missing_originals_fail_before_approval_or_wallet():
    s=scope()
    with pytest.raises(ValueError,match='Both opening and clock'):
        closeout.original_rows(NS(request_status=lambda key:None),s)
    for kind in neutral.KINDS[:2]:
        with pytest.raises(ValueError,match='final three'):
            desk.require_prepare(NS(kind=kind),NS(),s,closeout.START+1)
