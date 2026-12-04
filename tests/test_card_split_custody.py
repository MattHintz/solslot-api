"""Only synthetic Azure observations and a disposable BLS key. No network operation."""
from dataclasses import replace
from hashlib import sha256
from urllib.parse import urlsplit
import pytest
from solslot_api.vault_card_field import treasury_credential as wc, returned_card_split as policy
from solslot_api.vault_card_field.private_fee_policy import canonical
from .test_returned_card_split import trial

def setup(tmp_path,mp,kind='tonight',unit=wc.UNIT_SPLIT):
    args,prior,_,coin=trial(tmp_path,mp);g=args['grant'];id,begin,buyer,end=wc.FIELDS[kind]
    g.update(release=id,notBefore=begin,expiresAt=buyer);pp=dict(args['profile'],release=id,grantSHA256=sha256(canonical(g)).hexdigest());now=begin+2
    obs=replace(prior,observed_at=now,protected_inputs_checked_at=now,fee_checked_at=now,claims_checked_at=now)
    e=dict(host='disposable-test-host',identity='disposable-test-identity',vault='dummy.example.invalid',record='disposable',version='42',expiry=end+300,tags={'purpose':'disposable'})
    mp.setattr(wc,'ENROLLMENT_SHA256',sha256(canonical(e)).hexdigest())
    ctrl=dict(schedule=kind,release=id,activeReleases=[id],decision=g['action'],checkAt=now,bankHealthy=True,
              sourceAndRestoreVerified=True,cutoffArmed=True,state='UNSPENT_SOURCE',confirmedOutputs=[],priorFirstUseAbsent=kind=='tomorrow',grantSHA256=pp['grantSHA256'])
    calls=[];out=[];lease={'enabled':True,'exp':e['expiry']}
    def fake(host,path,headers,*,tls):
        calls.append((host,path,tls))
        if host=='169.254.169.254':return dict(resource='https://vault.azure.net',token_type='Bearer',access_token='disposable')
        assert host==e['vault'] and tls and path=='/secrets/disposable/42?api-version=7.4' and headers=={'Authorization':'Bearer disposable'}
        return {'attributes':lease,'id':'https://'+host+path.split('?')[0],'tags':e['tags'],'value':'19'*32}
    kwargs=dict(uid=0,peer=b'\0af01/unit/'+unit.encode()+b'/treasury-key',host=e['host'],enrollment=e,profile=pp,grant=g,unsigned=args['unsigned'],control=ctrl,observe=lambda _:obs,now=lambda:now,fetch=fake,send=out.append)
    return kwargs,calls,out,coin,lease

def test_exact_unit_version_puzzle_reads_only_disposable_and_no_extra_scopes(tmp_path,monkeypatch):
    a,calls,out,_,lease=setup(tmp_path,monkeypatch)
    wc.deliver(wc.UNIT_SPLIT,**a)
    assert len(calls)==2 and out==[b'19'*32]
    lease['enabled']=False
    with pytest.raises(ValueError):wc.deliver(wc.UNIT_SPLIT,**a)
    assert out==[b'19'*32]

@pytest.mark.parametrize('case',['foreign-unit','release-user','new-host','wrong-name','unsealed-enrollment','expired','bank-uncertain','restore','two-windows','fallback-used','no-timer','pending'])
def test_deny_before_any_provider_call(tmp_path,monkeypatch,case):
    a,calls,out,_,_=setup(tmp_path,monkeypatch,'tomorrow')
    if case=='foreign-unit':a['peer']=b'\0beef/unit/solslot-buyer.service/treasury-key'
    if case=='release-user':a['uid']=1000
    if case=='new-host':a['host']='another-vm'
    if case=='wrong-name':a['peer']=a['peer']+b'-copy'
    if case=='unsealed-enrollment':a['enrollment']={**a['enrollment'],'vault':'other.invalid'}
    if case=='expired':a['now']=lambda:wc.FIELDS['tomorrow'][3]
    if case=='bank-uncertain':a['control']['bankHealthy']=False
    if case=='restore':a['control']['sourceAndRestoreVerified']=False
    if case=='two-windows':a['control']['activeReleases'].append(wc.FIELDS['tonight'][0])
    if case=='fallback-used':a['control']['priorFirstUseAbsent']=False
    if case=='no-timer':a['control']['cutoffArmed']=False
    if case=='pending':old=a['observe'](None);a['observe']=lambda _:replace(old,pending=True)
    with pytest.raises(ValueError):wc.deliver(wc.UNIT_SPLIT,**a)
    assert calls==out==[]

def test_phase_signer_only_after_six_exact_outputs_confirmed(tmp_path,monkeypatch):
    from chia_rs import Coin
    a,calls,out,coin,_=setup(tmp_path,monkeypatch,unit=wc.UNIT_FEES)
    with pytest.raises(ValueError):wc.deliver(wc.UNIT_FEES,**a)
    assert calls==out==[]
    a['control']['state']='SPLIT_CONFIRMED'
    a['control']['confirmedOutputs']=['0x'+Coin(coin.name(),coin.puzzle_hash,n).name().hex() for n in policy.CHILDREN]
    wc.deliver(wc.UNIT_FEES,**a);assert len(out)==1
