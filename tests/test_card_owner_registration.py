"""Exact customer-native fixture, disposable wallet, no RPC, Azure or real signatures."""
import importlib.util,sys
from pathlib import Path
import pytest
from chia.types.blockchain_format.program import Program
from chia_rs import Coin,G2Element
from solslot_api.faucet import FaucetSelectionRestricted
from solslot_api.vault_card_field import on_demand_binding as bind
from tests.test_on_demand_funding import original

from solslot_api.vault_card_field import original_fee_custody as r

def exercise(tmp_path,mp):
    a,c,b,opened,coin=original(tmp_path,mp);w=a['original_signer']();opened.clear()
    seen=[]
    def receive():
        seen.append('custodian');return w
    def sign(coin,conditions):
        return r.owner_card_signature(receive,b,w,coin,conditions,clock=a['clock'])
    guest=r.GuestSplit(lambda:(a['profile'],a['grant'],a['unsigned'],c),a['observe'],a['load'],w,sign,clock=a['clock'])
    nonce='a'*64
    packet=dict(schema=r.conn.ATTEST,kind='single-split',binding=bind.check(b),challenge=nonce,at=a['clock'](),request=r.split_request(a['grant']))
    return a,b,coin,w,guest,packet,nonce,seen

def test_original_attested_exact_split_replays_normal_owner_signature(tmp_path,monkeypatch):
    a,b,coin,w,guest,p,n,opened=exercise(tmp_path,monkeypatch)
    ans=guest.respond(p,n);assert set(ans)=={'signature'} and len(G2Element.from_bytes(bytes.fromhex(ans['signature'])).__bytes__())==96
    from solslot_api.vault_card_field import on_demand_funding as f
    class Remote:
        key=w.key;address_puzzle_hash=w.address_puzzle_hash;network=w.network
        def _delegated_signature(self,unused_coin,unused_conditions):return bytes.fromhex(guest.respond(p,n)['signature'])
    a['original_signer']=Remote
    first=f.sign_once(**a);count=len(opened)
    assert first['state']=='SIGNED_RETAINED' and not first['submitted'] and f.sign_once(**a)==first and len(opened)==count

@pytest.mark.parametrize('hold',['reservation','unavailable-reservations','other-purpose'])
def test_original_wallet_veto_retained(tmp_path,monkeypatch,hold):
    a,b,coin,w,guest,p,n,opened=exercise(tmp_path,monkeypatch)
    if hold=='reservation':w.add_coin_reservation_source(lambda:['0x'+coin.name().hex()])
    elif hold=='unavailable-reservations':
        def broken():raise OSError('Fixture journal not available')
        w.add_coin_reservation_source(broken)
    else:w.restrict_coin_selection_to('original-unrelated-commitment')
    with pytest.raises(FaucetSelectionRestricted):guest.respond(p,n)
    assert opened==['custodian']

@pytest.mark.parametrize('bad',['wrong-source','outside-fee','after-payment','after-recovery','invalid-signature','wrong-native-conditions','wrong-binding','lost-restore'])
def test_closed_cases(tmp_path,monkeypatch,bad):
    a,b,coin,w,guest,p,n,opened=exercise(tmp_path,monkeypatch)
    if bad in {'wrong-source','outside-fee','after-payment','after-recovery','invalid-signature'}:
        if bad=='invalid-signature':monkeypatch.setattr(w,'sign_delegated_spend',lambda *_:bytes(G2Element()))
        checkcoin=Coin(coin.name(),coin.puzzle_hash,101) if bad in ('wrong-source','outside-fee') else coin
        if bad=='outside-fee':checkcoin=Coin(coin.parent_coin_info,coin.puzzle_hash,coin.amount-1)
        tm=b['scope']['paymentExpiresAt'] if bad=='after-payment' else b['recoveryExpiresAt'] if bad=='after-recovery' else a['clock']()
        with pytest.raises(ValueError):r.owner_card_signature(lambda:w,b,w,checkcoin,Program.to([]),clock=lambda:tm)
    else:
        if bad=='wrong-native-conditions':p['request']={**p['request'],'conditionsHash':'1'*64}
        elif bad=='wrong-binding':p['binding']='b'*64
        else:a['control_reader']()['sourceAndRestoreVerified']=False
        with pytest.raises(ValueError):guest.respond(p,n)
        assert opened==[]

def test_registered_owner_requires_real_phase_and_live_on_both_sides_of_call(tmp_path,monkeypatch):
    from solslot_api.vault_card_field import card_owner_registration as reg
    a,b,coin,w,guest,p,n,seen=exercise(tmp_path,monkeypatch)
    monkeypatch.setattr(reg,'FEE_PUBLIC',bytes(w.key.wallet_pk).hex())
    monkeypatch.setattr(reg.card,'principal',lambda name,user:None if (name,user)==(r.GUEST_UNIT,'solslot-govfee') else (_ for _ in ()).throw(ValueError()))
    cp=a['control_reader']()
    inp={'custody-enrollment.json':{'connectionAction':reg.CONNECTION,'accessDecision':reg.NATIVE,'bindingSha256':bind.check(b),'connectionExpiresAt':b['recoveryExpiresAt']},'installation.json':a['profile'],'grant.json':a['grant'],'custody-control.json':cp}
    def selection(unit):return r.grants.qualify(unit,profile=a['profile'],grant=a['grant'],unsigned=a['unsigned'],control=cp,observe=a['observe'],load=a['load'],clock=a['clock'])
    kwargs=dict(order=a['load'],public=inp.__getitem__,current=selection,clock=a['clock'],serve=lambda load:load())
    called=[]
    def allowed(use):called.append(use);return w
    assert reg.run_registered(allowed,**kwargs) is w and len(called)==1
    old=cp['bankHealthy'];cp['bankHealthy']=False
    with pytest.raises(ValueError):reg.run_registered(allowed,**kwargs)
    assert len(called)==1
    cp['bankHealthy']=old
    def race(use):cp['sourceAndRestoreVerified']=False;return w
    with pytest.raises(ValueError):reg.run_registered(race,**kwargs)
    cp['sourceAndRestoreVerified']=True
    inp['custody-enrollment.json']['bindingSha256']='3'*64
    with pytest.raises(ValueError):reg.run_registered(allowed,**kwargs)
    assert len(called)==1

def test_unenrolled_original_guest_has_no_fallback_provider():
    with pytest.raises(ValueError,match='registration by the actual custody owner'):
        r.original_guest()
    assert not hasattr(r,'original_wallet')

def test_six_child_wallets_preserve_public_signing_and_reservations(tmp_path,monkeypatch):
    a,b,parent,w,_,_,_,_=exercise(tmp_path,monkeypatch)
    for amount in r.rules.CHILDREN:
        coin=Coin(parent.name(),parent.puzzle_hash,amount)
        c=Program.to([[51,coin.puzzle_hash,amount-100]])
        w.add_coin_reservation_source(lambda:())
        sig=r.owner_card_signature(lambda:w,b,w,coin,c,clock=a['clock'])
        assert len(sig)==96
        w.add_coin_reservation_source(lambda c=coin:['0x'+c.name().hex()])
        with pytest.raises(FaucetSelectionRestricted):
            r.owner_card_signature(lambda:w,b,w,coin,c,clock=a['clock'])
