"""Check an exact split signed on the other side of the approved peer, then replay retained bytes."""
from dataclasses import replace
import pytest
from chia_rs import AugSchemeMPL,G2Element
from chia.types.blockchain_format.program import Program
from solslot_api.vault_card_field import original_fee_custody as custody,on_demand_funding as funded
from tests.test_on_demand_funding import original

def test_guest_split_recorded_once_and_restricts_substitution(tmp_path,monkeypatch):
    a,c,b,opened,coin=original(tmp_path,monkeypatch);clock=a['clock'];w=a['original_signer']();opened.clear()
    inputs=lambda:(a['profile'],a['grant'],a['unsigned'],c);calls=[]
    def raw(coin,conditions):
        calls.append(coin.name());return w._delegated_signature(coin,conditions)
    g=custody.GuestSplit(inputs,a['observe'],a['load'],w,raw,clock=clock)
    class Peer:
        def call(self,make):
            n='a'*64;packet=make(n)
            for override in [dict(challenge='b'*64),dict(at=clock()-13),dict(binding='b'*64),dict(kind='native-fee'),dict(request={**packet['request'],'coin':'0x'+'b'*64}),dict(request={**packet['request'],'fee':0})]:
                with pytest.raises((ValueError,TypeError)):g.respond(dict(packet,**override),n)
            return g.respond(packet,n)
    co=custody.CoordinatingSplit(Peer(),inputs=inputs,observe=a['observe'],load=a['load'],clock=clock)
    class Proxy:
        key=w.key;network=w.network;address_puzzle_hash=w.address_puzzle_hash
        def _delegated_signature(self,coin,conditions):
            request=custody.split_request(a['grant'])
            assert conditions.get_tree_hash().hex()==request['conditionsHash']
            sig=bytes.fromhex(co.sign(request)['signature'])
            assert AugSchemeMPL.verify(w.key.wallet_pk,bytes(Program.to((1,conditions)).get_tree_hash())+bytes(coin.name())+w.agg_sig_me_data,G2Element.from_bytes(sig))
            return sig
    a['original_signer']=Proxy
    first=funded.sign_once(**a);assert funded.sign_once(**a)==first and len(calls)==1
    bad=dict(custody.split_request(a['grant']),fee=0)
    with pytest.raises(ValueError):co.sign(bad)
    c['sourceAndRestoreVerified']=False
    with pytest.raises(ValueError):co.sign(custody.split_request(a['grant']))
    assert len(calls)==1
