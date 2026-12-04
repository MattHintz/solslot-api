"""Run the real two-deed native delivery/return simulator through two independent fee policies."""
from dataclasses import replace
import hashlib,os,secrets
from types import SimpleNamespace
import pytest
from chia_rs import Coin
from solslot_api.faucet import Faucet
from solslot_api.vault_card_field import fee_connection as wire
from solslot_api.vault_card_field.private_fee_policy import SignerSocket
from solslot_api.vault_card_field.journal_read import JournalView
from tests import test_independent_card_fees as native

def fixture_recipient(ready,address,secret,scope,sources,role,database,now):
    sc=replace(scope,coins={r:Coin.from_json_dict(c) for r,c in scope.coins.items()})
    till=Faucet.from_seed_hex('21'*32,'testnet11')
    # Matches the upstream simulator only. The test cannot validate a live binding or see company material.
    b={'purchase':sc.purchase,'release':sc.release,'batch':sc.batch}
    wire.binding.check=lambda value:hashlib.sha256(wire.canonical(value)).hexdigest() if value==b else (_ for _ in ()).throw(ValueError())
    from solslot_api.vault_card_field.journal_read import ReadPurchases
    from solslot_puzzles.payment_artifacts_v3 import purchase_batch_from_json
    batch=purchase_batch_from_json(ReadPurchases(sources[0][0]).get(sc.purchase).purchase_artifact)
    b['scope']={'deedLauncherIds':['0x'+x.deed_launcher_id.hex() for x in batch.artifacts],'collectionId':'0x'+batch.artifacts[0].collection_id.hex()}
    calls=[]
    def owner(coin,conditions):
        calls.append(coin.name());return till._delegated_signature(coin,conditions)
    g=wire.GuestFees(lambda:b,lambda _:sc,till,owner,lambda doc:None if doc==b else (_ for _ in ()).throw(ValueError()),clock=lambda:now)
    class Peer:
        def call(self,make):
            nonce=secrets.token_hex(32);packet=make(nonce)
            for changed in (dict(challenge='0'*64),dict(kind='generic-wallet'),dict(at=now-13),dict(binding='0'*64),dict(commitment='0'*64),dict(stage={**packet['stage'],'batch':'wrong'}),dict(request={**packet['request'],'fee':sc.amount_per_stage+1})):
                with pytest.raises(ValueError):g.respond(dict(packet,**changed),nonce)
            if packet['request']['role']=='receipt_parent':
                with pytest.raises(ValueError):g.respond({**packet,'stage':{**packet['stage'],'receipt_program':None}},nonce)
                d=b['scope']['deedLauncherIds'];b['scope']['deedLauncherIds']=d[::-1]
                altered={**packet,'binding':wire.binding.check(b)}
                with pytest.raises(ValueError):g.respond(altered,nonce)
                b['scope']['deedLauncherIds']=d
            prior=len(calls);out=g.respond(packet,nonce)
            assert len(calls)==prior+1 and set(out)=={'signature'}
            return out
    paths,pks,th=sources
    j=JournalView(purchases=paths[0],deliveries=paths[1],funding=paths[2],settings=SimpleNamespace(zkpassport_validator_pubkeys=pks,zkpassport_validator_threshold=th,zkpassport_validator_urls=[f'https://fixture{i}.invalid' for i in range(len(pks))]),till=till,scope=sc,buyer_live=lambda:now<sc.intake_end)
    a=wire.CoordinatingFees(b,sc,till,j.resolve,database,Peer(),clock=lambda:now)
    with SignerSocket(address,a,secret,os.getuid()) as sock:
        ready.set();sock.serve_forever()

@pytest.mark.asyncio
@pytest.mark.parametrize('outcome',['delivered','returned'])
async def test_separate_guest_reconstructs_every_native_fee(tmp_path,monkeypatch,outcome):
    monkeypatch.setattr(native,'run_private',fixture_recipient)
    await native.test_six_roles_use_constrained_native_key(tmp_path,monkeypatch,outcome)

def test_durable_bind_refuses_same_protocol_with_another_fee(tmp_path):
    db=tmp_path/'fee-bindings.sqlite3';wire.journal_init(db);coin=Coin(b'x'*32,b'y'*32,1000)
    wire.journal_bind(db,coin,'one','reservation','shape-1')
    wire.journal_bind(db,coin,'one','reservation','shape-1')
    with pytest.raises(ValueError):wire.journal_bind(db,coin,'one','reservation','different fee')
