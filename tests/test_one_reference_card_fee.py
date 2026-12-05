"""Exercise the installed fee verifier, real coin puzzles, journal and original sender on disposable identities."""
import hashlib
import json
import os
import threading
import sqlite3
from pathlib import Path
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest
from chia.types.blockchain_format.program import Program
from chia_rs import AugSchemeMPL, Coin, G2Element

from solslot_api.faucet import Faucet
from solslot_api.vault_card_field import fee_connection as wire, reference_card_profile as profile
from solslot_api.vault_card_field.journal_read import JournalView, ReadPurchases
from solslot_api.vault_card_field.private_fee_policy import SignerSocket
from solslot_api.vault_card_field.reference_fee_exchange import ReferenceCardFees, operator_courier
from solslot_puzzles.payment_artifacts_v3 import purchase_batch_from_json
from tests import test_independent_card_fees as native


def fixture_wallet(ready,address,secret,scope,sources,role,database,now):
    # Bind the simulated order and six native coins. Never install these identities or keys.
    sc=replace(scope,coins={r:Coin.from_json_dict(c) for r,c in scope.coins.items()})
    till=Faucet.from_seed_hex('21'*32,'testnet11')
    paths,pks,th=sources
    batch=purchase_batch_from_json(ReadPurchases(paths[0]).get(sc.purchase).purchase_artifact)
    b=dict(schema=profile.SCHEMA,releaseId=sc.release,purchaseId=sc.purchase,batchHash=sc.batch,
           scope=dict(vaultLauncherId=sc.vault,deedLauncherIds=['0x'+x.deed_launcher_id.hex() for x in batch.artifacts],
                      collectionId='0x'+batch.artifacts[0].collection_id.hex()))
    j=JournalView(purchases=paths[0],deliveries=paths[1],funding=paths[2],settings=SimpleNamespace(
        zkpassport_validator_pubkeys=pks,zkpassport_validator_threshold=th,
        zkpassport_validator_urls=[f'https://fixture{i}.invalid' for i in range(len(pks))]),
        till=till,scope=sc,buyer_live=lambda:now<sc.intake_end)
    wire.binding.check=lambda doc:hashlib.sha256(wire.canonical(doc)).hexdigest() if doc==b else (_ for _ in ()).throw(ValueError())
    profile.coins=lambda:sc.coins
    profile.PUZZLE=till.address_hex
    inbox = Path(database).with_name('working-fees.sqlite3')
    authority=ReferenceCardFees(b,sc,till,j.resolve,database,inbox=inbox,clock=lambda:now,wait=3)
    def desktop():
        own=Faucet.from_seed_hex('21'*32,'testnet11')
        operator=operator_courier(b,sc,own,database,inbox=inbox,clock=lambda:now)
        end=time.monotonic()+10
        while time.monotonic()<end:
            rows=operator.pending()
            if rows:break
            time.sleep(.02)
        else:raise RuntimeError('No native fee was requested')
        assert len(rows)==1 and rows[0]['request']['role']==role
        prompt=rows[0];request=prompt['request'];observed=wire.decode_stage(prompt['stage'])
        coin,conditions,identity=wire.FeePolicy(sc,own,lambda _:observed,clock=lambda:now).prepare(request)
        assert prompt['commitment']==wire.commitment(coin,conditions,identity)
        signed=own._delegated_signature(coin,conditions)
        valid=dict(binding=authority.digest,role=role,commitment=prompt['commitment'],signature=signed.hex())
        for delta in (dict(role='wrong'),dict(binding='x'),dict(commitment='z'),dict(signature=bytes(G2Element()).hex())):
            with pytest.raises(ValueError):operator.accept(dict(valid,**delta))
        operator.accept(valid);operator.accept(valid)
        assert operator.pending()==[]
        with sqlite3.connect(database) as db:
            assert db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == [('signed_shape',)]
        recreated=operator_courier(b,sc,own,database,inbox=inbox,clock=lambda:now)
        assert recreated.sign(request)==signed.hex()
    threading.Thread(target=desktop,daemon=True).start()
    with SignerSocket(address,authority,secret,os.getuid()) as s:
        ready.set();s.serve_forever()


@pytest.mark.asyncio
@pytest.mark.parametrize('outcome',['delivered','returned'])
async def test_original_two_deed_sender_with_separate_wallet(tmp_path,monkeypatch,outcome):
    monkeypatch.setattr(native,'run_private',fixture_wallet)
    await native.test_six_roles_use_constrained_native_key(tmp_path,monkeypatch,outcome)


def test_field_wallet_matches_funded_native_puzzle_and_holds_no_key(tmp_path):
    from solslot_api.vault_card_field.remote_wallet import FieldFeeWallet
    from tests.test_on_demand_facade import specimen
    b=specimen()
    actual=dict(b,schema=profile.SCHEMA,templateSha256=profile.TEMPLATE,fundingSource=profile.SOURCE)
    assert wire.binding.check(actual) != wire.binding.check(b)
    with pytest.raises(ValueError):
        wire.binding.check(dict(actual,fundingSource=b['fundingSource']))
    t=FieldFeeWallet('testnet11',bytes.fromhex(profile.SIGNING_KEY),str(tmp_path/'fee.sock'),bytes(32),
                     roles=profile.coins(),expected_puzzle=profile.PUZZLE)
    assert t.address_hex == profile.PUZZLE and not hasattr(t.key,'wallet_sk')
    assert len(t.role_by_id)==6
    assert profile.coins()['reservation'].name().hex()=='f4370c43b4c33e4394113c40c652a138bede4e2a24da114eceba9bdf81876f76'
    with pytest.raises(ValueError):
        FieldFeeWallet('testnet11',bytes.fromhex(profile.SIGNING_KEY),str(tmp_path/'fee.sock'),bytes(32))


def test_runtime_signatures_cannot_touch_recovery_or_public_files(tmp_path):
    from solslot_api.vault_card_field.reference_fee_exchange import private_inbox
    safe=tmp_path/'queue.sqlite3'
    assert private_inbox(safe)==safe and (safe.stat().st_mode & 0o777)==0o600
    old=tmp_path/'some-other-file'
    old.write_text('old')
    with pytest.raises(ValueError):
        private_inbox(old)
    link=tmp_path/'linked'
    link.symlink_to(old)
    with pytest.raises(OSError):
        private_inbox(link)
    assert old.read_text()=='old'


def test_local_fee_commands_return_status_only():
    from io import BytesIO,StringIO
    from solslot_api.vault_card_field.reference_fee_exchange import courier_command
    seen=[]
    svc=SimpleNamespace(pending=lambda:[{'role':'reservation'}],accept=seen.append)
    out=StringIO();reply={'signature':'test-placeholder'}
    courier_command(['accept'],BytesIO(json.dumps(reply).encode()),out,svc)
    assert seen==[reply] and json.loads(out.getvalue())=={'accepted':True}
    out=StringIO()
    courier_command(['pending'],BytesIO(),out,svc)
    assert json.loads(out.getvalue())==svc.pending()
    for args,data in [(['accept'],bytes(2050)),(['sign'],b'{}')]:
        with pytest.raises(ValueError):courier_command(args,BytesIO(data),StringIO(),svc)
    assert seen==[reply]
