"""Synthetic recovery cases. No user input, remote calls or real wallet."""
import json,sqlite3,time,hashlib,threading
from pathlib import Path
from dataclasses import replace
from types import SimpleNamespace
import pytest
from concurrent.futures import ThreadPoolExecutor
from solslot_api import sage_recovery as sr
from solslot_api.credential_ledger import CredentialLedger,_canonical_json
from solslot_api.faucet import AGG_SIG_ME_DATA
from solslot_api.validator_quorum import CurrentIdentityClaim
from tests.test_validator_quorum import _claim
from chia.types.blockchain_format.program import Program
from chia_rs import Coin,AugSchemeMPL
from chia_rs.sized_bytes import bytes32

def key(n=34):return AugSchemeMPL.key_gen(bytes([n])*32)
def hexed(b):return '0x'+bytes(b).hex()
def proof(msg,n=34):
    h=Program.to((b'Chia Signed Message',msg.encode('ascii'))).get_tree_hash()
    return hexed(AugSchemeMPL.sign(key(n),bytes(h)))
def new_claim(when):
    d=_claim([key(31),key(32),key(33)]).model_dump()
    d.pop('artifact_hash')
    root=bytes32.from_hexstr(d['identity_attest_root'])
    coin=bytes32.from_hexstr(d['current_vault_coin_id'])
    sig=bytes(AugSchemeMPL.sign(key(), bytes(Program.to([b'z',root,coin]).get_tree_hash())+bytes(coin)+AGG_SIG_ME_DATA['mainnet']))
    d.update(network='mainnet',owner_key=hexed(key().get_g1()),owner_auth_type=1,owner_authorization=hexed(sig),
       owner_authorization_hash=hexed(hashlib.sha256(sig).digest()),current_timestamp=when,claim_version='solslot.current-customer-identity-claim.v1',
       generation_id='0x'+'91'*32,identity_profile_hash='0x'+'92'*32)
    return CurrentIdentityClaim.model_validate(d)

T=1800000310
def connect(p):
    return CredentialLedger(p,network='mainnet',generation_id='0x'+'91'*32,allow_mainnet=True)
def setup(p):
    a=new_claim(T-310)
    vault=a.vault_launcher_id
    ctx=sr.Context(vault,a.owner_key,'browser session',a.identity_profile_hash,a.generation_id,a.current_vault_coin_id,
        a.identity_attest_root,a.bridge_coin_id,a.evm_transaction_hash,a.evm_block_number,a.proof_timestamp,T+900)
    ledger=connect(p)
    receipt=dict(identityAttestRoot=ctx.root,proofTimestamp=ctx.proof,evmTxHash=ctx.event,evmConfirmedBlockIndex=ctx.height,
                 validatorMessage=a.validator_message)
    r=dict(status='evm_confirmed',vaultLauncherId=ctx.vault,bridgeCoinId=ctx.bridge,network='mainnet',receipt=receipt)
    ledger._conn.execute("""INSERT INTO enrollments VALUES(?,?,2,?,?,?,?,1,?,?)""",(vault,'mainnet','evm_confirmed',ctx.bridge,ctx.owner,_canonical_json(r),T-322,T-322))
    coin=Coin(bytes32.from_hexstr(ctx.coin),bytes32(b'a'*32),1)
    ledger.reserve_stamp_attempt(claim=a.model_dump(mode='json'),expected_coin=coin.to_json_dict())
    before=ledger.get_stamp_attempt(vault)
    assert not sr.installed(ledger._conn)
    ledger._conn.execute(sr.SCHEMA)
    value=sr.binding(vault,before['claim_hash'],before['expected_coin_json'],ctx.profile,ctx.generation,ctx.owner,ctx.coin,ctx.root)
    ledger._conn.execute("""INSERT INTO sage_recovery(slot,vault_launcher_id,parent,admission,valid_until,state,created_at,updated_at)
        VALUES(1,?,?,?,?, 'eligible',?,?)""",(vault,before['claim_hash'],value,T+800,T-1,T-1))
    return ledger,ctx,before,coin

def original(l):
    return dict(l._conn.execute('SELECT * FROM enrollment_stamp_attempts').fetchone())

@pytest.fixture
def case(tmp_path):
    v=setup(tmp_path/'a.db')
    yield v
    v[0].close()

@pytest.mark.parametrize('kind',['address','vault','clock','expired','session','coin','owner','root','event','nonce','otherpurpose','stamp','proof','generation','bridge','profile','otherkey','login'])
def test_negative(case,kind):
    l,c,old,coin=case
    a=sr.challenge(l,c,T)
    assert a==sr.challenge(l,c,T+1)
    msg=a['message'];now=T+3
    if kind in ('vault','session','coin','owner','root','event','generation','bridge','profile'):c=replace(c,**{kind:'invalid'})
    if kind=='clock':now=T-30
    if kind=='expired':now=a['expires']
    if kind=='proof':c=replace(c,proof=c.proof+1)
    if kind in ('otherpurpose','address','nonce','login'):msg=kind+msg
    sig=proof(msg,99 if kind=='otherkey' else 34)
    if kind=='stamp':sig=new_claim(T).owner_authorization
    with pytest.raises(ValueError):sr.review(l,c,sig,now)
    assert original(l)==old
@pytest.mark.parametrize('kind',['fee','bundle','submitted','pending','tamper','changed-proof','bad-ticket','expired','changed-owner','different-output','different-claim'])
def test_after_review(case,kind):
    l,c,old,coin=case
    msg=sr.challenge(l,c,T)['message']
    ticket=sr.review(l,c,proof(msg),T+1)
    with pytest.raises(ValueError):sr.review(l,c,proof(msg),T+2)
    with pytest.raises(ValueError):sr.challenge(l,c,T+2)
    now=T+4;claim=new_claim(T+1)
    if kind in ('fee','bundle','submitted','pending','tamper'):
        col=dict(fee="bundle_id='x'",bundle="bundle_hex='ff'",submitted='dispatch_count=1',pending="dispatch_status='unknown'",tamper="claim_json='{}'")[kind]
        l._conn.execute('UPDATE enrollment_stamp_attempts SET '+col)
    if kind=='bad-ticket':ticket='0'*64
    if kind=='expired':now=T+92
    if kind=='changed-proof':c=replace(c,proof=c.proof+10)
    if kind=='changed-owner':c=replace(c,owner=hexed(key(46).get_g1()))
    if kind=='different-output':coin=Coin(bytes32.from_hexstr(c.coin),bytes32(b'b'*32),1)
    if kind=='different-claim':claim=claim.model_copy(update={'service_scope_hash':'0x'+'ee'*32})
    with pytest.raises(ValueError):sr.consume(l,c,ticket,claim,coin,now)
    assert sr.child(l._conn,c.vault) is None

def test_race_restart_and_backup(tmp_path):
    p=tmp_path/'a.db'
    l,c,old,coin=setup(p)
    a=sr.challenge(l,c,T);l.close()
    assert c.vault not in a['message'] and c.owner not in a['message']
    signature=proof(a['message'])
    def both(fn):
        lock=threading.Barrier(2)
        def job(_):
            v=connect(p)
            try:
                lock.wait(timeout=5)
                return fn(v)
            except ValueError:return 'held'
            finally:v.close()
        with ThreadPoolExecutor(2)as pool:res=list(pool.map(job,range(2)))
        assert res.count('held')==1
        return next(r for r in res if r!='held')
    ticket=both(lambda v:sr.review(v,c,signature,T+1))
    both(lambda v:sr.consume(v,c,ticket,new_claim(T+1),coin,T+3))
    l=connect(p)
    assert l.get_stamp_attempt(c.vault)['state']=='claimed' and original(l)==old
    db=sqlite3.connect(tmp_path/'copy.db')
    l._conn.backup(db);db.close();l.close()
    copy=connect(tmp_path/'copy.db')
    try:
        assert original(copy)==old
        row=copy.get_stamp_attempt(c.vault)
        assert row['parent']==old['claim_hash'] and row['claim_hash']==new_claim(T+1).canonical_hash()
        with pytest.raises(ValueError):sr.consume(copy,c,ticket,new_claim(T+1),coin,T+5)
        assert copy._conn.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert not copy._conn.execute('PRAGMA foreign_key_check').fetchall()
    finally:copy.close()


@pytest.mark.parametrize("funding,broadcast", [(None,"NOT_SENT"),("prepared","UNKNOWN"),("mempool","SENT")])
def test_saved_sage_progress_never_offers_a_second_claim(case,monkeypatch,funding,broadcast):
    import asyncio
    from unittest.mock import AsyncMock
    from solslot_api import generation_customer_identity_routes as routes
    from solslot_api.generation_customer_identity_progress import saved_stamp_progress

    ledger,ctx,prior,coin=case
    message=sr.challenge(ledger,ctx,T)['message']
    ticket=sr.review(ledger,ctx,proof(message),T+1)
    sr.consume(ledger,ctx,ticket,new_claim(T+1),coin,T+3)
    ledger._conn.execute("UPDATE sage_recovery SET bundle_id='fixture',bundle_hex='aa'")
    record=dict(status='stamp_pending',vaultLauncherId=ctx.vault)
    record['stampProgress']=saved_stamp_progress(record,ledger.get_stamp_attempt(ctx.vault),
        dict(status=funding) if funding else None)
    ledger._conn.execute("PRAGMA query_only=ON")
    fake=SimpleNamespace(ledger=ledger,read_saved_progress=lambda *_:record)
    owner=SimpleNamespace(auth_type='chia_bls')
    monkeypatch.setattr(routes,'runtime',lambda *_:fake)
    monkeypatch.setattr(routes,'observed_owner',AsyncMock(return_value=owner))

    def read():
        response=SimpleNamespace(headers={})
        result=asyncio.run(routes.enrollment(ctx.vault,None,response,SimpleNamespace(network='mainnet')))
        assert response.headers['Cache-Control']=='no-store'
        return result
    result=read()
    assert result['stampProgress']['broadcastState']==broadcast
    assert not result['stampProgress']['resumeAvailable']
    if funding=='mempool':
        assert result==record
    else:
        assert result['stampRecoveryState']=='AWAITING_STAMP_RECONCILIATION'
        assert result['stampProgress']['state']=='RECONCILING'
    owner.auth_type='evm'
    assert read()==record
    assert original(ledger)==prior
