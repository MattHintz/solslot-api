"""All successful signatures use only the disposable deterministic Testnet fixture."""
import json,sqlite3
from hashlib import sha256
from dataclasses import asdict,replace
from types import SimpleNamespace

import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from solslot_api.faucet import Faucet
from solslot_api.vault_card_field import returned_card_split as policy
from solslot_api.vault_card_field.private_fee_policy import canonical, FixedTreasurySplit, SplitObservation
from solslot_api.vault_card_field.split_job import run_job

def trial(tmp_path,monkeypatch):
    faucet=Faucet.from_master_private_key_hex('19'*32,'testnet11');parent=bytes32(b'u'*32);coin=Coin(parent,faucet.address_puzzle_hash,policy.AMOUNT)
    # Substitute only the fixture identity in this test process. The field module pins the reviewed real input.
    monkeypatch.setattr(policy,'SOURCE','0x'+coin.name().hex());monkeypatch.setattr(policy,'PARENT','0x'+parent.hex());monkeypatch.setattr(policy,'PUZZLE','0x'+coin.puzzle_hash.hex())
    fee=152884614; remaining=coin.amount-sum(policy.CHILDREN)-fee
    cond=Program.to([[51,coin.puzzle_hash,n]for n in (*policy.CHILDREN,remaining)]+[[52,fee]])
    cs=make_spend(coin,faucet.key.puzzle,Program.to([0,Program.to((1,cond)),0]))
    g=dict(action=policy.ACTION,generation=policy.GENERATION,network='testnet11',release='0x'+'cd'*32,
           source=policy.SOURCE,parent=policy.PARENT,puzzle=policy.PUZZLE,sourceAmount=coin.amount,
           returnHeight=policy.RETURN_HEIGHT,children=list(policy.CHILDREN),splitCap=policy.SPLIT_CAP,
           cardCap=policy.CARD_CAP,combinedCap=policy.COMBINED_CAP,fee=fee,conditionsHash=cond.get_tree_hash().hex(),
           unsignedSpendSHA256=sha256(bytes(cs)).hexdigest(),notBefore=100,expiresAt=200)
    p=dict(action=g['action'],generation=g['generation'],network='testnet11',release=g['release'],grantSHA256=sha256(canonical(g)).hexdigest())
    obs=policy.ReleasedCardChangeObservation(coin,'testnet11',policy.RETURN_HEIGHT,False,False,130,fee,
        policy.GENERATION,policy.RETURN_HEIGHT,policy.SOURCE,policy.CLOSED_SPONSOR,True,True,130,
        dict.fromkeys(policy.CLAIM_CLASSES,0),130,True,130,True)
    loaded=[]
    def signer():loaded.append(True);return faucet
    args=dict(profile=p,grant=g,unsigned=cs.to_json_dict(),observe=lambda _:obs,journal=tmp_path/'private.sqlite',
              faucet_factory=signer,clock=lambda:135)
    return args,obs,loaded,coin

class Chain:
    def __init__(self,coin,grant):
        h=policy.RETURN_HEIGHT+100;amounts=grant['children']+[coin.amount-sum(grant['children'])-grant['fee']];add=[Coin(coin.name(),coin.puzzle_hash,n) for n in amounts]
        self.rows={'0x'+c.name().hex():dict(coin=c.to_json_dict(),confirmed_block_index=h,spent=False,spent_block_index=0) for c in add}
        self.rows['0x'+coin.name().hex()]=dict(coin=coin.to_json_dict(),confirmed_block_index=policy.RETURN_HEIGHT,spent=True,spent_block_index=h)
        self.head='0x'+'42'*32;self.hash='0x'+'13'*32;self.chain='testnet11'
    def network(self):return self.chain
    def tip(self):return (policy.RETURN_HEIGHT+101,self.head)
    def record(self,id):return self.rows.get(id)
    def canonical_hash(self,h):return self.hash

def test_private_signing_exact_byte_replay_and_chain_confirmation(tmp_path,monkeypatch):
    args,obs,loads,coin=trial(tmp_path,monkeypatch)
    a=run_job('sign',**args);assert a['state']=='SIGNED_RETAINED' and not a['submitted'] and len(loads)==1
    with sqlite3.connect(args['journal']) as db:
        saved,=db.execute('SELECT signed FROM card_split_artifact').fetchone();assert sha256(saved).hexdigest()==a['signedSHA256']
    # Reload fresh objects; replay and confirmation need no credential reader.
    args['faucet_factory']=lambda:pytest.fail('replay/confirmation requested signing credential')
    assert run_job('sign',**args)==a
    ch=Chain(coin,args['grant']);r=run_job('confirm',primary=ch,**args);assert r['outputCount']==7 and r['bundleId']==a['bundleId']
    assert run_job('confirm',primary=ch,**args)==r
    ch.hash='0x'+'98'*32
    with pytest.raises(ValueError,match='Prior confirmation'):run_job('confirm',primary=ch,**args)

@pytest.mark.parametrize('delta',[dict(spent=True),dict(pending=True),dict(network='mainnet'),dict(observed_at=40),dict(observed_at=140),
    dict(confirmed_height=0),dict(parent_spent_height=1),dict(reproduced_only_return_id='0x'+'22'*32),dict(generation='0x'+'ab'*32),
    dict(sponsor_action='other'),dict(sponsor_window_closed_without_order=False),dict(sponsor_signer_inactive=False),
    dict(claims_checked_at=0),dict(protected_inputs_checked_at=0),dict(protected_inputs_disjoint=False),
    dict(fee_checked_at=0),dict(primary_fee_verified=False),dict(fee_quote=1),dict(claim_counts={}),
    dict(claim_counts={n:int(n=='card') for n in policy.CLAIM_CLASSES})])
def test_fail_closed_before_wallet_access(tmp_path,monkeypatch,delta):
    args,obs,loads,_=trial(tmp_path,monkeypatch);args['observe']=lambda _:replace(obs,**delta)
    with pytest.raises(ValueError):run_job('sign',**args)
    assert not loads

@pytest.mark.parametrize('k,v',[('source','0x'+'11'*32),('parent','0x'+'11'*32),('puzzle','0x'+'11'*32),
    ('sourceAmount',1),('children',[1,2,3,4,5,6]),('combinedCap',1915447033),('fee',200000001),
    ('conditionsHash','2'*64),('unsignedSpendSHA256','f'*64),('release','old'),('action','old'),('expiresAt',131)])
def test_substitution_or_expiry_denied_even_with_matching_digest(tmp_path,monkeypatch,k,v):
    args,_o,loads,_=trial(tmp_path,monkeypatch);args['grant'][k]=v;args['profile']['grantSHA256']=sha256(canonical(args['grant'])).hexdigest()
    with pytest.raises(ValueError):run_job('sign',**args)
    assert not loads

def test_unauthorized_digest_wrong_release_and_replay_tamper(tmp_path,monkeypatch):
    args,_o,loads,_=trial(tmp_path,monkeypatch);old=args['profile']['grantSHA256'];args['profile']['grantSHA256']='0'*64
    with pytest.raises(ValueError):run_job('sign',**args)
    assert not loads;args['profile']['grantSHA256']=old;run_job('sign',**args)
    with sqlite3.connect(args['journal']) as db:db.execute("UPDATE card_split_artifact SET signed=X'00'")
    with pytest.raises(ValueError):run_job('sign',**args)
    assert len(loads)==1

@pytest.mark.parametrize('case',['wrong-network','pending','missing','wrong-child','wrong-height','reorg'])
def test_confirmation_requires_exact_current_outputs(tmp_path,monkeypatch,case):
    a,_o,_l,c=trial(tmp_path,monkeypatch);run_job('sign',**a);ch=Chain(c,a['grant']);child=next(iter(ch.rows));source=policy.SOURCE
    if case=='wrong-network':ch.chain='mainnet'
    if case=='pending':ch.rows[source]['spent']=False
    if case=='missing':del ch.rows[child]
    if case=='wrong-child':ch.rows[child]['coin']=c.to_json_dict()
    if case=='wrong-height':ch.rows[child]['confirmed_block_index']+=1
    if case=='reorg':
        tips=iter([1,2]);ch.tip=lambda:next(tips)
    with pytest.raises(ValueError):run_job('confirm',primary=ch,**a)

def test_old_base_path_unchanged_and_foreign_evidence_rejected(tmp_path,monkeypatch):
    a,obs,loads,c=trial(tmp_path,monkeypatch);g=a['grant'];t=SimpleNamespace(network='testnet11',address_puzzle_hash=c.puzzle_hash)
    old=SplitObservation(c,'testnet11',55,False,False,130,False,False,True,g['fee']);cur=[old]
    k=FixedTreasurySplit(release=g['release'],source=c,child_amounts=g['children'],key=t,
       observe=lambda _:cur[0],journal=tmp_path/'base.sqlite',earliest=100,latest=180,fee_cap=200000000,clock=lambda:135)
    req=dict(release=g['release'],coin=g['source'],fee=g['fee'],conditionsHash=g['conditionsHash'])
    with pytest.raises(ValueError):k.prepare(req)
    cur[0]=obs
    with pytest.raises(ValueError):k.prepare(req)
    cur[0]=replace(old,base_complete=True,base_signer_retired=True);assert k.prepare(req).get_tree_hash().hex()==g['conditionsHash']

@pytest.mark.asyncio
async def test_exact_private_dispatch_and_shared_journal_no_second_send(tmp_path,monkeypatch):
    from solslot_api.vault_card_field.split_dispatch import dispatch_exact,KOS_URL,KOS_RELEASE
    from solslot_api.kos_exact_execution import ExactExecutionAction
    args,obs,loads,coin=trial(tmp_path,monkeypatch)
    receipt=run_job('sign',**args)
    a={k:args[k] for k in ('grant','profile','unsigned','clock','observe')}; seen=[]
    class Executor:
        async def release_ready(self,sha):return sha==KOS_RELEASE
        async def dispatch(self,request,prepared):
            assert request.action==ExactExecutionAction.RELEASE and len(request.expected_outputs)==7
            assert prepared.bundle.removals()==[coin] and prepared.fee_mojos==args['grant']['fee']
            seen.append(prepared.bundle.name());return {'accepted':True,'executor':KOS_URL}
    with sqlite3.connect(args['journal']) as db:raw,=db.execute('select signed from card_split_artifact').fetchone()
    expected=await dispatch_exact(raw,**a,executor=Executor());assert expected['bundleId']==receipt['bundleId'] and len(seen)==1
    args['faucet_factory']=lambda:pytest.fail('Submit requested treasury credential')
    assert run_job('submit',**args,submit_exact=lambda b:expected)==expected
    assert run_job('submit',**args,submit_exact=lambda _:pytest.fail('second dispatch'))['state']=='RECONCILE'
    for case in ('stale','signature','mixed-grant','offline'):
        ax=dict(a);r=raw;e=Executor()
        if case=='stale':ax['observe']=lambda _:replace(obs,primary_fee_verified=False)
        if case=='signature':r=raw[:-1]+bytes([raw[-1]^1])
        if case=='mixed-grant':ax['profile']={**a['profile'],'grantSHA256':'11'*32}
        if case=='offline':
            async def offline(_):return False
            e.release_ready=offline
        with pytest.raises((ValueError,TypeError)):await dispatch_exact(r,**ax,executor=e)
    assert len(seen)==1

def test_uncertain_attempt_requires_reconciliation_and_cannot_get_replacement(tmp_path,monkeypatch):
    args,obs,loads,coin=trial(tmp_path,monkeypatch)
    with pytest.raises(ValueError):run_job('submit',**args,submit_exact=lambda b:pytest.fail('unsigned'))
    run_job('sign',**args)
    def lost(_):raise OSError('receipt lost')
    with pytest.raises(OSError):run_job('submit',**args,submit_exact=lost)
    assert run_job('submit',**args,submit_exact=lambda _:pytest.fail('duplicate'))['priorDispatch']=='INTENT'
    args['observe']=lambda _:replace(obs,pending=True)
    with pytest.raises(ValueError):run_job('submit',**args,submit_exact=lambda _:pytest.fail('pending'))
