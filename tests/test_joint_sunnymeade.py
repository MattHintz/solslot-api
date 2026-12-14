from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import pytest
from httpx import AsyncClient, ASGITransport
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import Coin, G2Element
from solslot_puzzles.generation_transactions import NativeOperation
from solslot_api.generation_operations import GenerationOperationJournal,canonical
from solslot_api.sunnymeade_joint import CHECKS, RAILS
from solslot_api.sunnymeade_sols import require_first_dispatch
from tests.joint_test_receipt import install_receipt
from tests.test_sunnymeade_sols import setup, CATS, h, b, PATH, GENERATION, buyer


@pytest.mark.asyncio
@pytest.mark.parametrize('loss', [*RAILS,*CHECKS,'stale','future','wrongScope','wrongBinding','badSignature',
                                  'missing','numeric','overlong','missingRail','wrongKey','extra','invalid','unlink'])
async def test_joint_intake_closes_on_any_missing_evidence(tmp_path,monkeypatch,loss):
    app,now,book=await setup(tmp_path,monkeypatch)
    ob=app.state.generation_sols_observer
    def change(row):
        if loss in RAILS: row['rails'][loss]=False
        if loss in CHECKS: row['checks'][loss]=False
        if loss=='stale': row['validUntil']=now
        if loss=='future': row['checkedAt']=now+2
        if loss=='overlong': row['validUntil']+=1
        if loss=='wrongScope': row['scope']='smartdeeds'
        if loss=='wrongBinding': row['binding']='0'*64
        if loss=='numeric': row['rails']['stripeAch']=1
        if loss=='missingRail': del row['rails']['baseUsdc']
        if loss=='extra': row['rails']['BYC']=True
    path=install_receipt(tmp_path,ob,now,change)
    if loss=='wrongKey': ob.settings.sunnymeade_joint_verifier_hex='aa'*32
    if loss=='missing': del ob.settings.sunnymeade_joint_receipt_path
    if loss=='badSignature': path.write_bytes(path.read_bytes().replace(b'"signature":"',b'"signature":"aa'))
    if loss=='invalid': path.write_bytes(b'[]')
    if loss=='unlink': path.unlink()
    async with AsyncClient(transport=ASGITransport(app=app),base_url='http://fixture') as client:
        status=(await client.get(PATH+'/status')).json()
        assert status['enabled'] is False and status['catalog']['approvedPaymentAssets']==[]
        info=dict(generationId=GENERATION,offer=buyer(CATS[0],now).to_bech32())
        assert (await client.post(PATH+'/review',json=info)).status_code==503
        order=dict(**info,paymentAsset=h(CATS[0]),destination=h(b(6)),receiptKey=h(b(9)))
        assert (await client.post(PATH+'/orders',json=order)).status_code==503
        assert not book.waiting()
    monkeypatch.setattr(book,'status',lambda _:dict(paymentAsset=h(CATS[0])))
    saved=dict(stage='PREPARED',review={'orderIds':['x']})
    with pytest.raises(ValueError,match='SOLS_LAUNCH_NOT_READY'):
        require_first_dispatch(app.state,ob.settings,book,saved,now)
    require_first_dispatch(app.state,ob.settings,book,dict(saved,stage='RECONCILING'),now)


@pytest.mark.asyncio
async def test_ready_deadline_and_recovery(tmp_path,monkeypatch):
    app,now,book=await setup(tmp_path,monkeypatch)
    ob=app.state.generation_sols_observer
    path=install_receipt(tmp_path,ob,now,lambda r:r.update(validUntil=now+15))
    async with AsyncClient(transport=ASGITransport(app=app),base_url='http://fixture') as client:
        assert (await client.get(PATH+'/status')).json()['catalog']['validUntil']==now+15
        path.unlink()
        assert not (await client.get(PATH+'/status')).json()['enabled']
        install_receipt(tmp_path,ob,now)
        assert (await client.get(PATH+'/status')).json()['enabled']
        ob.index.evidence.governance.current.coin.name=lambda:b(10)
        assert not (await client.get(PATH+'/status')).json()['enabled']


@pytest.mark.asyncio
@pytest.mark.parametrize('first', [0,1,2])
async def test_one_shared_deed_across_all_three_assets(tmp_path,monkeypatch,first):
    app,now,book=await setup(tmp_path,monkeypatch)
    ob=app.state.generation_sols_observer
    rows=[dict(orderId=h(b(i+48)),stage='WAITING_FOR_MATCH',paymentAsset=h(CATS[(first+i)%3]),
               paymentAmount='757500') for i in range(3)]
    monkeypatch.setattr(book,'waiting',lambda _:rows)
    await ob.run_once()
    match,=book.catalog()['suggestedMatches']
    assert match['sourceCount']==1 and match['orderIds']==[rows[0]['orderId']]
    rows[0]['paymentAmount']='1'
    await ob.run_once()
    match,=book.catalog()['suggestedMatches']
    assert match['orderIds']==[rows[1]['orderId']]
    old=ob.price_catalog
    monkeypatch.setattr(ob,'price_catalog',lambda *args:{k:v for k,v in old(*args).items() if k!=h(CATS[first])})
    await ob.run_once()
    assert not book.catalog()['ready'] and not book.catalog()['suggestedMatches']


def prepare(journal,i):
    puzzle=Program.to(1)
    origin=Coin(b(2),puzzle.get_tree_hash(),100)
    spend=make_spend(origin,puzzle,Program.to([[51,b(i+50),60],[51,b(4),40],[85,120]]))
    backing=Coin(origin.name(),b(4),40)
    op=NativeOperation(b(1),'PRIMARY_SOLS_BATCH',(spend,),tuple(Coin(b(10+j),b(20+j),1) for j in range(3)),(backing,),G2Element())
    request=dict(generationId=h(b(1)),kind=op.kind,requestKey='sols-batch:'+str(i),feeCapMojos=10,
                 batchCommitment=h(b(5)),primaryCoinId=h(origin.name()),primaryCoinIds=[h(origin.name())],
                 orderIds=[h(b(i+50))],backingCoinId=h(backing.name()),backingCoinIds=[h(backing.name())],
                 issuanceBackingMojos='0',expiresAt=120)
    return journal.prepare(op,request['requestKey'],10,100,request_digest=h(sha256(canonical(request).encode()).digest()),
                           request_document=request)


def test_reservation_serializes_workers_and_survives_restart(tmp_path):
    def open_journal():
        return GenerationOperationJournal(str(tmp_path/'ops.db'),h(b(1)),network='mainnet', sols_batch=True)
    journals=[open_journal() for _ in range(16)]
    def attempt(i):
        try:return prepare(journals[i%16],i)
        except ValueError as exc:
            assert str(exc)=='SOLS_POOL_SETTLEMENT_PENDING'
    with ThreadPoolExecutor(max_workers=16) as executor:
        results=list(executor.map(attempt,range(64)))
    assert sum(bool(v) for v in results)==1
    winner=next(i for i,v in enumerate(results) if v)
    journal=open_journal()
    assert prepare(journal,winner)==results[winner]
    assert len(journal.batch_operations())==1
    with pytest.raises(ValueError,match='SOLS_POOL_SETTLEMENT_PENDING'):
        prepare(journal,100)
