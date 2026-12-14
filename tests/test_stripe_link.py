"""Synthetic CLVM and test-mode registrations. Offline fake readers have no write API."""
import asyncio
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import sqlite3
from types import SimpleNamespace as NS

import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import Coin, G2Element
from solslot_puzzles.generation_transactions import NativeOperation
from solslot_api.generation_operations import GenerationOperationJournal,canonical
from solslot_api.generation_sols_batches import GenerationSolsOrderBook
from solslot_api.protocol_submission import PreparedProtocolBundle
from solslot_api.sols_delivery_receipt import puzzle
from solslot_api.sols_stripe import StripeOrders
from solslot_api.sols_stripe.contracts import SOLS, GENERATION, ident, hx
from solslot_api.sunnymeade_close import COLLECTION, SourceAuthority, SCOPE
from solslot_api.sunnymeade_roster import require_roster
from solslot_api.stripe_link import TEST_LINK_SCHEMA
from solslot_api.chia_provider import ChiaProvider, ChiaProviderConfig
from solslot_api.coinset_client import CoinsetClient
from chia.wallet.trading.offer import OFFER_MOD, OFFER_MOD_HASH
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.lineage_proof import LineageProof
from tests.test_sols_stripe import setup,h
from solslot_api.stripe_link import register_confirmed, registration_host
from solslot_api.sunnymeade_lifecycle import AdmissionConfig
from solslot_api.sunnymeade_host import RAILS, ExistingPlacement
from solslot_api.sunnymeade_joint import canonical as canonical_evidence
from solslot_api.sunnymeade_close import digest as reference_digest
from tests.test_sunnymeade_host import collector, ident as identity
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import time


class Reader:
    def __init__(self,bundle,label):
        self.document=bundle.to_json_dict()
        self.records={hx(c.name()):dict(coin=c.to_json_dict(),confirmed_block_index=40,spent=False,
                      spent_block_index=0) for c in bundle.additions()}
        for c in bundle.removals():
            self.records[hx(c.name())]=dict(coin=c.to_json_dict(),confirmed_block_index=12,spent=True,
                                            spent_block_index=40)
        self.height=40
        from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE
        self.genesis=MAINNET_GENESIS_CHALLENGE.hex()
        self.network='mainnet'
        self.tip=h('tip')
        self.spends={hx(s.coin.name()):s.to_json_dict() for s in bundle.coin_spends}
        self.pending=set()
        self.available=True
        client=CoinsetClient('https://'+label+'.invalid')
        client._post=self.post
        client.get_network_info=self.get_network_info_primary
        client.get_coin_record_by_name=self.get_coin_record_by_name_primary
        client.get_puzzle_and_solution=self.spend
        client.get_mempool_items_by_coin_name=self.mempool
        client.get_blockchain_state=self.state
        self.provider=ChiaProvider(client,client,ChiaProviderConfig('mainnet',client.base_url,
                                   client.base_url,primary_required=True))

    async def state(self):
        return dict(success=True,blockchain_state=dict(sync=dict(synced=True,sync_mode=False),
                     peak=dict(height=80,header_hash=self.tip)))

    async def post(self,path,body):
        assert path=='/get_mempool_items_by_coin_name'
        return dict(success=self.available,mempool_items=await self.mempool(body['coin_name']))

    async def mempool(self,name):
        return [{}] if name in self.pending else []

    async def spend(self,name,height):
        return self.spends[name] if height==self.height else None

    async def get_network_info_primary(self):
        return dict(success=True,network_name=self.network,network_prefix='xch',genesis_challenge=self.genesis)

    async def get_coin_record_by_name_primary(self,name):
        return self.records.get(name)


class PlacementFixture:
    """Seed the existing external CHIA completion for this test database only."""
    def __init__(self, writer):
        self.writer=writer

    def reconcile(self, purchase, tx):
        with closing(sqlite3.connect(self.writer)) as db, db:
            for table in ('slots', 'baskets'):
                assert db.execute(f'UPDATE {table} SET receipt=? WHERE purchase=? AND receipt IS NULL',
                                  (tx,purchase)).rowcount == 1

    def stop(self):
        with closing(sqlite3.connect(self.writer)) as db, db:
            db.execute("UPDATE intake SET phase='STOPPED'")


@pytest.fixture
def f(tmp_path,monkeypatch):
    original=setup(tmp_path,register=False)
    journal=GenerationOperationJournal(str(tmp_path/'native.db'),GENERATION,network='mainnet', sols_batch=True)
    book=GenerationSolsOrderBook(str(tmp_path/'book.db'),GENERATION,SOLS,network='mainnet')
    review=original.args['operation']['review']
    p=Program.to(1)
    amount=sum(e.terms.quantity for e in original.entries)
    source=Coin(ident(h('root')),p.get_tree_hash(),1)
    primary=hx(source.name())
    back=Coin(source.name(),ident(h('custody')),1)
    backing=hx(back.name())
    ancestor=Coin(ident(h('parent')),puzzle(SOLS,OFFER_MOD_HASH),amount)
    offered=Coin(ancestor.name(),puzzle(SOLS,OFFER_MOD_HASH),amount)
    entries=[replace(e,terms=replace(e.terms,primary=primary,hold_parent=hx(offered.name()),backing=backing))
             for e in original.entries]
    conditions=[[51,back.puzzle_hash,1]]
    for e,row in zip(entries,review['buyers'],strict=True):
        row['deliveredSolsCoinIds']=[e.terms.held]
    payments=[[ident(e.terms.hold_inner),e.terms.quantity] for e in entries]
    cat=SpendableCAT(offered,SOLS,OFFER_MOD,Program.to([(ident(h('nonce')),payments)]),
                     lineage_proof=LineageProof(ident(h('parent')),OFFER_MOD_HASH,amount))
    cat_spend,=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[cat]).coin_spends
    spend=make_spend(source,p,Program.to(conditions))
    native=NativeOperation(ident(GENERATION),'PRIMARY_SOLS_BATCH',(spend,cat_spend),
             tuple(Coin(ident(h(i)),ident(h(i+3)),1) for i in range(3)),(back,),G2Element())
    review.update(primaryCoinId=primary,primaryCoinIds=[primary],backingCoinId=backing,
                  backingCoinIds=[backing],requestKey='synthetic',feeCapMojos=10,issuanceBackingMojos='0')
    op=journal.prepare(native,'synthetic',10,100,request_digest=hx(sha256(canonical(review).encode()).digest()),
                       request_document=review)
    bundle=journal.protocol_bundle(op)
    prepared=PreparedProtocolBundle(bundle,0,primary,0)
    journal.save_funded(op,prepared,102)
    tx=prepared.spend_bundle_id
    journal.observed(op,transaction_id=tx,status='CONFIRMED',confirmed_height=40,now=103)
    with book.db(write=True) as db:
        for r in original.args['receipts']:
            db.execute('INSERT INTO sols_orders VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       (r['orderId'],b'test',r['paymentAsset'],r['destinationInnerHash'],r['paymentAmount'],
                        r['solsAmount'],'[]',5000,100,'READY_TO_SETTLE',op,None,103))
    for e in entries:
        asyncio.run(book.check_inputs(e.terms.budget.order,provider=None,journal=journal,now=104))
    launcher=h('deed')
    pairs=sorted([[launcher,primary]]+[[h('d'+str(i)),h('c'+str(i))] for i in range(99)])
    roster=tmp_path/'roster'
    roster.write_text(canonical(dict(generation=GENERATION,collection=hx(COLLECTION),pairs=pairs)))
    monkeypatch.setenv('SOLSLOT_ROSTER_PATH',str(roster))
    monkeypatch.setenv('SOLSLOT_ROSTER_SHA256',sha256(roster.read_bytes()).hexdigest())
    writer=tmp_path/'writer.db'
    placement=PlacementFixture(writer)
    with closing(sqlite3.connect(writer)) as db, db:
        db.executescript("""
            CREATE TABLE slots(launcher TEXT PRIMARY KEY, coin TEXT UNIQUE, scope TEXT,
                               rail TEXT, purchase TEXT, receipt TEXT);
            CREATE TABLE intake(scope TEXT PRIMARY KEY, phase TEXT, proof TEXT);
            CREATE TABLE baskets(purchase TEXT PRIMARY KEY, scope TEXT, shape TEXT, receipt TEXT UNIQUE);
            CREATE TABLE payment_aliases(alias TEXT PRIMARY KEY, source TEXT NOT NULL);
        """)
        db.execute("INSERT INTO intake VALUES(?, 'OPEN', NULL)", (SCOPE,))
        require_roster(db, SCOPE, initialize=True)
        db.execute(TEST_LINK_SCHEMA)
    reserve=tmp_path/'collector.db'
    collector(reserve)
    evidence=tmp_path/'admission.json'
    pin=sha256(roster.read_bytes()).hexdigest()
    ephemeral=Ed25519PrivateKey.generate()
    binding=h('synthetic-catalog')[2:]
    now=int(time.time())
    def issue(**changes):
        record=dict(scope='solslot.mainnet.sunnymeade.host.v1', generation=GENERATION,
                    collection=hx(COLLECTION), writer=identity(writer), journal=identity(reserve),
                    rails=sorted(RAILS), rosterSha256=pin, binding=binding, allWritersCurrent=True,
                    balancesReconciled=True, pricingFinal=True, liabilitiesCovered=True,
                    observedAt=now-1, expiresAt=now+39)
        record.update(changes)
        evidence.write_bytes(canonical_evidence(dict(record=record,
            signature=ephemeral.sign(canonical_evidence(record)).hex())))
        evidence.chmod(0o600)
    issue()
    cfg=AdmissionConfig(tuple((k,writer) for k in RAILS),reserve,evidence,
                        ephemeral.public_key().public_bytes_raw().hex(),binding,pin)
    settings=NS(runtime_environment='test',stripe_mode='test',network='mainnet',deployment_generation_id=GENERATION,
                generation_sols_batch_enabled=True,mainnet_confirmed_admin_only=True)
    prepared_result=NS(generation=ident(GENERATION),batch=NS(commitment=ident(entries[0].terms.batch)),
             primary_spends=(spend,),receipts=(NS(record=NS(collection_id=COLLECTION,
                                                             deed_launcher_id=ident(launcher))),))
    left, right=Reader(bundle,'left'),Reader(bundle,'right')
    dependencies=dict(journal=journal,book=book,primary=left.provider,witness=right.provider)
    with registration_host(settings,cfg,**dependencies) as authority:
        purchase=authority.reserve(prepared_result)
        assert authority.verify(entries[0].terms.batch,primary)
        args=dict(orders=original.orders,entries=entries,economy=original.args['economy'],authority=authority)
        # Never pass ephemeral signing material as an admission credential.
        yield NS(**{k:v for k,v in locals().items() if k!='ephemeral'})


def run(f):
    return asyncio.run(f.args['orders'].register_batch(**{k:v for k,v in f.args.items() if k!='orders'}))


def test_ok(f):
    f.placement.reconcile(f.purchase,f.tx[2:])
    assert run(f)
    f.args['orders']=StripeOrders(f.original.db,f.original.profile)
    assert not run(f)
    with closing(sqlite3.connect(f.writer)) as db:
        assert db.execute('SELECT purchase,receipt,rail FROM slots').fetchall()==[(f.purchase,f.tx[2:],'CHIA')]
    for e in f.entries:
        saved=f.args['orders'].status(e.terms.budget.order)
        assert saved['state']=='PENDING' and saved['deliveredAtomic']==0


@pytest.mark.parametrize('fault',['no-receipt','wrong-receipt','wrong-assignment','wrong-network','wrong-genesis',
                                   'wrong-coin','source-height','source-unspent','held-spent','output-height',
                                   'reorg','same-reader','wrong-roster','missing-primary','wrong-primary',
                                   'wrong-backing','wrong-hold','wrong-native-receipt','missing-assignment',
                                   'payment-pending','stopped','wrong-rail','unpaid-record','pending-spend','unavailable','different-tip','live','production','no-links'])
def test_block(f,fault):
    if fault!='no-receipt':
        f.placement.reconcile(f.purchase,(h('other') if fault=='wrong-receipt' else f.tx)[2:])
    r=f.right
    held=f.entries[0].terms.held
    if fault=='same-reader':
        f.left.provider.primary=r.provider.primary
        f.left.provider.config=r.provider.config
    if fault=='unavailable':r.available=False
    if fault=='pending-spend':r.pending.add(held)
    if fault=='different-tip':r.tip=h('other')
    if fault=='live':f.settings.stripe_mode='live'
    if fault=='production':f.settings.runtime_environment='production'
    if fault=='no-links':
        with closing(sqlite3.connect(f.writer)) as db,db:db.execute('DROP TABLE sunny_stripe_links')
    if fault=='wrong-coin':r.records[held]['coin']=r.records[f.backing]['coin']
    if fault=='source-height':r.records[f.primary]['spent_block_index']=41
    if fault=='source-unspent':r.records[f.primary].update(spent=False,spent_block_index=0)
    if fault=='held-spent':r.records[held].update(spent=True,spent_block_index=42)
    if fault=='output-height':r.records[f.backing]['confirmed_block_index']=39
    if fault=='reorg':r.height=41
    if fault=='wrong-network':r.network='testnet11'
    if fault=='wrong-genesis':r.genesis='ab'*32
    if fault=='wrong-roster':f.roster.write_text('{}')
    if fault=='missing-primary':del r.records[f.primary]
    for name,field in [('wrong-primary','primary'),('wrong-backing','backing'),('wrong-hold','hold_parent')]:
        if fault==name:
            e=f.entries[0]
            f.entries[0]=replace(e,terms=replace(e.terms,**{field:h('new')}))
    if fault=='wrong-native-receipt':
        with f.book.db(write=True) as db:
            db.execute('UPDATE sols_order_completions SET transaction_id=?',(h('unknown'),))
    if fault=='payment-pending':
        with f.book.db(write=True) as db:db.execute("UPDATE sols_orders SET stage='READY_TO_SETTLE'")
    if fault=='unpaid-record':
        with f.book.db(write=True) as db:db.execute("UPDATE sols_orders SET payment='0'")
    if fault=='stopped':f.placement.stop()
    with closing(sqlite3.connect(f.writer)) as db,db:
        if fault=='wrong-assignment':db.execute("UPDATE baskets SET shape='changed'")
        if fault=='missing-assignment':db.execute('DELETE FROM slots')
        if fault=='wrong-rail':db.execute("UPDATE slots SET rail='BASE'")
    with pytest.raises(ValueError):
        run(f)
    with closing(sqlite3.connect(f.original.db)) as db:
        assert db.execute('SELECT COUNT(*) FROM orders').fetchone()==(0,)


@pytest.mark.parametrize('fault',['purchase','session','other-database','other-release'])
def test_double_sale(f,fault):
    f.placement.reconcile(f.purchase,f.tx[2:])
    assert run(f)
    old=f.entries[0]
    if fault=='purchase':f.entries[0]=replace(old,terms=replace(old.terms,purchase=h('new')))
    if fault=='session':f.entries[0]=replace(old,session='cs_test_other')
    if fault=='other-database':f.args['orders']=StripeOrders(f.tmp_path/'parallel.db',f.original.profile)
    if fault=='other-release':
        profile=replace(f.original.profile,release=h('newrelease'))
        # The public journal now rejects a different release before any registration.
        with pytest.raises(ValueError,match='different test journal scope'):
            StripeOrders(f.original.db,profile)
        assert not run(f)
        f.args['entries']=[replace(e,terms=replace(e.terms,release=profile.release)) for e in f.entries]
        with pytest.raises(ValueError):
            run(f)
        # A valid fresh journal for that release cannot reuse the old placement either.
        f.args['orders']=StripeOrders(f.tmp_path/'parallel-release.db',profile)
    with pytest.raises(ValueError):
        run(f)
    if fault in ('other-database','other-release'):
        with closing(sqlite3.connect(f.args['orders'].path)) as db:
            assert db.execute('SELECT count(*) FROM orders').fetchone()==(0,)
        with closing(sqlite3.connect(f.original.db)) as db:
            assert db.execute('SELECT count(*) FROM orders').fetchone()==(len(f.entries),)


def test_recovery(f,monkeypatch):
    f.placement.reconcile(f.purchase,f.tx[2:])
    with monkeypatch.context() as m:
        def crash(*args,**kwargs):
            raise RuntimeError('synthetic interruption')
        m.setattr('solslot_api.stripe_link._insert_registration',crash)
        with pytest.raises(RuntimeError):run(f)
    with closing(sqlite3.connect(f.writer)) as db:
        assert db.execute('SELECT purchase FROM sunny_stripe_links').fetchall()==[(f.purchase,)]
    alternate=StripeOrders(f.tmp_path/'alternate.db',f.original.profile)
    with pytest.raises(ValueError):
        asyncio.run(register_confirmed(**dict(f.args,orders=alternate)))
    assert run(f) and not run(f)


def test_concurrent_replay(f):
    f.placement.reconcile(f.purchase,f.tx[2:])
    async def burst():
        return await asyncio.gather(*[register_confirmed(**f.args) for _ in range(12)])
    results=asyncio.run(burst())
    assert results.count(True)==1 and results.count(False)==11


@pytest.mark.parametrize('index,notice',[(0,'checkout.session.async_payment_succeeded'),
                                         (1,'payment_intent.succeeded')])
def test_payment_stays_separate_from_delivery(f,index,notice):
    from tests.test_sols_stripe import event,facts
    f.placement.reconcile(f.purchase,f.tx[2:])
    assert run(f)
    fixture=NS(entries=f.entries,orders=f.original.orders,key=f.original.key)
    oid,settlement,branch,final=facts(fixture,index)
    payment=event(fixture,index,notice)
    with pytest.raises(ValueError):
        fixture.orders.settle(oid,**settlement)
    assert fixture.orders.observe(oid,**payment)
    assert not fixture.orders.observe(oid,**payment)
    assert fixture.orders.status(oid)['deliveredAtomic']==0
    assert fixture.orders.settle(oid,**settlement)
    assert fixture.orders.bind_action(oid,**branch)
    assert fixture.orders.status(oid)['deliveredAtomic']==0
    with pytest.raises(ValueError):
        fixture.orders.confirm(oid,dict(final,output=h('another')))
    assert fixture.orders.confirm(oid,final)
    assert not fixture.orders.confirm(oid,final)
    assert fixture.orders.status(oid)['deliveredAtomic']==f.entries[index].terms.quantity


def test_raw_receipt_cannot_stand_in_for_native_journal(f):
    f.placement.reconcile(f.purchase,f.tx[2:])
    f.args['journal']=f.original.args['operation']
    with pytest.raises(TypeError):
        run(f)


def test_public_registration_does_not_accept_raw_receipts(f):
    with pytest.raises(TypeError):
        asyncio.run(f.original.orders.register_batch(f.entries,**f.original.args))
    with closing(sqlite3.connect(f.original.db)) as db:
        assert db.execute('SELECT COUNT(*) FROM orders').fetchone()==(0,)


@pytest.mark.parametrize('change',[
    'DELETE FROM orders', "UPDATE batches SET op='different'", "UPDATE orders SET session='changed' WHERE rowid=1",
    "UPDATE orders SET data='{}'"])
def test_damaged_registration_held_on_retry(f,change):
    f.placement.reconcile(f.purchase,f.tx[2:])
    assert run(f)
    with closing(sqlite3.connect(f.original.db)) as db,db:
        db.execute(change)
    with pytest.raises(ValueError):
        run(f)


@pytest.mark.parametrize('fault',['removed','bad-signature','expired','split','swapped',
                                   'missing-aliases','payment-alias','receipt-alias','hold',
                                   'unsigned','fabricated','gate-replaced'])
def test_signed_registration_requires_current_host(f,fault):
    f.placement.reconcile(f.purchase,f.tx[2:])
    assert type(f.authority.placement) is ExistingPlacement
    if fault=='removed':f.evidence.rename(f.tmp_path/'withheld')
    if fault=='bad-signature':f.evidence.write_bytes(f.evidence.read_bytes().replace(b'true',b'null'))
    if fault=='expired':f.issue(observedAt=f.now-35,expiresAt=f.now-1)
    if fault=='split':f.issue(allWritersCurrent=False)
    if fault=='swapped':
        from shutil import copyfile
        clone=f.tmp_path/'clone'
        copyfile(f.writer,clone)
        clone.replace(f.writer)
    if fault=='unsigned':f.args['authority']=SourceAuthority(f.placement)
    if fault=='fabricated':f.args['authority']=SourceAuthority(ExistingPlacement(f.writer,lambda:True))
    if fault=='gate-replaced':f.authority.placement._gate=lambda: True
    if fault=='hold':
        with closing(sqlite3.connect(f.reserve)) as db,db:
            db.execute("INSERT INTO reserve_holds VALUES('fixture','fixture','held')")
    with closing(sqlite3.connect(f.writer)) as db,db:
        if fault=='missing-aliases':db.execute('DROP TABLE payment_aliases')
        if fault in ('payment-alias','receipt-alias'):
            ref=f.purchase if fault=='payment-alias' else f.tx[2:]
            db.execute("INSERT INTO payment_aliases VALUES(?,?)",(reference_digest(['payment',ref]),'used'))
    with pytest.raises(ValueError):
        run(f)
    with closing(sqlite3.connect(f.original.db)) as db:
        assert db.execute('SELECT COUNT(*) FROM orders').fetchone()==(0,)
    with closing(sqlite3.connect(f.writer)) as db:
        assert not db.execute("SELECT 1 FROM sunny_stripe_links").fetchone()


def test_missing_during_order_insert_rolls_back_and_recovers(f,monkeypatch):
    from contextlib import contextmanager
    f.placement.reconcile(f.purchase,f.tx[2:])
    real_db=StripeOrders._db
    changed=[]
    def revoke(sql):
        if not changed and sql.startswith('INSERT INTO orders'):
            f.evidence.rename(f.tmp_path/'withheld')
            changed.append(True)
    @contextmanager
    def observed(self,*args,**kwargs):
        with real_db(self,*args,**kwargs) as db:
            db.set_trace_callback(revoke)
            yield db
    with monkeypatch.context() as patch:
        patch.setattr(StripeOrders,'_db',observed)
        with pytest.raises(ValueError):
            run(f)
    assert changed==[True]
    with closing(sqlite3.connect(f.original.db)) as db:
        assert db.execute('SELECT COUNT(*) FROM orders').fetchone()==(0,)
        assert db.execute('SELECT COUNT(*) FROM batches').fetchone()==(0,)
    with closing(sqlite3.connect(f.writer)) as db:
        assert db.execute('SELECT purchase,tx FROM sunny_stripe_links').fetchall()==[(f.purchase,f.tx[2:])]
    f.issue()
    assert run(f) and not run(f)


def test_missing_after_success_cannot_certify_replay(f):
    f.placement.reconcile(f.purchase,f.tx[2:])
    assert run(f)
    f.evidence.rename(f.tmp_path/'withheld')
    with pytest.raises(ValueError):
        run(f)
    f.issue()
    assert not run(f)


@pytest.mark.parametrize('target',['book','journal'])
def test_native_journal_clone_cannot_replace_enrolled_identity(f,target):
    from pathlib import Path
    from shutil import copyfile
    f.placement.reconcile(f.purchase,f.tx[2:])
    path=Path(getattr(f,target).path)
    clone=f.tmp_path/'clone'
    copyfile(path,clone)
    clone.replace(path)
    with pytest.raises(ValueError):
        run(f)


def test_test_host_cannot_be_reused_outside_enrollment(f):
    from contextvars import Context
    f.placement.reconcile(f.purchase,f.tx[2:])
    with pytest.raises(ValueError):
        Context().run(run,f)
    assert not hasattr(StripeOrders, '_persist_confirmed')
