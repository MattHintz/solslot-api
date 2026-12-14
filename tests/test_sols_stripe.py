"""Synthetic facts only. No provider client, test account, wallet or live credentials."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace as NS
from secrets import token_bytes
import hmac,json,sqlite3
import pytest
from fastapi import HTTPException
from solslot_api.sols_stripe import Budget, Profile, Purchase, Registration, StripeOrders, output, split
from solslot_api.sols_stripe.contracts import batch_digest, canonical, GENERATION, SOLS, MAINNET_SOLS_TENDERS, hx
from solslot_puzzles.sols_economics_v3 import SolsEconomicState

def h(v):return '0x'+sha256(str(v).encode()).hexdigest()
account='acct_Synthetic'
state=SolsEconomicState(False,0,0,0,0,1,1)
asset=sorted(MAINNET_SOLS_TENDERS)[0]

def persist_fixture(orders, entries, *, economy, operation, receipts):
    # Only unit tests may seed an isolated SQLite database from synthetic rows.
    from solslot_api.sols_stripe.contracts import register_rows, digest
    from solslot_api.sols_stripe.orders import _insert_registration
    rows = register_rows(orders.profile, entries, economy, operation, receipts)
    with orders._db() as db:
        body = digest(dict(rows=rows, review=operation['review'], receipts=receipts))
        return _insert_registration(db, rows, body)


def setup(tmp_path,fee=0,register=True,asset=asset):
    db=tmp_path/'orders.db'
    budgets=[Budget(h('ach'),'ach',50500),Budget(h('card'),'card',25250+fee,fee,fee,fee,'credit',fee>0)]
    q,rows=split(state,budgets)
    review=dict(generationId=GENERATION,kind='PRIMARY_SOLS_BATCH',orderIds=[b.order for b in budgets],
                paymentDecimals=3,solsPaymentAsset=asset,solsDeliveryAsset=hx(SOLS),buyers=[],
                deedReference=dict(wholeDeedSolsAtomic=str(q.seller_sols_mojos),referenceUsdMinor='87000',rateBasis='INITIAL'),
                feeAllocations=['750000','5250','2250'],
                primaryCoinId=h('source'),primaryCoinIds=[h('source')],backingCoinId=h('back'),
                backingCoinIds=[h('back')],priceRoundHash=h('round'),paymentAmount='757500')
    op=dict(operationId=h('operation'),transactionId=h('confirmed'),confirmedHeight=40,
            generationId=GENERATION,network='mainnet',stage='CONFIRMED',kind=review['kind'],review=review)
    entries,receipts=[],[]
    for i,(b,part) in enumerate(zip(budgets,rows,strict=True)):
        t=Purchase(h('purchase'+str(i)),h('release'),h('batch'),h('source'),h('back'),account,b,
                   h('lock'+str(i)),h('parent'+str(i)),h('recipient'+str(i)),h('recovery'),50000,
                   part['sols_mojos'],part['tech'],40000,h('round'))
        e=Registration(t,'cs_test_Ex'+str(i),'pi_Ex'+str(i),'ch_Ex'+str(i))
        entries.append(e)
        review['buyers'].append(dict(orderId=b.order,destinationInnerHash=t.hold_inner,paymentAmount=str(b.net()*10),
            minimumSolsAmount=str(t.quantity),netPaymentAmount=str(b.net()*10),changeAmount='0',
            deliveredSolsCoinIds=[t.held],deliveredSolsAmount=str(t.quantity)))
        receipts.append(dict(orderId=b.order,destinationInnerHash=t.hold_inner,paymentAsset=asset,
            paymentAmount=str(b.net()*10),solsAmount=str(t.quantity),confirmedHeight=40,
            generationId=GENERATION,operationId=h('operation'),transactionId=h('confirmed'),stage='FILLED',errorCode=None))
    batch=review['batchCommitment']=batch_digest(asset,review['buyers'])
    entries=[replace(e,terms=replace(e.terms,batch=batch)) for e in entries]
    profile=Profile(account,h('release'),frozenset({entries[1].terms.fingerprint}) if fee else frozenset())
    journal=StripeOrders(db,profile)
    kwargs=dict(economy=state,operation=op,receipts=receipts)
    if register: assert persist_fixture(journal,entries,**kwargs)
    return NS(db=db,orders=journal,entries=entries,profile=profile,args=kwargs,key=token_bytes(32))

def event(f,i=0,kind='payment_intent.succeeded',eid='E1',refund=0,now=1000):
    e=f.entries[i]
    t=e.terms
    b=t.budget
    method='card' if b.method=='card' else 'us_bank_account'
    args=dict(livemode=False,currency='usd',status='succeeded')
    ch=dict(args,object='charge',id=e.charge,payment_intent=e.intent,paid=True,captured=True,
            amount_captured=b.gross,amount=b.gross,disputed=False,refunded=refund==b.gross,amount_refunded=refund,
            payment_method_details={'type':method,'card':{'funding':b.funding_type}},balance_transaction='txn_'+str(i))
    pi=dict(args,object='payment_intent',id=e.intent,latest_charge=ch,amount_received=b.gross,
            amount=b.gross,metadata=t.metadata)
    sess=dict(args,object='checkout.session',id=e.session,mode='payment',payment_intent=e.intent,metadata=t.metadata,
              client_reference_id=b.order,expires_at=t.expires,payment_method_types=[method],status='complete',
              payment_status='paid',amount_total=b.gross)
    item=pi
    if kind.startswith('checkout.'):item=sess
    if kind=='charge.refunded':item=ch
    if kind.startswith('charge.dispute.'):item=dict(object='dispute',id='dp_Fake',charge=e.charge,livemode=False)
    ev=dict(object='event',id='evt_'+eid+str(i),created=999,livemode=False,type=kind,data=dict(object=deepcopy(item)))
    tx=dict(object='balance_transaction',id=ch['balance_transaction'],source=e.charge,currency='usd',
            amount=b.gross,fee=300,net=b.gross-300,status='available',available_on=960)
    snap=dict(merchant=account,mode='test',event=ev,session=sess,intent=pi,balance=tx)
    raw=canonical(ev).encode()
    sig='t='+str(now)+',v1='+hmac.digest(f.key,str(now).encode()+b'.'+raw,'sha256').hex()
    return dict(raw=raw,key=f.key,signature=sig,now=now,snapshot=snap)

def facts(f,i=0,branch='RELEASE'):
    e=f.entries[i]
    t=e.terms
    oid=t.budget.order
    fp=f.orders.status(oid)['registration']
    snap=event(f,i,refund=t.budget.gross if branch=='RECOVERY' else 0)['snapshot']
    proof=dict(registration=fp,allocationId=h('alloc'+str(i)),balanceId=snap['balance']['id'],currency='usd',
               checkedAt=1000,validUntil=1050,releaseAfter=995,coverageMinor=t.budget.gross,reconciled=True,
               lossReviewClear=True)
    settle=dict(snapshot=snap,proof=proof,now=1001)
    bind=dict(registration=fp,tx=h('releaseTx'+str(i)),branch=branch,now=1002,snapshot=snap)
    to=t.destination if branch=='RELEASE' else t.recovery
    confirmed=dict(registration=fp,purchase=t.purchase,batch=t.batch,release=t.release,branch=branch,
                transactionId=bind['tx'],parent=t.held,output=output(t.held,to,t.quantity),asset=hx(SOLS),
                amount=t.quantity,destination=to,network='mainnet',stage='CONFIRMED',height=42,chainTime=1010)
    return oid,settle,bind,confirmed

@pytest.mark.parametrize('i,kind',[(0,'checkout.session.async_payment_succeeded'),(1,'payment_intent.succeeded')])
def test_restart_and_dispute(tmp_path,i,kind):
    f=setup(tmp_path)
    oid,s,b,c=facts(f,i)
    notice=event(f,i,kind)
    j=f.orders
    assert not persist_fixture(j,f.entries,**f.args)
    with pytest.raises(ValueError):j.settle(oid,**s)
    assert j.observe(oid,**notice)
    assert j.status(oid)['deliveredAtomic']==0
    with pytest.raises(ValueError):j.confirm(oid,c)
    assert j.settle(oid,**s)
    j=StripeOrders(f.db,f.profile)
    assert not j.settle(oid,**s)
    assert j.bind_action(oid,**b)
    assert not j.bind_action(oid,**b)
    for k in c:
        bad=dict(c)
        bad[k]=0 if type(c[k]) is int else h('other')
        with pytest.raises(ValueError):j.confirm(oid,bad)
    assert j.confirm(oid,c)
    assert not j.confirm(oid,c)
    assert j.status(oid)['deliveredAtomic']==c['amount']
    assert j.observe(oid,**event(f,i,'charge.dispute.created','D1'))
    assert not j.observe(oid,**notice)
    assert j.status(oid)['state']=='REVIEW' and j.status(oid)['deliveredAtomic']==c['amount']

@pytest.mark.parametrize('fault',['priceRoundHash','primaryCoinId','backingCoinId','batchCommitment',
                                  'solsDeliveryAsset','solsPaymentAsset','orderIds','kind','paymentAmount'])
def test_changed_batch(tmp_path,fault):
    f=setup(tmp_path,register=False)
    f.args['operation']['review'][fault]=h('different')
    with pytest.raises(ValueError):persist_fixture(f.orders,f.entries,**f.args)

@pytest.mark.parametrize('field',['destinationInnerHash','deliveredSolsCoinIds','orderId','paymentAmount','minimumSolsAmount'])
def test_changed_buyer(tmp_path,field):
    f=setup(tmp_path,register=False)
    f.args['operation']['review']['buyers'][1][field]=[h('wrong')] if field.endswith('Ids') else h('wrong')
    with pytest.raises(ValueError):persist_fixture(f.orders,f.entries,**f.args)

def test_fee(tmp_path):
    f=setup(tmp_path,fee=250,register=False)
    a,c=[e.terms for e in f.entries]
    assert a.technology_minor==500 and c.technology_minor==250 and not a.budget.card_cost
    assert c.quantity==87087 and a.quantity==174174
    _,baseline=split(state,[replace(a.budget,gross=50250),Budget(h('credit'),'card',25500,funding_type='credit')])
    assert baseline[1]['sols_mojos']>c.quantity
    with pytest.raises(ValueError):persist_fixture(StripeOrders(f.db,Profile(account,h('release'))),f.entries,**f.args)
    for change in [dict(funding_type='debit'),dict(funding_type='prepaid'),dict(disclosed_and_accepted=False),
                   dict(approved_limit=50),dict(cost_limit=100),dict(method='ach')]:
        with pytest.raises(ValueError):replace(c.budget,**change).net()
    assert persist_fixture(f.orders,f.entries,**f.args)
    oid,s,b,c=facts(f,1)
    assert f.orders.observe(oid,**event(f,1))
    assert f.orders.settle(oid,**s)
    with pytest.raises(ValueError):StripeOrders(f.db,Profile(account,h('release'))).bind_action(oid,**b)
    assert f.orders.bind_action(oid,**b) and f.orders.confirm(oid,c)

def test_return(tmp_path):
    f=setup(tmp_path)
    oid,s,b,c=facts(f,branch='RECOVERY')
    assert f.orders.observe(oid,**event(f,0,'charge.refunded','R1',50500))
    assert f.orders.observe(oid,**event(f))
    assert f.orders.status(oid)['state']=='RECOVERY_READY'
    with pytest.raises(ValueError):f.orders.bind_action(oid,**dict(b,now=50000))
    assert f.orders.bind_action(oid,**b) and f.orders.confirm(oid,c)
    assert f.orders.status(oid)['state']=='RECOVERED' and f.orders.status(oid)['deliveredAtomic']==0

def test_concurrent_duplicates(tmp_path):
    f=setup(tmp_path)
    oid,s,b,c=facts(f)
    j=f.orders
    ev=event(f)
    with ThreadPoolExecutor(max_workers=10) as pool:
        for step in [lambda:j.observe(oid,**ev),lambda:j.settle(oid,**s),lambda:j.bind_action(oid,**b),lambda:j.confirm(oid,c)]:
            assert sum(pool.map(lambda _:step(),range(32)))==1
    assert StripeOrders(f.db,f.profile).status(oid)['deliveredAtomic']==c['amount']

def test_coin_matches_existing_receipt_and_threads(tmp_path):
    from solslot_api.sols_delivery_receipt import puzzle
    from chia_rs import Coin
    from chia_rs.sized_bytes import bytes32
    f=setup(tmp_path,register=False)
    t=f.entries[0].terms
    assert t.held==hx(Coin(bytes32.from_hexstr(t.hold_parent),puzzle(SOLS,bytes32.from_hexstr(t.hold_inner)),t.quantity).name())
    with ThreadPoolExecutor(8) as workers:
        assert sum(workers.map(lambda _:persist_fixture(f.orders,f.entries,**f.args),range(16)))==1

@pytest.mark.parametrize('fault',['wrong_mode','wrong_account','wrong_metadata','wrong_session','wrong_charge',
                                  'wrong_method','wrong_intent','altered_event','unsigned','prepaid'])
def test_bad_payment(tmp_path,fault):
    f=setup(tmp_path)
    oid,s,b,c=facts(f,1)
    ev=event(f,1)
    snap=ev['snapshot']
    if fault=='wrong_mode':snap['mode']='live'
    if fault=='wrong_account':snap['merchant']='acct_Another'
    if fault=='wrong_metadata':snap['intent']['metadata']['sols_release']=h('other')
    if fault=='wrong_session':snap['session']['id']='cs_test_Changed'
    if fault=='wrong_intent':snap['intent']['id']='pi_Other'
    if fault=='wrong_charge':snap['intent']['latest_charge']['id']='ch_Other'
    if fault=='wrong_method':snap['intent']['latest_charge']['payment_method_details']['type']='us_bank_account'
    if fault=='altered_event':snap['event']['id']='evt_Another'
    if fault=='unsigned':ev['raw']+=b' '
    if fault=='prepaid':snap['intent']['latest_charge']['payment_method_details']['card']['funding']='prepaid'
    with pytest.raises((ValueError,HTTPException)):f.orders.observe(oid,**ev)
    assert f.orders.status(oid)['state']=='PENDING'

@pytest.mark.parametrize('fault',['balanceId','releaseAfter','validUntil','coverageMinor','registration','reconciled',
    'lossReviewClear','pending','wrong_source','partial','wrong_fee','insufficient_received'])
def test_no_settlement(tmp_path,fault):
    f=setup(tmp_path,fee=250)
    oid,s,b,c=facts(f,1)
    j=f.orders
    assert j.observe(oid,**event(f,1))
    tx=s['snapshot']['balance']
    if fault in s['proof']:s['proof'][fault]=2000 if fault=='releaseAfter' else 0
    if fault=='pending':tx['status']='pending'
    if fault=='wrong_source':tx['source']='ch_wrong'
    if fault=='partial':s['snapshot']['intent']['latest_charge']['amount_refunded']=10
    if fault=='wrong_fee':tx.update(fee=200,net=tx['amount']-200)
    if fault=='insufficient_received':s['snapshot']['intent']['amount_received']-=1
    with pytest.raises(ValueError):j.settle(oid,**s)
    with pytest.raises(ValueError):j.bind_action(oid,**b)
    assert j.status(oid)['deliveredAtomic']==0

def test_reversal_before_bind_and_late_after_bind(tmp_path):
    f=setup(tmp_path)
    for i in range(2):
        oid,s,b,c=facts(f,i)
        j=f.orders
        assert j.observe(oid,**event(f,i))
        assert j.settle(oid,**s)
        if i:assert j.bind_action(oid,**b)
        assert j.observe(oid,**event(f,i,'charge.refunded','R3',1))
        assert j.status(oid)['state']=='REVIEW'
        if i:
            assert j.confirm(oid,c) and j.status(oid)['deliveredAtomic']==c['amount']
            assert j.status(oid)['state']=='REVIEW'
        else:
            with pytest.raises(ValueError):j.bind_action(oid,**b)

def test_reused_coverage_and_issue_conflict(tmp_path):
    f=setup(tmp_path)
    j=f.orders
    a,s,b,c=facts(f)
    other,ss,bb,cc=facts(f,1)
    assert j.observe(a,**event(f))
    assert j.observe(other,**event(f,1))
    assert j.settle(a,**s)
    ss['proof']['allocationId']=s['proof']['allocationId']
    with pytest.raises(sqlite3.IntegrityError):j.settle(other,**ss)
    assert j.status(other)['state']=='PAID'
    with pytest.raises(ValueError):j.bind_action(a,**dict(b,now=1050))
    assert j.bind_action(a,**b)
    with pytest.raises(ValueError):j.bind_action(a,**dict(b,tx=h('replacement')))
    with pytest.raises(ValueError):j.confirm(other,c)
    with pytest.raises(ValueError):j.observe(a,**event(f,kind='charge.dispute.created'))

def test_checkout_terms_disclosure(tmp_path):
    from solslot_api.sols_stripe import preview
    f=setup(tmp_path,fee=250)
    ach,card=[x.terms for x in f.entries]
    ach_view=preview(ach,f.profile,now=1000)
    assert ach_view['cardCostMinor']==0 and ach_view['technologyMinor']==500
    assert ach_view['sessionMetadata']==ach_view['intentMetadata']==ach.metadata
    with pytest.raises(ValueError):preview(card,f.profile,now=1000)
    with pytest.raises(ValueError):preview(card,Profile(account,h('release')),now=1000,flow='prequalified_credit')
    view=preview(card,f.profile,now=1000,flow='prequalified_credit')
    assert view['reviewOnly'] and view['totalMinor']==25500 and view['solsAtomic']==87087
    assert view['principalMinor']==25000 and view['technologyMinor']==250 and view['cardCostMinor']==250
    with pytest.raises(ValueError):preview(replace(card,destination=h('changed')),f.profile,now=1000,flow='prequalified_credit')
    with pytest.raises(ValueError):preview(ach,f.profile,now=40001)

@pytest.mark.parametrize('now',[999,1050])
def test_stale_or_replaced_settlement(tmp_path,now):
    f=setup(tmp_path)
    j=f.orders
    oid,s,b,c=facts(f)
    assert j.observe(oid,**event(f)) and j.settle(oid,**s)
    with pytest.raises(ValueError):j.bind_action(oid,**dict(b,now=now))
    b['snapshot']['intent']['latest_charge']['balance_transaction']='txn_changed'
    with pytest.raises(ValueError):j.bind_action(oid,**b)

def test_registration_is_atomic(tmp_path):
    f=setup(tmp_path,register=False)
    original=f.entries.copy()
    f.entries[1]=replace(f.entries[1],session=f.entries[0].session)
    with pytest.raises(sqlite3.IntegrityError):persist_fixture(f.orders,f.entries,**f.args)
    assert persist_fixture(f.orders,original,**f.args)

def test_ach_unsettled_and_later_loss(tmp_path):
    f=setup(tmp_path)
    j=f.orders
    oid,s,b,c=facts(f)
    ev=event(f,kind='checkout.session.completed')
    ev['snapshot']['session']['payment_status']='unpaid'
    ev['snapshot']['intent']['status']='processing'
    assert j.observe(oid,**ev) and j.status(oid)['state']=='PENDING'
    with pytest.raises(ValueError):j.settle(oid,**s)
    assert j.observe(oid,**event(f,kind='checkout.session.async_payment_failed',eid='E2'))
    assert j.observe(oid,**event(f,kind='payment_intent.succeeded',eid='E3'))
    assert j.status(oid)['state']=='REVIEW'
    with pytest.raises(ValueError):j.settle(oid,**s)


@pytest.mark.parametrize('tender', sorted(MAINNET_SOLS_TENDERS))
def test_exact_supported_tenders(tmp_path, tender):
    assert len(MAINNET_SOLS_TENDERS) == 3
    f = setup(tmp_path, asset=tender)
    for entry in f.entries:
        assert f.orders.status(entry.terms.budget.order)['state'] == 'PENDING'


def test_historical_tender_not_eligible_for_sponsorship(tmp_path):
    from solslot_api.generation_sols_batch_assets import MAINNET_BATCH_CAT_IDS
    historical, = MAINNET_BATCH_CAT_IDS - MAINNET_SOLS_TENDERS
    f = setup(tmp_path, register=False, asset=historical)
    with pytest.raises(ValueError, match='unsupported sponsored tender'):
        persist_fixture(f.orders,f.entries, **f.args)


@pytest.mark.parametrize('i', [0, 1])
@pytest.mark.parametrize('fault', ['pending', 'amount', 'source', 'fee', 'available_on'])
def test_observed_balance_must_still_match_at_release(tmp_path, i, fault):
    f = setup(tmp_path, fee=250)
    oid, settlement, bind, _ = facts(f, i)
    assert f.orders.observe(oid, **event(f, i))
    assert f.orders.settle(oid, **settlement)
    altered = deepcopy(bind)
    tx = altered['snapshot']['balance']
    if fault == 'pending':
        tx['status'] = 'pending'
    elif fault == 'source':
        tx['source'] = 'ch_Changed'
    else:
        tx[fault] += 1
        tx['net'] = tx['amount'] - tx['fee']
    with pytest.raises(ValueError, match='stale coverage or loss'):
        StripeOrders(f.db, f.profile).bind_action(oid, **altered)
    assert f.orders.status(oid)['deliveredAtomic'] == 0
    assert f.orders.bind_action(oid, **bind)


@pytest.mark.parametrize('i', [0, 1])
@pytest.mark.parametrize('paid', [False, True])
def test_return_recovery_remains_exclusive_after_restart(tmp_path, i, paid):
    f = setup(tmp_path)
    oid, _, release, _ = facts(f, i)
    _, _, recover, receipt = facts(f, i, 'RECOVERY')
    if paid:
        assert f.orders.observe(oid, **event(f, i))
    amount = f.entries[i].terms.budget.gross
    assert f.orders.observe(oid, **event(f, i, 'charge.refunded', 'R1', amount))
    db = StripeOrders(f.db, f.profile)
    with pytest.raises(ValueError):
        db.bind_action(oid, **release)
    assert db.bind_action(oid, **recover)
    assert not db.bind_action(oid, **recover)
    with pytest.raises(ValueError):
        db.confirm(oid, dict(receipt, chainTime=f.entries[i].terms.timeout))
    assert db.confirm(oid, receipt)
    assert db.observe(oid, **event(f, i, eid='late'))
    assert db.status(oid)['state'] == 'RECOVERED'
    assert db.status(oid)['deliveredAtomic'] == 0


@pytest.mark.parametrize('i', [0, 1])
@pytest.mark.parametrize('level', ['session', 'intent', 'charge', 'event', 'subject', 'balance'])
def test_live_objects_cannot_enter_test_registry(tmp_path, i, level):
    f = setup(tmp_path)
    notice = event(f, i)
    snap = notice['snapshot']
    objects = dict(charge=snap['intent']['latest_charge'], subject=snap['event']['data']['object'])
    (objects[level] if level in objects else snap[level])['livemode'] = True
    raw = canonical(snap['event']).encode()
    notice.update(raw=raw, signature='t=1000,v1=' + hmac.digest(f.key, b'1000.' + raw, 'sha256').hex())
    oid = f.entries[i].terms.budget.order
    with pytest.raises(ValueError):
        f.orders.observe(oid, **notice)
    assert f.orders.status(oid)['state'] == 'PENDING'


def test_dedicated_journal_does_not_adopt_unrelated_state(tmp_path):
    from contextlib import closing
    f = setup(tmp_path)
    with pytest.raises(ValueError, match='test journal scope'):
        StripeOrders(f.db, replace(f.profile, release=h('other')))
    foreign = tmp_path / 'unrelated.db'
    with closing(sqlite3.connect(foreign)) as db:
        db.execute('CREATE TABLE unrelated(marker INTEGER)')
    with pytest.raises(ValueError, match='test journal scope'):
        StripeOrders(foreign, f.profile)
    with closing(sqlite3.connect(foreign)) as db:
        assert db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == [('unrelated',)]


@pytest.mark.parametrize('i', [0, 1])
def test_renew_expired_unbound_coverage_after_upgrade(tmp_path, i):
    f = setup(tmp_path, fee=250)
    oid, initial, bind, receipt = facts(f, i)
    assert f.orders.observe(oid, **event(f, i))
    assert f.orders.settle(oid, **initial)
    with f.orders._db() as db:
        # Reconstruct the previous schema with an existing proof, event and order.
        db.execute('DROP TABLE stripe_test_prior_coverage')
        original = tuple(db.execute('SELECT settlement,deadline,coverage,balance FROM orders WHERE oid=?', (oid,)).fetchone())
    j = StripeOrders(f.db, f.profile)
    assert not j.observe(oid, **event(f, i))
    with pytest.raises(ValueError, match='stale coverage'):
        j.bind_action(oid, **dict(bind, now=1050))
    next_proof = dict(initial, now=1051, proof=dict(initial['proof'], checkedAt=1050, validUntil=1100))
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(lambda _: j.settle(oid, **next_proof), range(8))) == 1
    j = StripeOrders(f.db, f.profile)
    assert not j.settle(oid, **initial)
    assert not j.settle(oid, **next_proof)
    with j._db() as db:
        prior = db.execute('SELECT settlement,deadline,coverage,balance FROM stripe_test_prior_coverage WHERE oid=?', (oid,))
        assert list(map(tuple, prior)) == [original]
    assert j.bind_action(oid, **dict(bind, now=1052))
    assert j.confirm(oid, dict(receipt, chainTime=1055))
    assert j.status(oid)['deliveredAtomic'] == receipt['amount']


@pytest.mark.parametrize('fault', ['early', 'loss', 'bound', 'allocationId', 'coverageMinor', 'releaseAfter',
                                   'lossReviewClear', 'changedBalance', 'expired'])
def test_renewal_never_replaces_the_underlying_settlement(tmp_path, fault):
    f = setup(tmp_path)
    oid, initial, bind, _ = facts(f)
    assert f.orders.observe(oid, **event(f))
    assert f.orders.settle(oid, **initial)
    update = deepcopy(initial)
    update.update(now=1051)
    update['proof'].update(checkedAt=1050, validUntil=1100)
    if fault == 'loss':
        assert f.orders.observe(oid, **event(f, kind='charge.dispute.created', eid='D'))
    elif fault == 'bound':
        assert f.orders.bind_action(oid, **bind)
    elif fault == 'early':
        update['now'] = 1049
        update['proof']['checkedAt'] = 1049
    elif fault == 'changedBalance':
        update['snapshot']['balance']['available_on'] += 1
    elif fault == 'expired':
        update['now'] = 1100
    elif fault == 'allocationId':
        update['proof'][fault] = h('replacement')
    elif fault == 'lossReviewClear':
        update['proof'][fault] = False
    else:
        update['proof'][fault] += 1
    with pytest.raises(ValueError):
        f.orders.settle(oid, **update)
    with f.orders._db() as db:
        assert db.execute('SELECT COUNT(*) FROM stripe_test_prior_coverage').fetchone()[0] == 0
        assert db.execute('SELECT deadline FROM orders WHERE oid=?', (oid,)).fetchone()[0] == 1050


def test_credit_requires_exact_immutable_approval_again_after_restart(tmp_path):
    f = setup(tmp_path, fee=250)
    oid, settlement, bind, _ = facts(f, 1)
    assert f.orders.observe(oid, **event(f, 1))
    assert f.orders.settle(oid, **settlement)
    terms = f.entries[1].terms
    for invalid in ('withdrawn:' + terms.fingerprint, [terms.fingerprint], {terms.fingerprint}):
        profile = replace(f.profile, approved_credit_quotes=invalid)
        with pytest.raises(ValueError, match='exact credit quote'):
            terms.validate(profile)
        with pytest.raises(ValueError, match='fee permission withdrawn'):
            StripeOrders(f.db, profile).bind_action(oid, **bind)
    assert f.orders.bind_action(oid, **bind)


@pytest.mark.parametrize('fault', ['rateBasis', 'amount', 'split', 'missing'])
def test_matching_buyer_ratios_do_not_replace_native_amount_checks(tmp_path, fault):
    f = setup(tmp_path, register=False)
    review = f.args['operation']['review']
    if fault == 'rateBasis':
        review['deedReference']['rateBasis'] = 'RESERVE'
    elif fault == 'amount':
        review['feeAllocations'] = ['750001', '5250', '2250']
    elif fault == 'split':
        review['feeAllocations'] = ['750000', '2250', '5250']
    else:
        del review['feeAllocations']
    with pytest.raises(ValueError):
        persist_fixture(f.orders,f.entries, **f.args)
