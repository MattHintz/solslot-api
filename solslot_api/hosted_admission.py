"""Private adapter for the common writer DB. No provider, wallet or network authority."""
from dataclasses import asdict,dataclass
from hashlib import sha256
import json,re
from .sunnymeade_roster import require_roster
from .sunnymeade_close import SCOPE, GENERATION, COLL, checked, digest
from .vault_card_store import VaultCardRecord,canonical
from solslot_puzzles.payment_artifacts_v3 import (
    stripe_settlement_evidence_from_json,stripe_settlement_evidence_to_json,StripeMethodFamily,
    StripeRefundState, StripeDisputeState, StripePaymentStatus)

FIELDS=('release_id','generation_id','collection_id','purchase_id','batch_hash','vault_launcher_id',
        'vault_coin_id','owner_key','destination_puzzle_hash','deed_launcher_ids','original_coin_ids')


def need(ok):
    if not ok: raise ValueError('Hosted admission requires reconciliation')


def one(db,sql,p):
    rows=db.execute(sql,(p,)).fetchall()
    need(len(rows)==1)
    return tuple(rows[0])


def scoped(o):
    return o.network=='mainnet' and o.generation_id==GENERATION and o.collection_id==COLL


def original(o):
    doc=asdict(o)
    for k in ('session_id','payment_intent_id','session_expires_at'):doc.pop(k)
    return digest(doc)


def snapshot(doc,o):
    checked(doc)
    return json.dumps([doc]+[getattr(o,k) for k in FIELDS])


def capture(db,a,o,pin):
    need(db.in_transaction and type(o) is VaultCardRecord and scoped(o) and
         a.verified is True and a.enabled is True and a.docs==a.accepted)
    raw=snapshot(a.docs,o)
    need(sha256(raw.encode()).hexdigest()==pin)
    db.execute("""CREATE TABLE IF NOT EXISTS sunny_hosted_admissions (
       purchase TEXT PRIMARY KEY, release TEXT UNIQUE NOT NULL,batch TEXT UNIQUE NOT NULL,
       snapshot TEXT NOT NULL,pin TEXT UNIQUE NOT NULL, original TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS sunny_hosted_receipts (
       purchase TEXT PRIMARY KEY,body TEXT UNIQUE NOT NULL,receipt TEXT UNIQUE NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS sunny_hosted_outputs (
       coin TEXT PRIMARY KEY,purchase TEXT NOT NULL,launcher TEXT UNIQUE NOT NULL)""")
    for name in ('sunny_hosted_admissions','sunny_hosted_receipts','sunny_hosted_outputs'):
        for action in ('UPDATE','DELETE'):
            db.execute(f"""CREATE TRIGGER IF NOT EXISTS retain_{name}_{action} BEFORE {action}
            ON {name} BEGIN SELECT RAISE(ABORT,'retained purchase'); END""")
    values=(o.purchase_id,o.release_id,o.batch_hash,raw,pin,original(o))
    db.execute('INSERT OR IGNORE INTO sunny_hosted_admissions VALUES(?,?,?,?,?,?)',values)
    need(one(db,'SELECT * FROM sunny_hosted_admissions WHERE purchase=?',o.purchase_id)==values)


def validate(db,p,order=None,*,saved=True):
    need(db.in_transaction)
    require_roster(db,SCOPE)
    checked(p)
    rel,batch,raw,pin,full=one(db,'SELECT release,batch,snapshot,pin,original FROM sunny_hosted_admissions WHERE purchase=?',p)
    doc,*values=json.loads(raw)
    fields=dict(zip(FIELDS,values,strict=True))
    need(fields['purchase_id']==p and fields['batch_hash']==batch and fields['release_id']==rel
         and fields['generation_id']==GENERATION and fields['collection_id']==COLL
         and sha256(raw.encode()).hexdigest()==pin)
    checked(doc)
    pairs=list(zip(fields['deed_launcher_ids'],fields['original_coin_ids'],strict=True))
    actual=list(map(tuple,db.execute('SELECT launcher,original,commitment FROM card_assignment WHERE purchase=?',(p,))))
    need(1<=len(pairs)<=20 and sorted(actual)==sorted((d,c,pin) for d,c in pairs))
    bare=[(checked(d),checked(c)) for d,c in pairs]
    scope,shape,receipt=one(db,'SELECT scope,shape,receipt FROM baskets WHERE purchase=?',p[2:])
    need(scope==SCOPE and shape==digest(['CARD',p[2:],bare]))
    slots=list(map(tuple,db.execute('SELECT launcher,coin,scope,rail,receipt FROM slots WHERE purchase=?',(p[2:],))))
    need(sorted(slots)==sorted((d,c,SCOPE,'CARD',receipt) for d,c in bare))
    if order is not None:
        need(type(order) is VaultCardRecord and snapshot(doc,order)==raw and original(order)==full)
        # The initial claim ran VaultCardRecord.check before fingerprinting.
    row=db.execute('SELECT release_id,document,session_id,payment_intent_id FROM vault_card_orders WHERE purchase_id=?',(p,)).fetchone()
    if not row:
        need(not saved and receipt is None)
        return
    release,body,session,pi=row
    data=json.loads(body)
    for k in ('deed_launcher_ids','original_coin_ids','reserved_coin_ids'):data[k]=tuple(data[k])
    # Compare the entire immutable original before use. Replaying the native puzzle
    # for every earlier buyer under the shared write lock is unnecessary.
    o=VaultCardRecord(**data)
    need(release==rel and snapshot(doc,o)==raw and original(o)==full)
    return o,session,pi,receipt


def validate_intake(db,scope):
    """Recheck existing scoped card payments inside the caller's immediate write lock.
    Applies to new work. Receipt recovery and callback ingestion stay available.
    """
    need(db.in_transaction)
    if scope!=SCOPE:return
    validate_scope(db,scope)
    # Do not let an old payment in review or awaiting reconciliation fall
    # through the non-complete branch of validate_scope. An unpaid basket
    # with no payment evidence remains a reservation, not a settlement.
    pending=list(db.execute("""SELECT DISTINCT '0x'||s.purchase
        FROM slots s JOIN baskets b ON b.scope=s.scope AND b.purchase=s.purchase
        WHERE s.scope=? AND s.rail='CARD' AND b.receipt IS NULL""",(scope,)))
    if not pending:return
    tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for table in ('vault_card_events','vault_card_settlement'):
        if table in tables:
            need(not db.execute(f"""SELECT 1 FROM {table} e JOIN slots s
                ON e.purchase_id='0x'||s.purchase JOIN baskets b
                ON b.purchase=s.purchase AND b.scope=s.scope
                WHERE s.scope=? AND s.rail='CARD' AND b.receipt IS NULL LIMIT 1""",(scope,)).fetchone())


def writer(db,o,*,saved=True):
    if scoped(o):
        need(one(db,'SELECT phase FROM intake WHERE scope=?',SCOPE)==('OPEN',))
        validate_intake(db,SCOPE)
        validate(db,o.purchase_id,o,saved=saved)
        need(not one(db,'SELECT receipt FROM baskets WHERE purchase=?',o.purchase_id[2:])[0])


@dataclass(frozen=True)
class Delivery:
    """Only the independent server reader supplies these confirmed Chia observations."""
    purchase:str
    release:str
    batch:str
    generation:str
    collection:str
    vault:str
    destination:str
    payment:str
    height:int
    pairs:tuple
    confirmed:bool


def paid(db,o,session,pi):
    coverage_saved(db,o)
    p=o.purchase_id
    need(re.fullmatch('cs_live_[a-zA-Z0-9]+',session or '') and re.fullmatch('pi_[a-zA-Z0-9]+',pi or ''))
    event,obj,evidence=one(db,"""SELECT e.event_id,e.object_id,s.evidence FROM vault_card_events e
        JOIN vault_card_settlement s ON s.purchase_id=e.purchase_id AND s.payment_id=e.payment_id AND s.event_id=e.event_id
        WHERE e.purchase_id=? AND e.state='DONE' AND e.kind='payment_intent.succeeded' AND e.reason IS NULL
        AND e.object_id=e.payment_id AND s.refund_id IS NULL AND s.refunded=0""",p)
    need(obj==pi and not db.execute("""SELECT 1 FROM vault_card_events WHERE purchase_id=? AND
        (state!='DONE' OR reason IS NOT NULL OR kind NOT IN ('payment_intent.succeeded','checkout.session.completed')
         OR payment_id!=?)""",(p,pi)).fetchone())
    proof=stripe_settlement_evidence_from_json(json.loads(evidence))
    need(canonical(stripe_settlement_evidence_to_json(proof))==canonical(json.loads(evidence))
         and proof.payment_intent_id==pi and proof.event_id==event and proof.livemode is True
         and proof.stripe_account_id==o.account_id and proof.status==StripePaymentStatus.SUCCEEDED
         and proof.method_family==StripeMethodFamily.CARD and proof.dispute_state==StripeDisputeState.NONE
         and proof.refund_state==StripeRefundState.NONE and proof.refunded_minor==proof.processing_charge_minor==0
         and proof.currency=='usd' and proof.amount_minor==o.amount_minor==len(o.deed_launcher_ids)*75750)
    for table in ('vault_card_fences','vault_card_expiry','payment_base_inventory_holds','payment_checkout_holds',
                  'payment_checkout_returns','payment_checkout_terminals','payment_inventory_expiries',
                  'payment_inventory_releases','payment_inventory_timeouts'):
        need(not db.execute('SELECT 1 FROM '+table+' WHERE purchase_id=?',(p,)).fetchone())
    data,ids,height=one(db,"""SELECT purchase_artifact_json,deed_launcher_ids_json,inventory_confirmation_height
         FROM payment_purchases WHERE purchase_id=? AND rail='stripe' AND inventory_state='CONFIRMED'
         AND artifact_hash=json_extract(purchase_artifact_json,'$.batchHash')""",p)
    need(canonical(json.loads(data))==canonical(o.batch) and json.loads(ids)==list(o.deed_launcher_ids)
         and type(height) is int and height>0)
    items=list(map(tuple,db.execute("""SELECT ordinal,deed_launcher_id,child_purchase_id,child_artifact_hash,
        available_coin_id,reserved_coin_id,state FROM payment_purchase_inventory_items
        WHERE purchase_id=? ORDER BY ordinal""",(p,))))
    need(items==[(i,d,a['purchaseId'],a['artifactHash'],c,r,'CONFIRMED')
           for i,(d,a,c,r) in enumerate(zip(o.deed_launcher_ids,o.batch['artifacts'],o.original_coin_ids,
                                             o.reserved_coin_ids,strict=True))])
    return height


def check_delivery(db,record,receipt,*,insert=False):
    need(type(record) is Delivery and record.confirmed is True and type(record.height) is int)
    o,session,pi,stored=validate(db,record.purchase)
    need(stored in (None,receipt) and record.height>paid(db,o,session,pi))
    need((record.release,record.batch,record.generation,record.collection,record.vault,
          record.destination,record.payment)==(o.release_id,o.batch_hash,GENERATION,COLL,
          o.vault_launcher_id,o.destination_puzzle_hash,digest(pi)))
    need(tuple(x for x,y in record.pairs)==o.deed_launcher_ids)
    outs=[checked(y) for x,y in record.pairs]
    need(len(outs)==len(set(outs)) and digest([o.purchase_id,outs,record.height])==receipt)
    values=(o.purchase_id,canonical(asdict(record)),receipt)
    if insert:
        db.execute('INSERT INTO sunny_hosted_receipts VALUES(?,?,?)',values)
        db.executemany('INSERT INTO sunny_hosted_outputs VALUES(?,?,?)',
                       [(y,o.purchase_id,x) for x,y in record.pairs])
    need(one(db,'SELECT * FROM sunny_hosted_receipts WHERE purchase=?',o.purchase_id)==values)
    need(sorted(map(tuple,db.execute('SELECT launcher,coin FROM sunny_hosted_outputs WHERE purchase=?',
                                    (o.purchase_id,))))==sorted(record.pairs))


def validate_scope(db,scope,*,complete=False,confirmed=None):
    need(db.in_transaction)
    if scope!=SCOPE:return
    require_roster(db,scope,complete=complete)
    cards={'0x'+v[0] for v in db.execute("SELECT DISTINCT purchase FROM slots WHERE scope=? AND rail='CARD'",(scope,))}
    tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    pins={x[0] for x in db.execute('SELECT purchase FROM sunny_hosted_admissions')} if 'sunny_hosted_admissions' in tables else set()
    need(cards==pins)
    if 'vault_card_orders' in tables:
        known={x[0] for x in db.execute("""SELECT purchase_id FROM vault_card_orders WHERE
             json_extract(document,'$.generation_id')=? AND json_extract(document,'$.collection_id')=?""",(GENERATION,COLL))}
        need(known<=cards)
    if confirmed is not None:
        need(type(confirmed) is tuple and len(confirmed)==len(cards) and
             all(type(x) is Delivery for x in confirmed) and {x.purchase for x in confirmed}==cards)
    for p in cards:
        validate(db,p,saved=complete)
        receipt,=one(db,'SELECT receipt FROM baskets WHERE purchase=?',p[2:])
        if receipt:
            raw,=one(db,'SELECT body FROM sunny_hosted_receipts WHERE purchase=?',p)
            data=json.loads(raw)
            data['pairs']=tuple(tuple(x) for x in data['pairs'])
            record=Delivery(**data)
            if confirmed is not None:need(record in confirmed)
            check_delivery(db,record,receipt)
        else:need(not complete)


def reconcile(db,scope,purchase,receipt,delivery,*,fresh):
    if scope!=SCOPE:return
    if db.execute("SELECT 1 FROM slots WHERE scope=? AND purchase=? AND rail='CARD'",(scope,purchase)).fetchone():
        need(type(delivery) is Delivery and delivery.purchase=='0x'+purchase)
        check_delivery(db,delivery,receipt,insert=fresh)
    else: need(delivery is None)
    validate_scope(db,scope)


@dataclass(frozen=True)
class Coverage:
    """Fresh, independently reconciled funding for this exact retained basket."""
    binding:str
    allocation:str
    units:int
    observed_at:int
    valid_until:int
    protected_until:int
    reconciled:bool


def verify_coverage(db,o,proof,deadline,now):
    writer(db,o)
    need(type(proof) is Coverage and proof.reconciled is True and proof.binding==original(o)
         and all(type(k) is int for k in (proof.units,proof.observed_at,proof.valid_until,
              proof.protected_until,deadline,now)) and 0<proof.observed_at<=now<proof.valid_until<=proof.observed_at+45
         and now<deadline<=o.expires_at and proof.protected_until>=o.expires_at
         and proof.units==870000*len(o.deed_launcher_ids))
    checked(proof.allocation)
    db.execute("""CREATE TABLE IF NOT EXISTS sunny_hosted_coverage (
       purchase TEXT PRIMARY KEY,allocation TEXT UNIQUE NOT NULL,binding TEXT NOT NULL,units INTEGER NOT NULL,
       protected_until INTEGER NOT NULL)""")
    values=(o.purchase_id,proof.allocation,proof.binding,proof.units,proof.protected_until)
    db.execute('INSERT OR IGNORE INTO sunny_hosted_coverage VALUES(?,?,?,?,?)',values)
    need(one(db,'SELECT * FROM sunny_hosted_coverage WHERE purchase=?',o.purchase_id)==values)


def coverage_saved(db,o):
    allocation,binding,units,end=one(db,'SELECT allocation,binding,units,protected_until FROM sunny_hosted_coverage WHERE purchase=?',o.purchase_id)
    checked(allocation)
    need(binding==original(o) and units==870000*len(o.deed_launcher_ids) and end>=o.expires_at)
