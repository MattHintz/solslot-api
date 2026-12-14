"""Test-only observation journal. No endpoint, payment, transaction construction or signing."""
from contextlib import contextmanager,closing
import json,sqlite3
from .contracts import canonical,digest,ident,output,register_rows,hx,SOLS,GENERATION
from solslot_api.generation_sols_batch_assets import MAINNET_SOLS_TENDERS
from .pricing import nat,need
from .processor import notification,covered,provider_state


class StripeOrders:
    def __init__(self,path,profile):
        self.path,self.profile=path,profile
        self._scope = digest(dict(mode='sols.test.stripe.v1', merchant=profile.merchant,
                                  release=profile.release, generation=GENERATION, asset=hx(SOLS)))
        with self._db(initialize=True) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone():
                self._check_scope(db)
                present={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                need({'orders','events','batches'} <= present, 'incomplete test journal')
            else:
                db.execute('CREATE TABLE stripe_test_scope(scope TEXT PRIMARY KEY NOT NULL)')
                db.execute('INSERT INTO stripe_test_scope VALUES(?)', (self._scope,))
            schema = """
            CREATE TABLE IF NOT EXISTS batches(batch TEXT PRIMARY KEY, op TEXT UNIQUE NOT NULL,
                 tx TEXT UNIQUE NOT NULL, source TEXT UNIQUE NOT NULL, backing TEXT UNIQUE NOT NULL, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS orders(oid TEXT PRIMARY KEY, batch TEXT NOT NULL REFERENCES batches(batch),
                 purchase TEXT UNIQUE NOT NULL, session TEXT UNIQUE NOT NULL, intent TEXT UNIQUE NOT NULL,
                 charge TEXT UNIQUE NOT NULL, held TEXT UNIQUE NOT NULL, data TEXT NOT NULL,
                 state TEXT NOT NULL DEFAULT 'PENDING', paid INTEGER NOT NULL DEFAULT 0,
                 coverage TEXT UNIQUE, balance TEXT UNIQUE, settlement TEXT, deadline INTEGER, action TEXT, tx TEXT UNIQUE,
                 result TEXT, output TEXT UNIQUE, delivered INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS events(eid TEXT PRIMARY KEY, oid TEXT NOT NULL REFERENCES orders(oid),
                 fingerprint TEXT NOT NULL, observation TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS stripe_test_prior_coverage(
                 oid TEXT NOT NULL REFERENCES orders(oid), settlement TEXT NOT NULL, deadline INTEGER NOT NULL,
                 coverage TEXT NOT NULL, balance TEXT NOT NULL, PRIMARY KEY(oid,deadline), UNIQUE(oid,settlement));
            """
            for statement in schema.strip().rstrip(';').split(';'):
                db.execute(statement)

    def _check_scope(self,db):
        need(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stripe_test_scope'").fetchone()
             and [row[0] for row in db.execute('SELECT scope FROM stripe_test_scope')]==[self._scope],
             'different test journal scope')

    @contextmanager
    def _db(self, *, initialize=False):
        with closing(sqlite3.connect(self.path,timeout=15,isolation_level=None)) as db,db:
            db.row_factory=sqlite3.Row
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            if not initialize:
                self._check_scope(db)
            yield db

    def _persist_confirmed(self,entries,*,economy,operation,receipts):
        """Offline fixtures only. This does not establish chain authority or reserve inventory."""
        rows=register_rows(self.profile,entries,economy,operation,receipts)
        t=entries[0].terms
        body=digest(dict(rows=rows,review=operation['review'],receipts=receipts))
        with self._db() as db:
            old=db.execute('SELECT data FROM batches WHERE batch=?',(t.batch,)).fetchone()
            if old:
                need(old[0]==body,'batch changed')
                original=db.execute('SELECT op,tx,source,backing FROM batches WHERE batch=?',(t.batch,)).fetchone()
                need(tuple(original)==(operation['operationId'],operation['transactionId'],t.primary,t.backing),
                     'batch identity changed')
                expected=sorted((row['terms']['budget']['order'],row['terms']['purchase'],row['session'],
                                 row['intent'],row['charge'],row['held'],canonical(row)) for row in rows)
                stored=db.execute('SELECT oid,purchase,session,intent,charge,held,data FROM orders WHERE batch=? ORDER BY oid',
                                  (t.batch,))
                need([tuple(record) for record in stored]==expected,'registration changed')
                return False
            db.execute('INSERT INTO batches VALUES(?,?,?,?,?,?)',
                (t.batch,operation['operationId'],operation['transactionId'],t.primary,t.backing,body))
            for row in rows:
                x=row['terms']
                db.execute('INSERT INTO orders(oid,batch,purchase,session,intent,charge,held,data) VALUES(?,?,?,?,?,?,?,?)',
                    (x['budget']['order'],t.batch,x['purchase'],row['session'],row['intent'],row['charge'],row['held'],canonical(row)))
        return True

    def _row(self,db,oid):
        stored=db.execute('SELECT * FROM orders WHERE oid=?',(oid,)).fetchone()
        need(stored is not None,'unknown SOLS order')
        row=json.loads(stored['data'])
        t = row['terms']
        need(t['budget']['order']==oid and t['purchase']==stored['purchase'] and t['batch']==stored['batch']
             and all(row[key]==stored[key] for key in ('session','intent','charge','held'))
             and row['asset'] in MAINNET_SOLS_TENDERS, 'registration changed')
        need(row['terms']['merchant']==self.profile.merchant and row['terms']['release']==self.profile.release,
             'different operator scope')
        return stored,row

    def status(self,oid):
        with self._db() as db:
            rec,row=self._row(db,oid)
            return dict(state=rec['state'],registration=digest(row),quantity=row['terms']['quantity'],
                        deliveredAtomic=rec['delivered'],confirmedCoin=rec['output'])

    def observe(self,oid,*,snapshot,raw,signature,key,now):
        with self._db() as db:
            rec,row=self._row(db,oid)
            eid,fp,state=notification(row,snapshot,raw,signature,key,now)
            previous=db.execute('SELECT oid,fingerprint FROM events WHERE eid=?',(eid,)).fetchone()
            if previous:need(tuple(previous)==(oid,fp),'changed notification')
            else:db.execute('INSERT INTO events VALUES(?,?,?,?)',(eid,oid,fp,state))
            # A duplicate may carry an updated canonical loss. Never regress a completed delivery.
            if state in ('returned','review'):
                if rec['state']!='RECOVERED':
                    next_state='REVIEW'
                    if (state=='returned' and rec['state'] in ('PENDING','PAID','RECOVERY_READY','RECOVERY_BOUND')
                            and now<row['terms']['timeout']):
                        next_state='RECOVERY_BOUND' if rec['tx'] else 'RECOVERY_READY'
                    db.execute('UPDATE orders SET state=? WHERE oid=?',(next_state,oid))
            elif state=='paid' and rec['state']=='PENDING':
                db.execute("UPDATE orders SET state='PAID',paid=1 WHERE oid=?",(oid,))
            return not previous

    def settle(self,oid,*,snapshot,proof,now):
        need(nat(now),'invalid clock')
        with self._db() as db:
            rec,row=self._row(db,oid)
            coverage=proof['allocationId']
            ident(coverage)
            mark=canonical(dict(fingerprint=digest(proof),checkedAt=proof['checkedAt'],
                                balance=digest(snapshot['balance'])))
            if rec['settlement']==mark or db.execute(
                    'SELECT 1 FROM stripe_test_prior_coverage WHERE oid=? AND settlement=?',(oid,mark)).fetchone():
                return False
            renewing=rec['settlement'] is not None
            need(rec['paid']==1 and rec['state']==('RELEASE_READY' if renewing else 'PAID')
                 and rec['tx'] is None and rec['action'] is None and rec['result'] is None,'not releasable')
            covered(row,snapshot,proof,now)
            if renewing:
                # Permit only a fresh observation of the exact prior proof after expiry.
                prior=json.loads(rec['settlement'])
                original=dict(proof,checkedAt=prior['checkedAt'],validUntil=rec['deadline'])
                need(rec['deadline']<=proof['checkedAt'] and prior['fingerprint']==digest(original)
                     and prior['balance']==digest(snapshot['balance'])
                     and coverage==rec['coverage'] and proof['balanceId']==rec['balance'],'different settlement')
                db.execute('INSERT INTO stripe_test_prior_coverage(oid,settlement,deadline,coverage,balance) '
                           'SELECT oid,settlement,deadline,coverage,balance FROM orders WHERE oid=?',(oid,))
            db.execute("""UPDATE orders SET state='RELEASE_READY',coverage=?,balance=?,settlement=?,deadline=?
                          WHERE oid=?""",(coverage,proof['balanceId'],mark,proof['validUntil'],oid))
        return True

    def bind_action(self,oid,*,tx,branch,registration,now,snapshot):
        """Pin the reviewed spend ID once. This has no authority to submit a spend."""
        ident(tx)
        need(branch in ('RELEASE','RECOVERY') and nat(now),'invalid branch')
        with self._db() as db:
            rec,row=self._row(db,oid)
            need(registration==digest(row),'approval for different registration')
            if rec['tx']:
                need((rec['tx'],rec['action'])==(tx,branch),'different action')
                return False
            need(rec['state']==branch+'_READY','operation blocked')
            if branch=='RELEASE':
                settlement=json.loads(rec['settlement'])
                need(settlement['checkedAt']<=now<rec['deadline']
                     and settlement['balance']==digest(snapshot['balance'])
                     and provider_state(row,snapshot)=='paid'
                     and snapshot['intent']['latest_charge']['balance_transaction']==rec['balance'],
                     'stale coverage or loss')
                if row['terms']['budget']['card_cost']:
                    need(self.profile.permits_credit(row['fingerprint']),'fee permission withdrawn')
            else:
                need(now<row['terms']['timeout'] and provider_state(row,snapshot)=='returned','recovery blocked')
            db.execute('UPDATE orders SET state=?,action=?,tx=? WHERE oid=?',(branch+'_BOUND',branch,tx,oid))
        return True

    def confirm(self,oid,receipt):
        """Receipt comes only from an authoritative confirmed chain observation."""
        with self._db() as db:
            rec,row=self._row(db,oid)
            mark=digest(receipt)
            if rec['result']:
                need(rec['result']==mark,'confirmed receipt changed')
                return False
            t=row['terms']
            release=rec['action']=='RELEASE'
            dest=t['destination'] if release else t['recovery']
            target=output(row['held'],dest,t['quantity'])
            need(rec['tx'] and nat(receipt['height']) and receipt['height']>row['height']
                 and (release or (nat(receipt['chainTime']) and receipt['chainTime']<t['timeout'])),
                 'confirmation missing or late recovery')
            expected=dict(registration=digest(row),purchase=t['purchase'],batch=t['batch'],release=t['release'],
                branch=rec['action'],transactionId=rec['tx'],parent=row['held'],asset=hx(SOLS),
                amount=t['quantity'],destination=dest,output=target,network='mainnet',stage='CONFIRMED',
                height=receipt['height'],chainTime=receipt['chainTime'])
            need(nat(receipt['chainTime']) and receipt['chainTime']>0 and canonical(receipt)==canonical(expected),
                 'wrong terminal output')
            state='REVIEW' if rec['state']=='REVIEW' else ('DELIVERED' if release else 'RECOVERED')
            db.execute('UPDATE orders SET result=?,output=?,delivered=?,state=? WHERE oid=?',
                       (mark,target,t['quantity'] if release else 0,state,oid))
        return True
