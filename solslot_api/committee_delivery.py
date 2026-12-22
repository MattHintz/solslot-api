"""Private holder outbox. Only explicit support requests enter this journal.

A receipt for a save-only request, a poll, and a sponsor file are never intent.
The existing committee_dispatch transaction is the durable one-send fence.
"""
import asyncio
import logging
import secrets
import sqlite3

import httpx
from fastapi import HTTPException

from . import generation_holder_ballots as ballots, holder_fee
from .chia_provider import ChiaProviderError
from .generation_storage import admit_retained_bytes

_log = logging.getLogger(__name__)
_TABLE = """CREATE TABLE IF NOT EXISTS committee_delivery (
 package TEXT PRIMARY KEY REFERENCES generation_ballot_reviews(package_id),
 coin TEXT NOT NULL, governance TEXT NOT NULL, signature BLOB, offer TEXT,
 accepted INTEGER NOT NULL, deadline INTEGER NOT NULL, due INTEGER NOT NULL,
 tries INTEGER NOT NULL DEFAULT 0, lease TEXT, state TEXT NOT NULL DEFAULT 'waiting',
 automatic INTEGER NOT NULL DEFAULT 0 CHECK(automatic IN (0,1)),
 CHECK (state IN ('waiting','observing','counted','held','expired')),
 CHECK (accepted < deadline), CHECK (signature IS NULL OR offer IS NULL OR automatic=1))"""


class Delivery:
    def __init__(self, store):
        self.store = store
        self.wake = asyncio.Event()
        with store._db(write=True) as db:
            db.execute(_TABLE)
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS committee_active_delivery
                ON committee_delivery(coin) WHERE state IN ('waiting','observing')""")
            db.execute('CREATE INDEX IF NOT EXISTS committee_delivery_due ON committee_delivery(state,due)')

    def get(self, package):
        with self.store._db() as db:
            return db.execute('SELECT * FROM committee_delivery WHERE package=?', (package,)).fetchone()

    def for_owner(self, active, current, snap, now):
        from . import customer_committee as cc
        if not active['supported'] or active['stage']!='OPEN':
            return None
        with self.store._db() as db:
            for holding in active['holdings']:
                row = db.execute('''SELECT package FROM committee_delivery WHERE coin=? AND governance=?
                    AND deadline>? AND state IN ('waiting','observing')''',
                    (holding['coinId'], current['governance'], now)).fetchone()
                if row and cc.compatible(self.store.document(row[0]),active,current,snap,holding,now):
                    return dict(packageId=row[0], coinId=holding['coinId'], amount=holding['amount'],
                                proposalId=active['proposalId'])
        return None

    def accept(self, board, runtime, snap, body):
        from . import customer_committee as cc
        store, key = self.store, body.packageId
        if type(body) not in (cc.Support, cc.QueueVote, cc.Resume, cc.SponsoredResume):
            raise HTTPException(409)
        doc = store.document(key)
        coin = cc.personal(doc, snap)
        now = int(runtime.clock())
        if not doc['createdAt'] <= now < doc['expiresAt'] <= doc['review']['votingClosesAt']:
            raise HTTPException(409, detail='VOTE_REVIEW_CHANGED')
        governance = doc['request']['expectedInputs']['governance']
        signature = offer = None
        automatic = int(type(body) is cc.QueueVote)
        if type(body) in (cc.Support, cc.QueueVote):
            # Verify the wallet reply before journaling. It is NOT a ballot
            # signature of record until the worker checks the live inputs.
            try:
                signature = ballots._signature(doc['holders'][0], bytes.fromhex(body.signature[2:]))
            except ValueError:
                raise HTTPException(409, detail='VOTE_REVIEW_CHANGED') from None
        elif type(body) is cc.SponsoredResume:
            current = holder_fee.current(key, doc, now)
            if not current or current.identity != body.offerId or current.expires != doc['expiresAt']:
                raise HTTPException(409, detail='VOTE_FEE_OFFER_UNAVAILABLE')
            offer = current.identity
        stage = store.status(key, now)['stage']
        cc.unchanged(runtime, snap)
        if not board.accepting or board.journal is not store or board.delivery is not self:
            raise HTTPException(503)
        try:
            with store._db(write=True) as db:
                old = db.execute('SELECT * FROM committee_delivery WHERE package=?', (key,)).fetchone()
                if old:
                    if (old['coin'], old['governance'], old['automatic'], old['signature']) != (
                            coin, governance, automatic, signature) or (not automatic and old['offer'] != offer) or old['state'] != 'waiting':
                        raise HTTPException(409, detail='VOTE_IN_PROGRESS')
                else:
                    signed = db.execute('SELECT 1 FROM generation_ballot_signatures WHERE package_id=?', (key,)).fetchone()
                    if ((signature is None and (not signed or stage != 'READY')) or
                            (signature is not None and (signed or stage != 'AWAITING_HOLDER_SIGNATURES'))):
                        raise HTTPException(409, detail='VOTE_REVIEW_UNAVAILABLE')
                    if db.execute('SELECT 1 FROM committee_dispatch WHERE governance=? AND expires>?',
                                  (governance, now)).fetchone():
                        raise HTTPException(409, detail='VOTE_IN_PROGRESS')
                    retained = db.execute('SELECT count(*)*1024 FROM committee_delivery').fetchone()[0]
                    admit_retained_bytes(db, retained, 1024, store.MAX_RETAINED_BYTES)
                    db.execute("""INSERT INTO committee_delivery
                        (package,coin,governance,signature,offer,accepted,deadline,due,automatic) VALUES (?,?,?,?,?,?,?,?,?)""",
                        (key, coin, governance, signature, offer, now, doc['expiresAt'], now, automatic))
        except sqlite3.IntegrityError:
            raise HTTPException(409, detail='VOTE_IN_PROGRESS') from None
        self.wake.set()
        return dict(packageId=key, stage='UNCERTAIN', delivery='QUEUED')

    def claim(self, now):
        with self.store._db(write=True) as db:
            row = db.execute("""SELECT * FROM committee_delivery WHERE state IN ('waiting','observing')
                              AND due<=? ORDER BY due,accepted,package LIMIT 1""", (now,)).fetchone()
            if row is None:
                return None
            lease = secrets.token_hex(16)
            db.execute('UPDATE committee_delivery SET lease=?,due=? WHERE package=?',
                       (lease, now+120, row['package']))
            return dict(row) | {'lease': lease}

    def finish(self, job, state, now):
        delay = min(30, 2 << min(job['tries'], 4)) + secrets.randbelow(2)
        with self.store._db(write=True) as db:
            db.execute("""UPDATE committee_delivery SET state=?,tries=tries+1,due=?,lease=NULL
                          WHERE package=? AND lease=?""",
                       (state, now+delay, job['package'], job['lease']))

    async def attempt(self, board, runtime, job):
        from . import customer_committee as cc
        store, key = self.store, job['package']
        doc = store.document(key)
        launcher = doc['request']['selected'][0]['vaultLauncherId']
        now = int(runtime.clock())
        if (doc['expiresAt'] != job['deadline'] or doc['request']['expectedInputs']['governance'] != job['governance']
                or not doc['createdAt'] <= job['accepted'] <= now):
            return 'held'
        sent = store.saved(key)
        if not sent and now >= job['deadline']:
            return 'expired'
        snap = await cc.fresh_snapshot(runtime, launcher)
        if sent:
            # Observe after a crash, timeout or lost HTTP response. No second fee.
            result = await cc.observe(board, runtime, snap, key)
            cc.unchanged(runtime, snap)
            return {'COUNTED':'counted', 'EXPIRED':'expired'}.get(result['stage'], 'observing')
        if not board.accepting:
            return 'waiting'
        coin = cc.personal(doc, snap)
        custody = cc.custody_for(snap, runtime.index.anchor, board.preparation)
        chain = await cc.read_chain(runtime)
        now = int(runtime.clock())
        active = cc.view(chain, custody.owner, now)['active']
        if (coin != job['coin'] or not active or active['stage'] != 'OPEN' or
                not cc._permitted_proposal(active, snap['generationId']) or
                not any(cc.compatible(doc, active, cc.inputs(chain), snap, row, now)
                        for row in active['holdings'] if row['coinId'] == coin)):
            return 'held'
        await cc.check_current_review(runtime, doc)
        sponsor = None
        if job['automatic'] and job['offer'] is None:
            # Only the independently reviewed, payment-bound grant managed by
            # the sponsor can attach. Pin it once, including across restarts.
            current = holder_fee.current(key, doc, int(runtime.clock()))
            if current:
                if current.expires != job['deadline']:
                    return 'held'
                with store._db(write=True) as db:
                    if db.execute('''UPDATE committee_delivery SET offer=? WHERE package=? AND lease=?
                              AND automatic=1 AND offer IS NULL AND state='waiting' ''',
                              (current.identity,key,job['lease'])).rowcount != 1:
                        return 'held'
                job['offer'] = current.identity
        if job['offer'] is not None:
            sponsor = holder_fee.current(key, doc, int(runtime.clock()))
            if not sponsor or sponsor.identity != job['offer'] or sponsor.expires != job['deadline']:
                return 'waiting'  # Never switch to a different offer or self-pay.
        stage = store.status(key, int(runtime.clock()))['stage']
        if job['signature'] is not None:
            if stage == 'AWAITING_HOLDER_SIGNATURES':
                await cc.sign_holder_ballot(key, coin, job['signature'], provider=runtime.provider,
                                            store=store, clock=runtime.clock)
            if {r['coin_id']: r['signature'] for r in store.signatures(key)}.get(coin) != cc.h(job['signature']):
                return 'held'
        if store.status(key, int(runtime.clock()))['stage'] != 'READY':
            return 'held'
        cc.unchanged(runtime, snap)
        if board.delivery is not self or board.journal is not store or not board.accepting:
            return 'waiting'
        await cc._deliver(board, runtime, snap, doc, key, job['governance'], coin,
                          sponsor=sponsor, delivery_lease=job['lease'])
        return 'observing'

    async def tick(self, board, runtime):
        job = self.claim(int(runtime.clock()))
        if not job:
            return False
        state = job['state']
        governance = job['governance']
        if governance in board.preparing:
            self.finish(job, state, int(runtime.clock()))
            return True
        board.preparing.add(governance)
        try:
            async with asyncio.timeout(95):
                state = await self.attempt(board, runtime, job)
        except HTTPException as exc:
            if exc.status_code in (401, 403, 404, 422) or exc.detail == 'VOTE_REVIEW_CHANGED':
                state = 'held'
        except (ChiaProviderError, httpx.HTTPError, OSError, TimeoutError, ValueError, RuntimeError):
            # Retry a read or assembly from scratch. The dispatch table always wins.
            pass
        finally:
            board.preparing.discard(governance)
            self.finish(job, state, int(runtime.clock()))
        return True

    async def run(self, board, runtime):
        while True:
            self.wake.clear()
            try:
                if await self.tick(board, runtime):
                    continue
            except Exception:
                _log.warning('Committee delivery check deferred')
            try:
                await asyncio.wait_for(self.wake.wait(), 2)
            except TimeoutError:
                pass
