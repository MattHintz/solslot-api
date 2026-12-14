"""Local fixtures only. Signing material is ephemeral and unrelated to any operator."""
from types import SimpleNamespace as NS
from contextlib import closing
from hashlib import sha256
import shutil
import sqlite3
import time
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from solslot_api.sunnymeade_host import RAILS, ExistingPlacement
from solslot_api.sunnymeade_roster import require_roster
from solslot_api.sunnymeade_close import SourceAuthority, GENERATION, COLLECTION, COLL, SCOPE, assigned, reserve_source
from solslot_api.sunnymeade_joint import canonical
from solslot_api.sunnymeade_reserve_admission import ReserveAdmission
from solslot_api.sunnymeade_host import open_host


def collector(path):
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE held(coin BLOB PRIMARY KEY, id BLOB);
            CREATE TABLE reserve_holds(scope TEXT PRIMARY KEY, source TEXT, status TEXT);
            CREATE TABLE jobs(id TEXT PRIMARY KEY, status TEXT, height INTEGER);
        """)


def n(i):
    return i.to_bytes(32, 'big')


def ident(p):
    return [str(p), p.stat().st_dev, p.stat().st_ino]


@pytest.fixture
def f(tmp_path, monkeypatch):
    roster, writer, journal, evidence = [tmp_path/x for x in ('roster', 'writer', 'journal', 'evidence')]
    pairs = [['0x'+n(i).hex(), '0x'+n(100+i).hex()] for i in range(1,101)]
    roster.write_bytes(canonical(dict(generation=GENERATION, collection=COLL, pairs=pairs)))
    pin = sha256(roster.read_bytes()).hexdigest()
    monkeypatch.setenv('SOLSLOT_ROSTER_PATH', str(roster))
    monkeypatch.setenv('SOLSLOT_ROSTER_SHA256', pin)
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
    collector(journal)
    sk = Ed25519PrivateKey.generate()
    public = sk.public_key().public_bytes_raw().hex()
    binding = n(209).hex()
    now = int(time.time())
    record = dict(scope='solslot.mainnet.sunnymeade.host.v1', generation=GENERATION, collection=COLL,
                  writer=ident(writer), journal=ident(journal), rails=sorted(RAILS), rosterSha256=pin,
                  binding=binding, allWritersCurrent=True, balancesReconciled=True, pricingFinal=True,
                  liabilitiesCovered=True, observedAt=now-1, expiresAt=now+30)
    def issue(**changes):
        data = dict(record, **changes)
        evidence.write_bytes(canonical(dict(record=data, signature=sk.sign(canonical(data)).hex())))
    issue()
    config = dict(writers={r:writer for r in RAILS}, journal=journal, evidence=evidence, verifier_hex=public,
                  binding=binding, roster_sha256=pin)
    result = NS(generation=bytes.fromhex(GENERATION[2:]), batch=NS(commitment=n(201)),
                primary_spends=(NS(coin=NS(name=lambda:n(101))),),
                receipts=(NS(record=NS(collection_id=COLLECTION, deed_launcher_id=n(1))),))
    return NS(**locals())


def test_real(f):
    host = open_host(**f.config)
    assert type(host.sunnymeade_sources) is SourceAuthority
    assert type(host.sunnymeade_reserve_admission) is ReserveAdmission
    assert isinstance(host.sunnymeade_sources.placement, ExistingPlacement)
    assert host.sunnymeade_reserve_admission(f.binding,f.now).expires_at == f.now+30
    with pytest.raises(ValueError):
        host.sunnymeade_reserve_admission(n(221).hex(),f.now)
    first = reserve_source(host, f.result)
    host = open_host(**f.config)
    assert reserve_source(host,f.result) == first
    assigned(host,'0x'+n(201).hex(), '0x'+n(101).hex())
    with closing(sqlite3.connect(f.writer)) as db:
        assert db.execute('SELECT purchase FROM slots').fetchall() == [(first,)]


@pytest.mark.parametrize('fault', ['expired','future','long','scope','generation','collection','binding',
                                   'journal','writer','rosterSha256','rails','pricingFinal','balancesReconciled',
                                   'liabilitiesCovered','allWritersCurrent','extra'])
def test_bad_evidence(f, fault):
    changes = {'expired':dict(observedAt=f.now-30,expiresAt=f.now),
               'future':dict(observedAt=f.now+10),'long':dict(expiresAt=f.now+60)}
    f.issue(**changes.get(fault,{fault:1}))
    with pytest.raises(ValueError):
        open_host(**f.config)


@pytest.mark.parametrize('fault', ['missing','missing-rail','split','swapped','collector','pin','signature',
                                   'permissions','uninitialized','hold','drain','unexpected-card','expiry','symlink'])
def test_after_open(f,fault):
    host = open_host(**f.config)
    alt=f.tmp_path/'copy'
    if fault=='missing':f.writer.unlink()
    if fault=='missing-rail':del f.config['writers']['CARD']
    if fault=='split':
        shutil.copy(f.writer,alt)
        f.config['writers']['BASE']=alt
    if fault=='swapped':
        shutil.copy(f.writer,alt)
        alt.replace(f.writer)
    if fault=='collector':f.journal.unlink()
    if fault=='pin':f.roster.unlink()
    if fault=='signature':f.evidence.write_bytes(f.evidence.read_bytes().replace(b'true',b'null'))
    if fault=='permissions':f.evidence.chmod(0o666)
    if fault=='uninitialized':f.writer.write_bytes(b'')
    if fault=='hold':
        with closing(sqlite3.connect(f.journal)) as db,db:
            db.execute("INSERT INTO reserve_holds VALUES('local','test','open')")
    if fault=='drain':
        with closing(sqlite3.connect(f.writer)) as db,db:
            db.execute("UPDATE intake SET phase='CLOSED'")
    if fault=='unexpected-card':
        with closing(sqlite3.connect(f.writer)) as db,db:
            db.execute("INSERT INTO slots VALUES(?,?,?,'CARD',?,NULL)",(n(2).hex(),n(102).hex(),SCOPE,n(203).hex()))
    if fault=='expiry':f.issue(observedAt=f.now-30,expiresAt=f.now)
    if fault=='symlink':
        f.evidence.rename(alt)
        f.evidence.symlink_to(alt)
    with pytest.raises(ValueError):
        open_host(**f.config)
    with pytest.raises(ValueError):
        reserve_source(host,f.result)
    if fault=='missing':assert not f.writer.exists()
    if fault=='collector':assert not f.journal.exists()
    if fault=='uninitialized':assert f.writer.stat().st_size==0


def test_wrong_key(f):
    f.config['verifier_hex'] = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    with pytest.raises(ValueError):
        open_host(**f.config)


def test_substitution(f, monkeypatch):
    host = open_host(**f.config)
    f.roster.write_bytes(f.roster.read_bytes().replace(n(101).hex().encode(), n(333).hex().encode()))
    replacement = sha256(f.roster.read_bytes()).hexdigest()
    monkeypatch.setenv('SOLSLOT_ROSTER_SHA256', replacement)
    f.config['roster_sha256'] = replacement
    f.issue(rosterSha256=replacement)
    with pytest.raises(ValueError):
        open_host(**f.config)
    with pytest.raises(ValueError):
        reserve_source(host,f.result)


def test_expiry_before_commit_rolls_back(f, monkeypatch):
    host = open_host(**f.config)
    original = ExistingPlacement.claim
    def claim(*args):
        accepted = original(*args)
        f.issue(observedAt=f.now-30, expiresAt=f.now)
        return accepted
    monkeypatch.setattr(ExistingPlacement,'claim',claim)
    with pytest.raises(ValueError):
        reserve_source(host,f.result)
    with closing(sqlite3.connect(f.writer)) as db:
        for table in ('slots','baskets'):
            assert db.execute(f'SELECT COUNT(*) FROM {table}').fetchone()==(0,)


def test_expiry_rejects_existing_assigned_source(f):
    host = open_host(**f.config)
    reserve_source(host,f.result)
    f.issue(observedAt=f.now-30, expiresAt=f.now)
    with pytest.raises(ValueError):
        assigned(host,'0x'+n(201).hex(), '0x'+n(101).hex())
    f.issue()
    assigned(host,'0x'+n(201).hex(), '0x'+n(101).hex())


@pytest.mark.parametrize('fault', ['lost-alias-table', 'alias', 'receipt-reuse', 'orphan-slot',
                                   'orphan-basket', 'wrong-shape', 'extra-slot', 'rail'])
def test_recheck_all_claims_before_dispatch_and_on_restart(f, fault):
    from solslot_api.sunnymeade_close import digest, intake_open
    host = open_host(**f.config)
    token = reserve_source(host, f.result)
    with closing(sqlite3.connect(f.writer)) as db, db:
        if fault == 'lost-alias-table':
            db.execute('DROP TABLE payment_aliases')
        if fault == 'alias':
            db.execute('INSERT INTO payment_aliases VALUES(?,?)', (digest(['payment', token]), n(209).hex()))
        if fault == 'receipt-reuse':
            db.execute('UPDATE baskets SET receipt=?', (token,))
            db.execute('UPDATE slots SET receipt=?', (token,))
        if fault == 'orphan-slot':
            db.execute('DELETE FROM baskets')
        if fault == 'orphan-basket':
            db.execute('DELETE FROM slots')
        if fault == 'wrong-shape':
            db.execute('UPDATE baskets SET shape=?', (n(220).hex(),))
        if fault == 'extra-slot':
            db.execute("INSERT INTO slots VALUES(?,?,?,'CHIA',?,NULL)", (n(2).hex(), n(102).hex(), SCOPE, token))
        if fault == 'rail':
            db.execute("UPDATE slots SET rail='OTHER'")
        before = list(db.iterdump())
    with pytest.raises(ValueError):
        open_host(**f.config)
    with pytest.raises((ValueError, sqlite3.Error)):
        intake_open(host.sunnymeade_sources.placement)
    with pytest.raises(ValueError):
        reserve_source(host, f.result)
    with pytest.raises(ValueError):
        assigned(host, '0x'+n(201).hex(), '0x'+n(101).hex())
    with closing(sqlite3.connect(f.writer)) as db:
        assert list(db.iterdump()) == before


def test_replayed_order_cannot_cross_rail_or_installment_boundary(f):
    from solslot_api.sunnymeade_close import digest, source_id
    host = open_host(**f.config)
    token = source_id('0x'+n(201).hex(), '0x'+n(101).hex())
    with closing(sqlite3.connect(f.writer)) as db, db:
        db.execute('INSERT INTO payment_aliases VALUES(?,?)', (digest(['payment', token]), n(209).hex()))
    with pytest.raises(ValueError):
        reserve_source(host, f.result)
    with closing(sqlite3.connect(f.writer)) as db:
        assert not db.execute('SELECT * FROM baskets').fetchall()


def test_one_source_against_simultaneous_local_writer(f):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    host = open_host(**f.config)
    other = open_host(**f.config)
    competing = NS(**(vars(f.result) | dict(batch=NS(commitment=n(211)))))
    gate = Barrier(2)
    def attempt(service, result):
        gate.wait(timeout=10)
        try:
            return reserve_source(service, result)
        except ValueError:
            return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [pool.submit(attempt, service, result)
                    for service, result in ((host, f.result), (other, competing))]
        outcomes = [a.result() for a in attempts]
    token, = [v for v in outcomes if v]
    winner = (f.result, competing)[outcomes.index(token)]
    assert reserve_source(open_host(**f.config), winner) == token
    with closing(sqlite3.connect(f.writer)) as db:
        for table in ('slots', 'baskets'):
            assert db.execute(f'SELECT purchase FROM {table}').fetchall() == [(token,)]
