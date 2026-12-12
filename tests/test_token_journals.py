import os,signal,hashlib,sqlite3,stat,pytest
from types import SimpleNamespace
from pathlib import Path
from solslot_api import token_journals as j

def mode(p):return stat.S_IMODE(p.stat().st_mode)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
@pytest.fixture
def env(tmp_path,monkeypatch):
    monkeypatch.setattr(j,'BASE',tmp_path)
    monkeypatch.setattr(j,'identities',lambda:(os.geteuid(),os.getegid()))
    d=tmp_path/'generations'/j.GEN[2:];d.mkdir(parents=True)
    a,b=d/'registration.db',d/'operations.db'
    j.GenerationCustomerStore(str(a),j.GEN,network='mainnet')
    j.GenerationOperationJournal(str(b),j.GEN,network='mainnet')
    d.chmod(0o2710);a.chmod(0o640);b.chmod(0o640)
    return SimpleNamespace(network='mainnet',mainnet_customer_tokens_only=True,mainnet_customer_identity_only=False,mainnet_customer_registration_only=False,deployment_generation_id=j.GEN,
        generation_customer_db_path=a,generation_operations_db_path=b),a,b

def test_existing(env,monkeypatch):
    s,a,b=env
    before=[digest(a),digest(b)]
    def forbidden(*args,**kwargs):raise AssertionError('permission mutation attempted')
    monkeypatch.setattr(os,'fchmod',forbidden)
    monkeypatch.setattr(os,'chmod',forbidden)
    c,o=j.Registration(s),j.Operations(s)
    assert not c.held_funding_ids() and not o.reserved_input_coin_ids()
    for manager in [c,o]:
        with pytest.raises(sqlite3.OperationalError):
            with manager._db() as conn:conn.execute('DELETE FROM deployment_generation_binding')
    assert mode(a)==mode(b)==0o640 and before==[digest(a),digest(b)]
    with c._db(write=True) as conn:conn.execute("INSERT INTO customer_browser_access VALUES('fixture','fixture')")
    with c._db() as conn:assert conn.execute('SELECT count(*) FROM customer_browser_access').fetchone()[0]==1
    assert mode(a)==mode(b)==0o640

@pytest.mark.parametrize('when',['first','both','write'])
def test_abrupt_exit(env,when):
    s,a,b=env
    pid=os.fork()
    if pid==0:
        try:
            store=j.Registration(s)
            if when!='first':j.Operations(s)
            if when=='write':
                with store._db(write=True) as conn:
                    conn.execute("INSERT INTO customer_browser_access VALUES('interrupted','fixture')")
                    os.kill(os.getpid(),signal.SIGKILL)
            os.kill(os.getpid(),signal.SIGKILL)
        finally:os._exit(10)
    _,status=os.waitpid(pid,0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL
    assert mode(a)==mode(b)==0o640
    with j.Registration(s)._db() as conn:assert not conn.execute('SELECT * FROM customer_browser_access').fetchall()
    assert not j.Operations(s).reserved_input_coin_ids()

@pytest.mark.parametrize('case',['link','hardlink','replaced','missing','wrongparent','wrongrole','empty','owneronly','excess','deployment','schema','scope','network','swapped'])
def test_invalid(env,case):
    s,a,b=env
    c=j.Registration(s)
    if case=='link':a.rename(a.with_suffix('.old'));a.symlink_to(a.with_suffix('.old'))
    if case=='hardlink':os.link(a,b.with_suffix('.hard'))
    if case=='replaced':a.rename(a.with_suffix('.old'));a.write_bytes(a.with_suffix('.old').read_bytes());a.chmod(0o640)
    if case=='missing':a.rename(a.with_suffix('.old'))
    if case=='wrongparent':a.parent.chmod(0o2750)
    if case=='owneronly':a.chmod(0o600)
    if case=='excess':a.chmod(0o644)
    if case=='scope':s.mainnet_customer_tokens_only=False
    if case=='network':s.network='testnet11'
    if case=='swapped':s.generation_customer_db_path=b
    if case=='empty':a.write_bytes(b'')
    if case in ('deployment','wrongrole','schema'):
        with sqlite3.connect(a) as conn:
            conn.execute(dict(deployment="UPDATE deployment_generation_binding SET network='testnet11'",wrongrole='DROP TABLE mainnet_customer_journal_role',schema='DROP TABLE customer_registration_consents')[case])
        conn.close()
    before=digest(a) if a.exists() else None
    with pytest.raises((RuntimeError,OSError,ValueError)):
        if case=='replaced':c.held_funding_ids()
        else:j.Registration(s)
    assert (digest(a) if a.exists() else None)==before

@pytest.mark.parametrize('flag',['mainnet_customer_identity_only','mainnet_customer_registration_only'])
def test_mixed_authority_is_denied(env,flag):
    s, *_ = env
    setattr(s,flag,True)
    with pytest.raises(RuntimeError):
        j.Registration(s)
