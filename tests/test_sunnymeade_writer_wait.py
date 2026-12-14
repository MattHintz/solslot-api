"""Wait at the actual signed writer. Validate expiry, interruption and exact retry."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import os,sqlite3,time,threading
import pytest
from solslot_api.sunnymeade_host import open_host
from solslot_api.sunnymeade_close import reserve_source
from tests.test_sunnymeade_host import f


@pytest.mark.parametrize('event',['current','expired','missing','liability','stop','alias-loss','reserve-hold','timeout'])
def test_signed_writer_wait(f,monkeypatch,event):
    host=open_host(**f.config)
    started=threading.Event()
    real=sqlite3.connect
    waits=[]
    def connected(*args,**kwargs):
        db=real(*args,**kwargs)
        if str(args[0])==f.writer.as_uri()+'?mode=rw':
            waits.append(db.execute('PRAGMA busy_timeout').fetchone()[0])
            db.set_trace_callback(lambda sql: started.set() if sql.upper().startswith('BEGIN IMMEDIATE') else None)
        return db
    monkeypatch.setattr(sqlite3,'connect',connected)
    with closing(real(f.writer)) as owner, ThreadPoolExecutor(max_workers=1) as workers:
        owner.execute('BEGIN IMMEDIATE')
        try:
            future=workers.submit(reserve_source,host,f.result)
            assert started.wait(timeout=4) and len(waits)==1
            budget=waits[0]/1000
            assert 0<budget<=10
            before=time.monotonic()
            if event=='timeout':
                with pytest.raises(ValueError) as error:
                    future.result(timeout=budget+5)
                assert time.monotonic()-before>=budget*.9
                reason=error.value.__cause__
                assert isinstance(reason,sqlite3.OperationalError) and reason.sqlite_errorcode==sqlite3.SQLITE_BUSY
            else:
                time.sleep(min(.4,budget/3))
                if event=='expired':f.issue(observedAt=f.now-25,expiresAt=f.now)
                if event=='missing':f.evidence.rename(f.tmp_path/'gone')
                if event=='liability':f.issue(liabilitiesCovered=False)
                if event=='stop':owner.execute("UPDATE intake SET phase='DRAIN'")
                if event=='alias-loss':owner.execute('DROP TABLE payment_aliases')
                if event=='reserve-hold':
                    with closing(real(f.journal)) as db,db:
                        db.execute("INSERT INTO reserve_holds VALUES('sample','synthetic','held')")
                owner.commit()
                if event=='current':
                    token=future.result(timeout=budget+5)
                    assert token==reserve_source(open_host(**f.config),f.result)
                else:
                    with pytest.raises(ValueError):
                        future.result(timeout=budget+5)
        finally:
            owner.rollback()
        for table in ('baskets','slots'):
            assert owner.execute('SELECT COUNT(*) FROM '+table).fetchone()==(int(event=='current'),)
        if event=='timeout':
            assert reserve_source(host,f.result)==reserve_source(open_host(**f.config),f.result)


@pytest.mark.asyncio
@pytest.mark.parametrize('event', ['cancel', 'cutoff', 'unchanged'])
async def test_writer_wait_never_holds_the_event_loop(f, monkeypatch, event):
    import asyncio
    from solslot_api import sunnymeade_host
    from solslot_api.sunnymeade_host import reserve_for_review
    host = open_host(**f.config)
    real = sqlite3.connect
    waiting, finished = threading.Event(), threading.Event()
    clock = [f.now]
    monkeypatch.setattr(sunnymeade_host, 'time', type('Clock', (), {'time': lambda: clock[0]}))

    def connect(*args, **kwargs):
        db = real(*args, **kwargs)
        if str(args[0]) == f.writer.as_uri()+'?mode=rw':
            db.set_trace_callback(lambda sql: waiting.set() if sql == 'BEGIN IMMEDIATE' else None)
        return db

    reserve = host.sunnymeade_sources.placement.reserve
    def watched(*args, **kwargs):
        try:
            return reserve(*args, **kwargs)
        finally:
            finished.set()

    monkeypatch.setattr(sunnymeade_host.sqlite3, 'connect', connect)
    monkeypatch.setattr(host.sunnymeade_sources.placement, 'reserve', watched)
    with closing(real(f.writer)) as owner:
        owner.execute('BEGIN IMMEDIATE')
        task = asyncio.create_task(reserve_for_review(host, f.result, deadline=f.now+3))
        for _ in range(300):
            if waiting.is_set():
                break
            await asyncio.sleep(.01)
        assert waiting.is_set() and not finished.is_set() and not task.done()
        if event == 'cancel':
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        elif event == 'cutoff':
            clock[0] += 3
        owner.commit()
        if event == 'unchanged':
            token = await task
            assert token == reserve_source(open_host(**f.config), f.result)
        elif event == 'cutoff':
            with pytest.raises(ValueError):
                await task
        assert await asyncio.to_thread(finished.wait, 6)
        assert owner.execute("SELECT COUNT(*) FROM slots").fetchone() == (int(event == 'unchanged'),)
        assert owner.execute("SELECT COUNT(*) FROM baskets").fetchone() == (int(event == 'unchanged'),)
