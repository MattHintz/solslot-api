"""An externally authenticated roster and digest are required at every Sunnymeade write."""
from hashlib import sha256
import json,os,stat
from .sunnymeade_close import SCOPE,GENERATION,COLL,checked


def need(ok):
    if not ok:raise ValueError('Verified original inventory unavailable')


def read_pin():
    # Both settings belong to the independent operator environment, never the browser.
    path=os.getenv('SOLSLOT_ROSTER_PATH','')
    pin=os.getenv('SOLSLOT_ROSTER_SHA256','')
    need(os.path.isabs(path) and len(pin)==64)
    try:
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            m=os.fstat(f.fileno())
            need(stat.S_ISREG(m.st_mode) and not m.st_mode & 0o022 and 0<m.st_size<=32768)
            raw=f.read(32769)
        need(len(raw)<=32768 and sha256(raw).hexdigest()==pin)
        body=json.loads(raw)
        need(raw==json.dumps(body,sort_keys=True,separators=(',',':'),allow_nan=False).encode())
        need(set(body)=={'generation','collection','pairs'} and body['generation']==GENERATION and
             body['collection']==COLL and isinstance(body['pairs'],list) and len(body['pairs'])==100)
        pairs=tuple((checked(x),checked(y)) for x,y in body['pairs'])
        need(tuple(sorted(pairs))==pairs and all(len(set(row[i] for row in pairs))==100 for i in (0,1)))
        return pin,set(pairs)
    except (OSError,TypeError,KeyError,ValueError) as exc:
        raise ValueError('Verified original inventory unavailable') from exc


def require_roster(db,scope,*,incoming=(),complete=False,initialize=False):
    if scope!=SCOPE:return
    need(db.in_transaction)
    pin,registered=read_pin()
    prior=set(map(tuple,db.execute('SELECT launcher,coin FROM slots WHERE scope=?',(scope,))))
    need(prior<=registered and all(tuple(pair) in registered for pair in incoming))
    if complete:need(prior==registered)
    if initialize and not prior:
        db.execute('CREATE TABLE IF NOT EXISTS sunny_roster_pin(scope TEXT PRIMARY KEY, pin TEXT NOT NULL)')
        for action in ('UPDATE','DELETE'):
            db.execute(f"""CREATE TRIGGER IF NOT EXISTS prevent_pin_{action} BEFORE {action}
                ON sunny_roster_pin BEGIN SELECT RAISE(ABORT,'fixed roster'); END""")
        db.execute('INSERT OR IGNORE INTO sunny_roster_pin VALUES(?,?)',(scope,pin))
    need(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sunny_roster_pin'").fetchone())
    need(db.execute('SELECT 1 FROM sunny_roster_pin WHERE scope=? AND pin=?',(scope,pin)).fetchone())
