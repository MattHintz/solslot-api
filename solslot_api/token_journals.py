"""Candidate shared journal binding for the dedicated Mainnet token service only.
The registration service owns creation, schema migrations and backup permissions.
"""
from pathlib import Path
from contextlib import contextmanager
import os, stat, pwd, grp, sqlite3
from solslot_api.generation_storage import bind_generation
from solslot_api.generation_customer_store import GenerationCustomerStore
from solslot_api.generation_operations import GenerationOperationJournal

BASE=Path('/var/lib/solslot-mainnet-first-vault')
GEN='0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63'
def require(ok):
    if not ok:raise RuntimeError('Mainnet registration journal not admitted')
def identities():
    owner=pwd.getpwnam('solslot-vault-reg')
    group=grp.getgrnam('solslot-vault-receipts')
    require(owner.pw_uid==os.geteuid()>0 and group.gr_gid==owner.pw_gid==os.getegid()>0)
    return owner.pw_uid,group.gr_gid

def inspect(path,owner):
    p=path.parent
    require(p.resolve(strict=True)==p and path.resolve(strict=True)==path)
    d=p.lstat()
    require((d.st_uid,d.st_gid)==owner and stat.S_IMODE(d.st_mode)==0o2710 and stat.S_ISDIR(d.st_mode))
    s=path.lstat()
    require((s.st_uid,s.st_gid)==owner and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o640)
    require('system.posix_acl_access' not in os.listxattr(path,follow_symlinks=False))
    return s.st_dev,s.st_ino

class Existing:
    def __init__(self,settings):
        require(settings.network=='mainnet' and settings.mainnet_customer_tokens_only is True
                and settings.mainnet_customer_identity_only is False
                and settings.mainnet_customer_registration_only is False
                and settings.deployment_generation_id==GEN)
        p=Path(getattr(settings,self.setting))
        require(p==BASE/'generations'/GEN[2:]/self.leaf)
        self.owner=identities()
        self.inode=inspect(p,self.owner)
        self.generation_id=GEN
        self.network='mainnet'
        self.path=str(p)
        with self._db() as db:
            tables={t[0] for t in db.execute("select name from sqlite_master where type='table'")}
            require(self.required.issubset(tables))
            require(db.execute('PRAGMA journal_mode').fetchone()[0].lower()=='wal')
    @contextmanager
    def _db(self,write=False):
        p=Path(self.path)
        require(identities()==self.owner and inspect(p,self.owner)==self.inode)
        con=sqlite3.connect(p.as_uri()+'?mode='+('rw' if write else 'ro'),uri=True,timeout=5,isolation_level=None)
        try:
            require(inspect(p,self.owner)==self.inode)
            con.row_factory=sqlite3.Row
            con.execute('PRAGMA synchronous=FULL')
            if not write:con.execute('PRAGMA query_only=ON')
            con.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            # Never initialize or migrate an empty or foreign database.
            require(con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='deployment_generation_binding'").fetchone())
            bind_generation(con,GEN,'mainnet',allow_mainnet=True)
            yield con
            require(inspect(p,self.owner)==self.inode)
            con.commit()
        except BaseException:
            if con.in_transaction:con.rollback()
            raise
        finally:con.close()

class Registration(Existing,GenerationCustomerStore):
    leaf='registration.db'
    setting='generation_customer_db_path'
    required={'customer_registration_consents','customer_browser_access','customer_creation_confirmations','customer_vault_observations'}

class Operations(Existing,GenerationOperationJournal):
    leaf='operations.db'
    setting='generation_operations_db_path'
    required={'generation_operations','generation_operation_reviews','generation_review_documents','generation_expiry_proofs'}
