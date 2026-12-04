"""An operator can carry one card fee to its enrolled desktop wallet. No network listener.

Only the original fee service can create requests. The existing authenticated
worker socket remains the single consumer. Persist the requested fee and commitment
in a private runtime file. The original spend journal keeps only its normal binding.
"""
import hmac
import json
import os
import stat
import sqlite3
from pathlib import Path
import time

from chia.types.blockchain_format.program import Program
from chia_rs import AugSchemeMPL, G2Element

from . import on_demand_binding as bindings, reference_card_profile as profile
from .fee_connection import (check_receipt_puzzle, commitment, decode_stage, encode_stage,
                             journal_bind, journal_init, require)
from .private_fee_policy import FeePolicy, canonical


def private_inbox(database):
    path = Path(database)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags, 0o600)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
                st.st_nlink == 1 and not st.st_mode & 0o077, 'Unprotected fee inbox')
    finally:
        os.close(fd)
    return path


class ReferenceCardFees:
    def __init__(self, b, scope, till, resolve, database, *, inbox, clock=time.time, wait=0):
        self.digest = bindings.check(b)
        require(b['schema'] == profile.SCHEMA and scope.network == till.network == 'testnet11'
                and (scope.release,scope.purchase,scope.batch,scope.vault) ==
                    (b['releaseId'],b['purchaseId'],b['batchHash'],b['scope']['vaultLauncherId'])
                and scope.coins == profile.coins() and till.address_hex == profile.PUZZLE,
                'The Reference Wallet is not enrolled for this purchase')
        self.b,self.sc,self.till,self.resolve,self.db,self.clock,self.wait = b,scope,till,resolve,database,clock,wait
        journal_init(self.db)
        self.inbox = private_inbox(inbox)
        with sqlite3.connect(self.inbox) as db:
            db.execute('CREATE TABLE IF NOT EXISTS reference_card_fee (coin TEXT PRIMARY KEY,'
                       ' binding TEXT NOT NULL, role TEXT NOT NULL, request BLOB NOT NULL,'
                       ' commitment TEXT NOT NULL, signature BLOB, witness BLOB, UNIQUE(binding,role))')

    def _review(self,req):
        role=req.get('role')
        require(role in self.sc.coins,'Unknown original fee')
        observed = self.resolve(role)
        require(observed is not None, 'No native fee request available')
        stage=encode_stage(observed)
        native=decode_stage(stage)
        if role=='receipt_parent':
            check_receipt_puzzle(self.b,self.sc,native)
        else:
            require(native.receipt_program is None,'Unexpected receipt')
        coin,conditions,identity=FeePolicy(self.sc,self.till,lambda _:native,clock=self.clock).prepare(req)
        target=commitment(coin,conditions,identity)
        msg=bytes(Program.to((1,conditions)).get_tree_hash())+bytes(coin.name())+self.till.agg_sig_me_data
        return coin,target,msg,stage

    def _get(self,role):
        with sqlite3.connect(self.inbox) as db:
            return db.execute('SELECT request,commitment,signature FROM reference_card_fee WHERE binding=? AND role=?',
                              (self.digest,role)).fetchone()

    def _verify(self,msg,signature):
        require(type(signature) is bytes and len(signature)==96 and
                AugSchemeMPL.verify(self.till.key.wallet_pk,msg,G2Element.from_bytes(signature)),
                'Invalid Reference Wallet reply')

    def sign(self,req):
        coin,c,_,wire=self._review(req)
        # This is the same retained one-coin prohibition used by the company signer.
        journal_bind(self.db,coin,self.sc.release,req['role'],c)
        req_raw=canonical(req)
        with sqlite3.connect(self.inbox) as db:
            db.execute('INSERT OR IGNORE INTO reference_card_fee VALUES(?,?,?,?,?,NULL,?)',
                       (coin.name().hex(),self.digest,req['role'],req_raw,c,canonical(wire)))
        until=time.monotonic()+self.wait
        while True:
            row=self._get(req['role'])
            require(row is not None and row[:2]==(req_raw,c),'Different request already retained')
            if row[2] is not None:
                _,current,msg,_=self._review(req)
                require(hmac.compare_digest(c,current),'Original operation changed')
                self._verify(msg,row[2])
                return row[2].hex()
            if time.monotonic()>=until:
                raise ValueError('Waiting for the Reference Wallet')
            time.sleep(0.1)

    def pending(self):
        """For the enrolled release operator. Contains no provider credentials or usable signatures."""
        pending=[]
        for role in self.sc.coins:
            row=self._get(role)
            if row is None or row[2] is not None:
                continue
            req=json.loads(row[0])
            try:
                _,c,_,stage=self._review(req)
            except ValueError:
                continue  # Historic/expired operations never reach the desktop wallet.
            require(hmac.compare_digest(c,row[1]),'Retained operation changed')
            pending.append(dict(binding=self.digest,request=req,stage=stage,commitment=c))
        return pending

    def accept(self,doc):
        """A reply is useful only for one still-valid, worker-originated, retained fee."""
        require(type(doc) is dict and set(doc)=={'binding','role','commitment','signature'} and
                doc['binding']==self.digest and doc['role'] in self.sc.coins,'Invalid reply')
        row=self._get(doc['role'])
        require(row is not None and hmac.compare_digest(row[1],doc['commitment']),'No matching fee request')
        _,c,msg,_=self._review(json.loads(row[0]))
        require(hmac.compare_digest(c,row[1]),'Retained operation changed')
        require(isinstance(doc['signature'],str) and len(doc['signature'])==192,'Invalid reply length')
        raw=bytes.fromhex(doc['signature'])
        self._verify(msg,raw)
        with sqlite3.connect(self.inbox) as db:
            changed=db.execute('UPDATE reference_card_fee SET signature=? WHERE binding=? AND role=? AND commitment=?'
                               ' AND (signature IS NULL OR signature=?)',
                               (raw,self.digest,doc['role'],c,raw)).rowcount
            require(changed==1,'Different response already retained')

def operator_courier(b,sc,till,database,*,inbox,clock=time.time):
    """Read only worker-originated public witnesses. Native submitter rechecks its live journal before use."""
    digest=bindings.check(b)
    inbox=Path(inbox).absolute()
    require(inbox.is_file(), 'The fee worker has not started')
    private_inbox(inbox)
    def saved(role):
        with sqlite3.connect(inbox.as_uri()+'?mode=ro',uri=True) as db:
            row=db.execute('SELECT witness FROM reference_card_fee WHERE binding=? AND role=?',(digest,role)).fetchone()
        require(row and row[0] and 0<len(row[0])<=2*1024*1024,'No original fee witness')
        return decode_stage(json.loads(row[0]))
    return ReferenceCardFees(b,sc,till,saved,database,inbox=inbox,clock=clock)


def courier_command(args, stream, output, service):
    """Only expose pending unsigned fee details and acceptance status to a local pipe."""
    if args == ['pending']:
        json.dump(service.pending(),output,separators=(',',':'))
    elif args == ['accept']:
        raw=stream.read(2049)
        require(0<len(raw)<=2048,'Invalid fee reply length')
        service.accept(json.loads(raw))
        output.write('{"accepted":true}')
    else:
        raise ValueError('Choose pending or accept')
    output.write('\n')


def main():
    import pwd
    import sys
    from types import SimpleNamespace
    from chia_rs import G1Element
    from chia_rs.sized_bytes import bytes32
    from ..faucet import AGG_SIG_ME_DATA
    from .fee_connection import scope_for
    uid=pwd.getpwnam('solslot-field-fee').pw_uid
    require(uid!=0 and os.geteuid()==uid,'Only the existing fee-worker account can use this interface')
    b=bindings.load_binding()
    sc=scope_for(b, SimpleNamespace(funding_coins=profile.coins))
    require(b['schema']==profile.SCHEMA and time.time()<sc.recovery_end,'No current Reference Wallet order')
    key=SimpleNamespace(wallet_pk=G1Element.from_bytes(bytes.fromhex(profile.SIGNING_KEY)))
    till=SimpleNamespace(network='testnet11',key=key,address_hex=profile.PUZZLE,
                         address_puzzle_hash=bytes32.from_hexstr(profile.PUZZLE),
                         agg_sig_me_data=AGG_SIG_ME_DATA['testnet11'])
    db=Path('/var/lib/solslot-field-card-r1/single/fee/fee-bindings.sqlite3')
    require(db.is_file() and not db.is_symlink() and db.stat().st_uid==uid,'Original fee journal unavailable')
    service=operator_courier(b,sc,till,db,inbox=profile.INBOX)
    courier_command(sys.argv[1:],sys.stdin.buffer,sys.stdout,service)


if __name__ == '__main__':
    main()
