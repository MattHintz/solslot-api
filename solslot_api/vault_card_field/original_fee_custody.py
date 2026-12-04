"""The card operation for the original enrolled treasury signer and its two private callers.

Only the original guest unit can open its original private wallet. The TLS relay,
coordinator, worker and local split owner receive no custody material.
"""
from __future__ import annotations
import contextlib,hmac,os,pwd,secrets,socket,stat,struct,threading,time
from pathlib import Path
from types import SimpleNamespace
from chia_rs import CoinSpend,G2Element
from . import fee_connection as conn,on_demand_binding as binding,on_demand_funding as grants,returned_card_split as rules
from .split_job import public_json,public_observe
from .private_fee_policy import canonical
from .treasury_credential import UNIT_SPLIT,UNIT_FEES
GUEST_UNIT='solslot-eastmoreland-governance-fee.service'
RELAY_UNIT='solslot-card-fee-private-relay.service'
FEE_UNIT='solslot-field-card-fees.service'
SPLIT_UNIT='solslot-card-split-sign.service'
GUEST_SOCK=Path('/run/solslot-eastmoreland-signing/card-only.sock')
SPLIT_SOCK=Path('/run/solslot-field-card-r1/fee-verifier/split-signature.sock')
CREDENTIAL=Path('/run/credentials')/GUEST_UNIT/'governance-fee'
def peer_end():
    # The company sets this from the already-enrolled certificate. The native order has no calendar selector.
    lease=public_json('custody-enrollment.json')
    end=lease.get('connectionExpiresAt')
    require(type(end) is int and lease.get('connectionAction')=='AE-SOLSLOT-TESTNET-CARD-FEE-CONNECTION-20261203-R1','No enrolled peer cutoff')
    return end

def require(x,m):
    if not x:raise ValueError(m)
def principal(unit,user):
    require(os.geteuid()==pwd.getpwnam(user).pw_uid and '0::/system.slice/'+unit in Path('/proc/self/cgroup').read_text().splitlines(),'Process is not the enrolled owner')
def peer(sock,unit,user):
    pid,uid,_=struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    require(uid==pwd.getpwnam(user).pw_uid and '0::/system.slice/'+unit in Path('/proc',str(pid),'cgroup').read_text().splitlines(),'Different enrolled peer')
def public_inputs():
    return public_json('installation.json'),public_json('grant.json'),public_json('unsigned.json'),public_json('custody-control.json')
def current(unit,*,inputs=public_inputs,observe=public_observe,load=binding.load_binding,clock=time.time):
    p,g,u,c=inputs()
    return grants.qualify(unit,profile=p,grant=g,unsigned=u,control=c,observe=observe,clock=clock,load=load)
def split_request(g):
    return dict(release=g['release'],coin=g['source'],fee=g['fee'],conditionsHash=g['conditionsHash'])
class GuestSplit:
    """The sender chooses no input, output, fee, or conditions. Rebuild all from the guest's protected enrollment."""
    def __init__(self,inputs,observe,load,public_till,sign,*,clock=time.time):
        self.inputs,self.observe,self.load,self.till,self.sign,self.clock=inputs,observe,load,public_till,sign,clock
    def respond(self,doc,challenge):
        require(set(doc)=={'schema','kind','binding','challenge','at','request'} and doc['schema']==conn.ATTEST and doc['kind']=='single-split' and hmac.compare_digest(doc['challenge'],challenge) and type(doc['at']) is int and 0<=self.clock()-doc['at']<=12,'Expired or unrelated split request')
        b=self.load();require(doc['binding']==binding.check(b),'Different native binding')
        p,g,u,c=self.inputs()
        grants.qualify(UNIT_SPLIT,profile=p,grant=g,unsigned=u,control=c,observe=self.observe,load=self.load,clock=self.clock)
        req=split_request(g);require(doc['request']==req,'Not the exact enrolled source and fee')
        cs=CoinSpend.from_json_dict(u)
        a=rules.ReturnedCardTreasurySplit(grant=g,trusted_grant_sha256=p['grantSHA256'],source=cs.coin,key=self.till,observe=self.observe,journal=':memory:',clock=self.clock)
        cov=a.prepare(req)
        return {'signature':self.sign(cs.coin,cov).hex()}
class CoordinatingSplit:
    def __init__(self,peer_client,*,inputs=public_inputs,observe=public_observe,load=binding.load_binding,clock=time.time):
        self.peer,self.inputs,self.observe,self.load,self.clock=peer_client,inputs,observe,load,clock
    def sign(self,req):
        def make(challenge):
            p,g,u,c=self.inputs();b=self.load()
            grants.qualify(UNIT_SPLIT,profile=p,grant=g,unsigned=u,control=c,observe=self.observe,load=self.load,clock=self.clock)
            require(req==split_request(g),'Rejected non-enrolled split')
            return dict(schema=conn.ATTEST,kind='single-split',request=req,binding=binding.check(b),at=int(self.clock()),challenge=challenge)
        result=self.peer.call(make)
        require(set(result)=={'signature'} and len(bytes.fromhex(result['signature']))==96,'Private signing declined')
        return result
def split_call(req):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(6);sock.connect(str(SPLIT_SOCK));peer(sock,FEE_UNIT,'solslot-field-fee');conn.send_packet(sock,req);return conn.receive(sock)
def sign_split_owned(journal,*,public_till,request=split_call,clock=time.time):
    principal(SPLIT_UNIT,'solslot-card-split');p,g,u,_=public_inputs()
    class SplitTill:
        key=public_till.key;network='testnet11';address_puzzle_hash=public_till.address_puzzle_hash
        def _delegated_signature(self,coin,conditions):
            req=split_request(g)
            require('0x'+coin.name().hex()==req['coin'] and conditions.get_tree_hash().hex()==req['conditionsHash'],'Different split')
            sig=request(req);require(set(sig)=={'signature'},'Private custody declined')
            return bytes.fromhex(sig['signature'])
    return grants.sign_once(profile=p,grant=g,unsigned=u,control_reader=lambda:public_json('custody-control.json'),observe=public_observe,journal=journal,original_signer=SplitTill,clock=clock)
def connection_dir(path):
    m=path.parent.lstat()
    require(stat.S_ISDIR(m.st_mode) and m.st_uid==os.geteuid() and not m.st_mode&0o022,'Different enrolled financial socket directory')
def owner_card_signature(owner_wallet,b,public_till,coin,conditions,*,clock=time.time):
    """Use the public wallet signer, retaining its own purpose and reservation policy."""
    from chia_rs import Coin,AugSchemeMPL
    from chia.types.blockchain_format.program import Program
    binding.check(b)
    now=clock()
    require(b['scope']['validFrom']<=now<b['recoveryExpiresAt'] and b['fundingSource']==rules.SOURCE,'Different or expired custody lease')
    source=bytes.fromhex(rules.SOURCE[2:])
    require(coin.puzzle_hash==public_till.address_puzzle_hash and '0x'+bytes(coin.puzzle_hash).hex()==rules.PUZZLE,'Outside custody puzzle')
    permitted={source,*(bytes(Coin(source,coin.puzzle_hash,n).name()) for n in rules.CHILDREN)}
    require(bytes(coin.name()) in permitted,'Outside the single input and six original card outputs')
    if bytes(coin.name())==source:
        require(now<b['scope']['paymentExpiresAt'],'Original source window closed')
    # The caller has just reconstructed and qualified the native card operation.
    # The custody owner retains its independent purpose and reservation checks.
    wallet=owner_wallet()
    require(wallet.network=='testnet11' and wallet.address_puzzle_hash==public_till.address_puzzle_hash and wallet.key.wallet_pk==public_till.key.wallet_pk,'Different custody owner wallet')
    sig=wallet.sign_delegated_spend(coin,conditions)
    msg=bytes(Program.to((1,conditions)).get_tree_hash())+bytes(coin.name())+public_till.agg_sig_me_data
    require(AugSchemeMPL.verify(public_till.key.wallet_pk,msg,G2Element.from_bytes(sig)),'Different owner signature')
    return bytes(sig)

def original_guest():
    raise ValueError('This entry requires registration by the actual custody owner; no automatic key lookup')

def serve_card_from_owner(owner_wallet):
    """Serve only inside the original custodian, using its enrolled signer's handle."""
    from . import authorization as terms
    from ..faucet import AGG_SIG_ME_DATA,_puzzle_for_pk_threadsafe
    from chia_rs import G1Element
    principal(GUEST_UNIT,'solslot-govfee');b=binding.load_binding();limit=min(b['recoveryExpiresAt'],peer_end())
    require(time.time()<limit,'Access closed')
    # Read the published standard public key from the same original unsigned Chia puzzle via protected service settings.
    from ..config import get_settings
    pk=G1Element.from_bytes(bytes.fromhex(get_settings().vault_card_field_fee_public_key.removeprefix('0x')))
    puzzle=_puzzle_for_pk_threadsafe(pk)
    pub=SimpleNamespace(network='testnet11',address_puzzle_hash=puzzle.get_tree_hash(),key=SimpleNamespace(wallet_pk=pk,puzzle=puzzle),agg_sig_me_data=AGG_SIG_ME_DATA['testnet11'])
    require('0x'+pub.address_puzzle_hash.hex()==rules.PUZZLE,'Unregistered treasury public key')
    def sign(coin,conditions):
        require(time.time()<limit,'Fee connection access expired')
        return owner_card_signature(owner_wallet,b,pub,coin,conditions)
    fees=conn.GuestFees(binding.load_binding,lambda b:conn.scope_for(b,terms),pub,sign,lambda b:current(UNIT_FEES))
    split=GuestSplit(public_inputs,public_observe,binding.load_binding,pub,sign)
    connection_dir(GUEST_SOCK)
    from signer_acl import allow_api  # Already installed original guest ACL implementation.
    with socket.socket(socket.AF_UNIX) as l:
        l.bind(str(GUEST_SOCK));allow_api(GUEST_SOCK,directory=False);allow_api(GUEST_SOCK.parent,directory=True);l.listen(4);l.settimeout(2)
        try:
            while time.time()<limit:
                try:s,_=l.accept()
                except TimeoutError:continue
                with s:
                    s.settimeout(6)
                    try:
                        peer(s,RELAY_UNIT,'solslot-api')
                        nonce=secrets.token_hex(32);conn.send_packet(s,{'challenge':nonce});doc=conn.receive(s)
                        who=split if doc.get('kind')=='single-split' else fees
                        result=who.respond(doc,nonce)
                        conn.send_packet(s,result)
                    except (OSError,ValueError,TypeError,RuntimeError,KeyError,LookupError):
                        with contextlib.suppress(OSError):conn.send_packet(s,{'error':'Denied'})
        finally:GUEST_SOCK.unlink(missing_ok=True)
def pass_original(tls):
    """Call only from the source-IP checked, pinned mutual-TLS relay. No wallet and no generic socket operation."""
    principal(RELAY_UNIT,'solslot-api')
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(6);s.connect(str(GUEST_SOCK));peer(s,GUEST_UNIT,'solslot-govfee')
        hello=conn.receive(s);require(set(hello)=={'challenge'},'Custodian unavailable')
        conn.send_packet(tls,hello);q=conn.receive(tls)
        if q.get('kind') not in ('single-split','native-fee'):raise ValueError('Unsupported fee operation')
        conn.send_packet(s,q);r=conn.receive(s)
        require(set(r)=={'signature'} and len(bytes.fromhex(r['signature']))==96,'Original signer denied')
        conn.send_packet(tls,r)
def allow_split_peer(path,directory):
    import ctypes,ctypes.util
    lib=ctypes.CDLL(ctypes.util.find_library('acl') or 'libacl.so.1',use_errno=True)
    lib.acl_from_text.argtypes=[ctypes.c_char_p];lib.acl_from_text.restype=ctypes.c_void_p
    lib.acl_set_file.argtypes=[ctypes.c_char_p,ctypes.c_int,ctypes.c_void_p];lib.acl_free.argtypes=[ctypes.c_void_p]
    acc='--x' if directory else 'rw-';own='rwx' if directory else 'rw-';uid=pwd.getpwnam('solslot-card-split').pw_uid
    acl=lib.acl_from_text(f'u::{own},u:{uid}:{acc},g::---,m::{acc},o::---'.encode())
    if not acl:raise OSError(ctypes.get_errno(),'Private split ACL invalid')
    try:
        if lib.acl_set_file(os.fsencode(path),0x8000,acl)!=0:raise OSError(ctypes.get_errno(),'Cannot enroll split caller')
    finally:lib.acl_free(acl)
def split_verifier(stop,peer_client):
    principal(FEE_UNIT,'solslot-field-fee');connection_dir(SPLIT_SOCK);r=CoordinatingSplit(peer_client)
    with socket.socket(socket.AF_UNIX) as l:
        l.bind(str(SPLIT_SOCK));allow_split_peer(SPLIT_SOCK,False);allow_split_peer(SPLIT_SOCK.parent,True);l.listen(2);l.settimeout(1)
        try:
            while not stop.is_set():
                try:s,_=l.accept()
                except TimeoutError:continue
                with s:
                    s.settimeout(5)
                    try:peer(s,SPLIT_UNIT,'solslot-card-split');conn.send_packet(s,r.sign(conn.receive(s)))
                    except (OSError,TypeError,ValueError,KeyError,RuntimeError):
                        with contextlib.suppress(OSError):conn.send_packet(s,{'error':'Denied'})
        finally:SPLIT_SOCK.unlink(missing_ok=True)
def coordinator():
    principal(FEE_UNIT,'solslot-field-fee');stop=threading.Event();p=conn.OriginalPeerClient(os.environ['CREDENTIALS_DIRECTORY'])
    th=threading.Thread(target=split_verifier,args=(stop,p),daemon=True);th.start()
    try:conn.serve_fees()
    finally:stop.set();th.join(timeout=7)
