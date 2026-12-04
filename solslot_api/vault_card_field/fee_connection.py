"""Single-order fee verification on the coordinator and again inside original custody.

No public API, generic message signing or secret retrieval. A fee witness originates
in the original JournalView service. The peer receives unsigned native puzzle data.
"""
from __future__ import annotations
from dataclasses import asdict
import hashlib,hmac,json,os,pwd,socket,sqlite3,ssl,struct,time
from pathlib import Path
from types import SimpleNamespace
from chia_rs import AugSchemeMPL,G2Element,SpendBundle
from chia.types.blockchain_format.program import Program
from . import on_demand_binding as binding
from .private_fee_policy import FeePolicy,FeeScope,NativeStage,SignerSocket,canonical
SERVER='10.84.0.5';CLIENT='10.84.0.4';PORT=19443
ATTEST='solslot.native-card-fee.v1'
MAX=2*1024*1024
def require(condition,message):
    if not condition:raise ValueError(message)
def scope_for(b,terms):
    binding.check(b);s=b['scope']
    return FeeScope('testnet11',b['purchaseId'],b['releaseId'],b['batchHash'],s['vaultLauncherId'],terms.funding_coins(),tuple(b['originalCoinIds']),tuple(b['reservedCoinIds']),s['maximumFeePerStageMojos'],s['maximumTotalFeeMojos'],s['validFrom'],s['paymentExpiresAt']-1950,s['paymentExpiresAt'],s['expiresAt'],b['recoveryExpiresAt'])
def encode_stage(stage):
    d=asdict(stage)
    for k in ('receipt_hash','receipt_puzzle','receipt_program'):
        if d[k] is not None:d[k]=d[k].hex()
    if d['protocol'] is not None:
        native=SpendBundle.from_json_dict(d['protocol'])
        d['protocol']=SpendBundle(native.coin_spends,G2Element()).to_json_dict()
    return d
def decode_stage(d):
    require(isinstance(d,dict) and set(d)==set(NativeStage.__dataclass_fields__),'Malformed stage')
    d=dict(d)
    for k in ('receipt_hash','receipt_puzzle','receipt_program'):
        if d[k] is not None:
            require(type(d[k]) is str and (0<len(d[k])<=262144 if k=='receipt_program' else len(d[k])==64),'Malformed receipt');d[k]=bytes.fromhex(d[k])
    if d['protocol'] is not None:require(SpendBundle.from_json_dict(d['protocol']).aggregated_signature==G2Element(),'Signed protocol material is disallowed')
    require(type(d['buyer_window_live']) is bool and (d['paid_at'] is None or type(d['paid_at']) is int),'Malformed stage timing')
    return NativeStage(**d)
def check_receipt_puzzle(b,scope,stage):
    from solslot_puzzles.stripe_settlement_v1_driver import purchase_batch_settlement_receipt_v1_mod_hash
    from solslot_puzzles.payment_artifacts_v2 import PaymentRail
    require(stage.receipt_program is not None and 0<len(stage.receipt_program)<=131072,'Missing original public receipt puzzle')
    puzzle=Program.from_bytes(stage.receipt_program);mod,args=puzzle.uncurry();parts=list(args.as_iter())
    require(bytes(puzzle.get_tree_hash())==stage.receipt_puzzle and mod.get_tree_hash()==purchase_batch_settlement_receipt_v1_mod_hash() and len(parts)==21,'Different native receipt module or puzzle')
    hx=lambda arg:'0x'+arg.as_atom().hex()
    require(hx(parts[0])==scope.batch and hx(parts[1])==scope.purchase and parts[2].as_atom()==stage.receipt_hash and parts[5].as_int()==int(PaymentRail.STRIPE) and parts[6].as_int()==2 and hx(parts[7])==scope.vault and parts[15].as_int()==stage.paid_at,'Receipt is for a different native purchase or time')
    rows=[list(item.as_iter()) for item in parts[18].as_iter()]
    require(len(rows)==2 and all(len(row)==4 for row in rows) and [hx(row[2]) for row in rows]==b['scope']['deedLauncherIds'] and all(hx(row[3])==b['scope']['collectionId'] for row in rows),'Receipt does not bind both original deeds')
def journal_init(path):
    with sqlite3.connect(path) as db:db.execute('CREATE TABLE IF NOT EXISTS signed_shape (coin TEXT PRIMARY KEY, scope TEXT NOT NULL, role TEXT NOT NULL, commitment TEXT NOT NULL)')
def journal_bind(path,coin,release,role,commitment):
    with sqlite3.connect(path,isolation_level=None) as db:
        db.execute('BEGIN IMMEDIATE')
        k=coin.name().hex();row=db.execute('SELECT scope,role,commitment FROM signed_shape WHERE coin=?',(k,)).fetchone()
        shape=(release,role,commitment)
        require(row is None or row==shape,'Different operation or fee already retained')
        if row is None:db.execute('INSERT INTO signed_shape VALUES(?,?,?,?)',(k,*shape))
        db.commit()
def commitment(coin,conditions,native):
    return 'field:'+hashlib.sha256(canonical([coin.name().hex(),conditions.get_tree_hash().hex(),native])).hexdigest()
def send_packet(conn,record):
    raw=canonical(record);require(0<len(raw)<=MAX,'Request too large');conn.sendall(struct.pack('!I',len(raw))+raw)
def receive(conn):
    def read(n):
        data=bytearray()
        while len(data)<n:
            part=conn.recv(n-len(data))
            if not part:raise ValueError('Truncated connection')
            data.extend(part)
        return bytes(data)
    n=struct.unpack('!I',read(4))[0];require(0<n<=MAX,'Request too large')
    raw=read(n);d=json.loads(raw);require(canonical(d)==raw,'Malformed packet');return d
def transport_context(role,credential_dir):
    require(role in ('client','server'),'Unrecognized endpoint')
    peer='server' if role=='client' else 'client';cred=Path(credential_dir)
    require(cred.is_absolute(),'Missing enclosed credentials')
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT if role=='client' else ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    if role=='client':ctx.check_hostname=True
    ctx.verify_mode=ssl.CERT_REQUIRED;ctx.verify_flags|=ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.load_verify_locations(cafile=str(cred/'peer.crt'));ctx.load_cert_chain(str(cred/(role+'.crt')),str(cred/(role+'.key')))
    pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert((cred/'peer.crt').read_text())).digest()
    return ctx,pin
def checked_peer(sock,pin):
    require(hmac.compare_digest(hashlib.sha256(sock.getpeercert(binary_form=True)).digest(),pin),'Unexpected enrolled peer')
class OriginalPeerClient:
    def __init__(self,credential_dir):self.context,self.pin=transport_context('client',credential_dir)
    def call(self,make_request):
        with socket.create_connection((SERVER,PORT),timeout=6,source_address=(CLIENT,0)) as raw:
            with self.context.wrap_socket(raw,server_hostname='server-fee-card.solslot.test') as s:
                checked_peer(s,self.pin);hello=receive(s)
                require(set(hello)=={'challenge'} and type(hello['challenge']) is str and len(bytes.fromhex(hello['challenge']))==32,'Invalid guest')
                send_packet(s,make_request(hello['challenge']));return receive(s)
class CoordinatingFees:
    """The credential-free fee service is the sole authenticated source of journal observations."""
    def __init__(self,b,scope,public_till,journal,database,peer,*,clock=time.time):
        self.b,self.sc,self.till,self.journal,self.db,self.peer,self.clock=b,scope,public_till,journal,database,peer,clock;journal_init(database)
    def sign(self,req):
        def make(nonce):
            stage=self.journal(req['role']);wire=encode_stage(stage)
            coin,conditions,identity=FeePolicy(self.sc,self.till,lambda _:decode_stage(wire),clock=self.clock).prepare(req)
            c=commitment(coin,conditions,identity);journal_bind(self.db,coin,self.sc.release,req['role'],c)
            return dict(schema=ATTEST,kind='native-fee',binding=binding.check(self.b),challenge=nonce,at=int(self.clock()),request=req,stage=wire,commitment=c)
        reply=self.peer.call(make);require(set(reply)=={'signature'} and len(bytes.fromhex(reply['signature']))==96,'Custodian unavailable');return reply['signature']
class GuestFees:
    """Bound to the guest's separately installed public native binding and its genuine owner signs last."""
    def __init__(self,load_b,scope_for_binding,public_till,original_sign,qualify,*,clock=time.time):
        self.load_b,self.scope_for_binding,self.till,self.original_sign,self.qualify,self.clock=load_b,scope_for_binding,public_till,original_sign,qualify,clock
    def respond(self,packet,challenge):
        require(set(packet)=={'schema','kind','binding','challenge','at','request','stage','commitment'} and packet['schema']==ATTEST and packet['kind']=='native-fee','Wrong operation')
        require(type(packet['at']) is int and 0<=self.clock()-packet['at']<=12 and hmac.compare_digest(packet['challenge'],challenge),'Stale verifier or wrong challenge')
        b=self.load_b();require(binding.check(b)==packet['binding'],'Different original native binding')
        self.qualify(b);sc=self.scope_for_binding(b)
        stage=decode_stage(packet['stage'])
        if packet['request'].get('role')=='receipt_parent':check_receipt_puzzle(b,sc,stage)
        elif stage.receipt_program is not None:raise ValueError('Unexpected receipt material')
        coin,conditions,identity=FeePolicy(sc,self.till,lambda _:stage,clock=self.clock).prepare(packet['request'])
        require(hmac.compare_digest(packet['commitment'],commitment(coin,conditions,identity)),'Different original fee commitment')
        self.qualify(b);sig=self.original_sign(coin,conditions)
        msg=bytes(Program.to((1,conditions)).get_tree_hash())+bytes(coin.name())+self.till.agg_sig_me_data
        require(AugSchemeMPL.verify(self.till.key.wallet_pk,msg,G2Element.from_bytes(sig)),'Different enrolled wallet')
        return dict(signature=sig.hex())

def installed_fees():
    from . import authorization as terms
    from .journal_read import JournalView
    from .remote_wallet import FieldFeeWallet
    from .services import installed_profile
    from ..config import get_settings
    require(os.getenv('SOLSLOT_ONE_NATIVE_CARD')=='1' and not os.getenv('SOLSLOT_FIELD_FEE_MASTER_FILE') and os.geteuid()==pwd.getpwnam('solslot-field-fee').pw_uid,'Enrolled fee-verifier only')
    conf=installed_profile();s=get_settings();b=binding.load_binding();sc=scope_for(b,terms);key=terms.read_private(s.vault_card_field_client_key_file,32)
    require(s.network=='testnet11' and s.stripe_mode=='test' and (conf['purchaseId'],conf['release'],conf['batchHash'],conf['workerUid'])==(sc.purchase,sc.release,sc.batch,pwd.getpwnam('solslot-field-worker').pw_uid) and not s.vault_card_fee_seed_file,'Unrelated application profile')
    require(Path(conf['feeBindingDatabase']).name=='fee-bindings.sqlite3' and Path(conf['feeBindingDatabase']).parent.name=='fee','Unexpected fee journal')
    from . import reference_card_profile as ref
    expected_puzzle=ref.PUZZLE if b['schema']==ref.SCHEMA else terms.TREASURY
    pub=FieldFeeWallet('testnet11',bytes.fromhex(s.vault_card_field_fee_public_key.removeprefix('0x')),s.vault_card_field_fee_socket,key,roles=sc.coins,purchase=sc.purchase,release=sc.release,expected_puzzle=expected_puzzle)
    def buyer_live():
        end=terms.buyer_deadline(s,sc.purchase)
        return type(end) is int and sc.intake_from<=end-900<=sc.intake_end-900 and end-900<=time.time()<end
    j=JournalView(purchases=s.payment_purchase_db_path,deliveries=s.stripe_delivery_db_path,funding=conf['fundingDatabase'],settings=s,till=pub,scope=sc,buyer_live=buyer_live)
    if b['schema']==ref.SCHEMA:
        from .reference_fee_exchange import ReferenceCardFees
        auth=ReferenceCardFees(b,sc,pub,j.resolve,conf['feeBindingDatabase'],inbox=ref.INBOX,wait=40)
    else:
        p=OriginalPeerClient(os.environ['CREDENTIALS_DIRECTORY'])
        auth=CoordinatingFees(b,sc,pub,j.resolve,conf['feeBindingDatabase'],p)
    return s,sc,auth,key,conf

def serve_fees():
    s,sc,auth,key,conf=installed_fees()
    with SignerSocket(s.vault_card_field_fee_socket,auth,key,conf['workerUid'],conf['socketGroup']) as server:
        server.timeout=1
        while time.time()<sc.recovery_end:server.handle_request()
