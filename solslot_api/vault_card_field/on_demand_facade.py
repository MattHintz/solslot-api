"""One enrolled original field facade for a real, uniquely bound Testnet card. This service has no funding, signing or Stripe key."""
from __future__ import annotations
import asyncio,grp,hashlib,http.client,json,os,pwd,re,socket,sqlite3,stat,struct,time
from contextlib import closing
from pathlib import Path
import httpx
from starlette.responses import JSONResponse
from uvicorn.protocols.http.h11_impl import H11Protocol
from solslot_api.vault_card_field import on_demand_binding as binding, on_demand_route as standard, original_service_sockets as sockets
from solslot_api.vault_card_field.intake_window import IntakeWindow
from solslot_api.vault_card_field.isolated_checkout import CardRoute,create_facade
from solslot_api import credential_auth as auth
from solslot_api.credential_auth import VAULT_SESSION_COOKIE as COOKIE

OWNER='solslot-field-facade';UNIT='solslot-field-card-facade.service';CUSTOMER='solslot-api';WORKER='solslot-field-worker'
RUN=Path('/run/solslot-field-card-r1')
LISTENER=RUN/'facade/facade.sock';SESSION=RUN/'original-session/original-session.sock';INTERNAL=RUN/'worker/worker.sock'
DB=Path('/var/lib/solslot-field-card-r1/single/intake/intake.sqlite3')
INTAKE_SCHEMA='2fdd3407741d5fb17a4f60c6f76b9a37365b3949c6670dd74078387c54b15f92'
POLICY='9689fa86bb29cca8ae9211a2ad2528e6f3a20fd96a223a946169dc0a1acbf28c'
PRIVATE={'Cache-Control':'private, no-store'}
def require(x):
 if not x:raise ValueError('The selected original field service is unavailable')
def roots(p):
 for t in (p,*p.parents):
  m=t.lstat();require(stat.S_ISDIR(m.st_mode) and m.st_uid==0 and not m.st_mode&0o022)
def private_file(p,uid):
 m=p.lstat();require(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and m.st_uid==uid and not m.st_mode&0o077)
def realunit():
 uid=os.geteuid();require(uid!=0 and uid==pwd.getpwnam(OWNER).pw_uid and any(UNIT in l.split(':',2)[-1].split('/') for l in Path('/proc/self/cgroup').read_text().splitlines()));return uid
def original_window(b,clock=time.time):
 binding.check(b);s=b['scope'];uid=realunit();p=DB;d=p.parent;roots(d.parent);m=d.lstat()
 require(stat.S_ISDIR(m.st_mode) and m.st_uid==uid and not m.st_mode&0o077)
 sides=[]
 for suffix in ('-wal','-shm','-journal'):
  v=p.with_name(p.name+suffix)
  if v.exists() or v.is_symlink():private_file(v,uid);sides.append(v)
 def examine():
  with closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True)) as db:
   require(db.execute('PRAGMA quick_check').fetchall()==[('ok',)])
   shape=db.execute('SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type,name').fetchall()
   require(binding.sha(binding.canonical(shape))==INTAKE_SCHEMA)
   foreign=db.execute('SELECT count(*) FROM buyer_window WHERE purchase<>?',(b['purchaseId'],)).fetchone()[0]
   require(foreign==0)
 if p.exists() or p.is_symlink():
  private_file(p,uid)
  if p.stat().st_size:examine()
  else:require(not sides)
 else:
  require(not sides);os.close(os.open(p,os.O_RDWR|os.O_EXCL|os.O_CREAT|os.O_NOFOLLOW,0o600))
 cutoff=s['paymentExpiresAt']-1950
 window=IntakeWindow(str(p),b['purchaseId'],s['validFrom'],cutoff-900,cutoff)
 private_file(p,uid);examine();window.deadline()
 return window

def paths(b):
 s=b['scope'];return (f"/customer/field-card/{b['releaseId']}/{s['vaultLauncherId']}/card/{s['collectionId']}",
  f"/customer/purchases/{s['vaultLauncherId']}/card/{s['collectionId']}",'/customer/session/'+s['vaultLauncherId'])
def peer(sock):return struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]
class LocalHTTP(http.client.HTTPConnection):
 def connect(self):raise OSError('No TCP transport for original credentials')
class OriginalTransport(httpx.AsyncBaseTransport):
 def __init__(self,b,kind,load,ready,clock=time.time,*,settings=None,intake=None):
  require(kind in ('session','worker'));self.b=b;self.pin=binding.check(b);self.kind=kind;self.load=load;self.ready=ready;self.clock=clock;self.settings=settings;self.intake=intake
 def call(self,r):
  b=self.b;s=b['scope'];_,canonical,original=paths(b);session=self.kind=='session'
  path=r.url.raw_path;expectedUid=pwd.getpwnam(CUSTOMER if session else WORKER).pw_uid
  address=SESSION if session else INTERNAL
  require(r.url.scheme=='https' and r.url.port is None and r.url.host==('original.invalid' if session else 'field.invalid'))
  body=None;hs={'Accept':'application/json','Accept-Encoding':'identity','Connection':'close'}
  if session:
   require(r.method=='GET' and path==original.encode() and not r.content)
   v=r.headers.get_list('cookie');require(len(v)==1 and len(v[0])<=8192 and re.fullmatch(re.escape(COOKIE)+r'=[^;\s,]+',v[0]));hs['Cookie']=v[0]
  else:
   v=r.headers.get_list('authorization');require(len(v)==1 and len(v[0])<=8192 and re.fullmatch(r'Bearer [^\s,]+',v[0]));hs['Authorization']=v[0]
   if r.method=='GET':
    require(path in (canonical.encode(),(canonical+'?purchase='+b['purchaseId']).encode()) and not r.content)
   else:
    require(r.method=='POST' and path==(canonical+'/checkout').encode() and r.headers.get_list('origin')==['https://solslot.com'])
    body=r.content;require(len(body)<=512);click=json.loads(body)
    require(type(click)==dict and set(click)=={'purchaseId','batchHash','intent'} and (click['purchaseId'],click['batchHash'])==(b['purchaseId'],b['batchHash']) and click['intent'] in ('prepare','checkout'))
    hs.update({'Origin':'https://solslot.com','Content-Type':'application/json'})
  require(sockets.verify_peer_path(address,CUSTOMER if session else WORKER,OWNER)==expectedUid)
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
   sock.settimeout(95);sock.connect(str(address));require(peer(sock)==expectedUid)
   # Verify current binding and funding again directly before credentials or a buyer operation reach a genuine peer.
   require(binding.check(self.load())==self.pin)
   if r.method=='POST':require(self.ready(b,self.clock()) and s['validFrom']<=self.clock()<s['paymentExpiresAt'])
   if not session:
    # The corrected original facade minted this token from a genuine, fresh original owner proof.
    # Add only the enrolled purchase binding and the original start deadline after checking the actual peer.
    secret=self.settings.vault_session_jwt_secret;token=hs['Authorization'].removeprefix('Bearer ')
    try:
     claims=auth.pyjwt.decode(token,secret,algorithms=['HS256'],audience=auth.VAULT_SESSION_AUDIENCE,issuer=auth.VAULT_SESSION_ISSUER,
      options={'require':['exp','iat','sub','aud','iss']})
    except auth.pyjwt.PyJWTError:raise ValueError('Invalid original field token') from None
    require(claims['sub']==b['ownerPublicKey'] and claims.get('scope')=='vault' and claims.get('authType')=='chia_bls' and claims.get('network')=='testnet11' and claims.get('protocolVersion')=='solslot-v2' and claims.get('generationId')==s['generationId'] and claims.get('vaultLauncherId')==s['vaultLauncherId'] and type(claims['exp']) is int and 0<claims['exp']-self.clock()<=106)
    claims.update(fieldRelease=b['releaseId'],fieldPurchase=b['purchaseId'],fieldBatch=b['batchHash'])
    deadline=self.intake.deadline()
    if deadline is not None:
     require(type(deadline) is int and s['validFrom']+900<=deadline<=s['paymentExpiresAt']-1950)
     claims['fieldBuyerDeadline']=deadline;hs['x-solslot-field-window-end']=str(deadline)
    elif r.method=='POST':raise ValueError('No enrolled buyer clock')
    hs['Authorization']='Bearer '+auth.pyjwt.encode(claims,secret,algorithm='HS256')
   conn=LocalHTTP('solslot.com',timeout=95);conn.sock=sock
   try:
    conn.request(r.method,path.decode('ascii'),body=body,headers=hs);rsp=conn.getresponse();raw=rsp.read(131073)
    require(len(raw)<=131072 and rsp.status in (200,400,401,403,404,409,413,422,429,503) and rsp.getheader('Content-Encoding','identity')=='identity')
    if rsp.status==200:require(rsp.getheader('Content-Type','').split(';')[0].strip()=='application/json')
    return httpx.Response(rsp.status,content=raw,headers={'Content-Type':'application/json',**PRIVATE})
   finally:conn.close()
 async def handle_async_request(self,r):
  try:return await asyncio.to_thread(self.call,r)
  except (OSError,ValueError,KeyError,TypeError,http.client.HTTPException):return httpx.Response(503,json={'detail':'Original service unavailable.'},headers=PRIVATE)

def build(b,settings,*,load=binding.load_binding,ready=standard.current_ready,intake,clock=time.time,session=None,worker=None,callback_forward=None):
 pin=binding.check(b);s=b['scope'];external,_,_=paths(b);require(getattr(settings,'generation_customer_public_origin','')=='https://solslot.com')
 route=CardRoute(b['releaseId'],b['purchaseId'],b['batchHash'],s['vaultLauncherId'],b['vaultCoinId'],s['collectionId'],s['generationId'],b['ownerPublicKey'],'https://solslot.com',s['paymentExpiresAt']-1950)
 def current():
  try:return binding.check(load())==pin
  except (KeyError,ValueError,TypeError,OSError):return False
 def opening():return current() and s['validFrom']<=clock()<s['paymentExpiresAt'] and ready(b,clock())
 form=create_facade(route,settings,original_session_transport=session or OriginalTransport(b,'session',load,ready,clock),
                    card_transport=worker or OriginalTransport(b,'worker',load,ready,clock,settings=settings,intake=intake),opening=opening,clock=clock,intake=intake)
 async def app(scope,receive,send):
  async def reject(code):return await JSONResponse({'detail':'Independent card is unavailable.'},status_code=code,headers=PRIVATE)(scope,receive,send)
  if scope['type']!='http':return await form(scope,receive,send)
  if not current():return await reject(503)
  p=scope['path'];m=scope['method'];raw=scope.get('raw_path',b'');q=scope['query_string']
  if p==sockets.CALLBACK:
   # This exact existing provider destination has no customer login or buyer clock. Only the current enrolled worker may receive it.
   response=await sockets.callback_response(scope,receive,'worker',callback_forward)
   return await response(scope,receive,send)
  if (m,p,raw,q) not in (('GET',external,external.encode(),('purchase='+b['purchaseId']).encode()),('POST',external+'/checkout',(external+'/checkout').encode(),b'')):return await reject(404)
  headers=scope['headers'];cookies=[v for k,v in headers if k.lower()==b'cookie']
  if len(cookies)!=1 or len(cookies[0])>8192 or not re.fullmatch(re.escape(COOKIE.encode())+rb'=[^;\s,]+',cookies[0]):return await reject(401)
  if any(k.lower() in (b'authorization',b'proxy-authorization',b'x-forwarded-for') for k,v in headers):return await reject(400)
  if m=='POST':
   if not opening():return await reject(503)
   if [v for k,v in headers if k.lower()==b'origin']!=[b'https://solslot.com']:return await reject(403)
   data=bytearray()
   while True:
    msg=await receive()
    if msg['type']!='http.request':return await reject(400)
    data.extend(msg.get('body',b''))
    if len(data)>512:return await reject(413)
    if not msg.get('more_body'):break
   try:
    click=json.loads(data);require(type(click)==dict and set(click)=={'purchaseId','batchHash','intent'} and click['purchaseId']==b['purchaseId'] and click['batchHash']==b['batchHash'] and click['intent'] in ('prepare','checkout'))
    require(data==binding.canonical(click))
   except (KeyError,ValueError,TypeError):return await reject(409)
   replayed=False
   async def replay():
    nonlocal replayed
    if replayed:return {'type':'http.disconnect'}
    replayed=True;return {'type':'http.request','body':bytes(data),'more_body':False}
   return await form(scope,replay,send)
  return await form(scope,receive,send)
 return app

class CustomerAPIProtocol(H11Protocol):
 """Only the original API process may send HTTP to the enrolled facade listener."""
 def connection_made(self,transport):
  self.refused=True
  try:
   sock=transport.get_extra_info('socket')
   require(sock.family==socket.AF_UNIX and peer(sock)==pwd.getpwnam(CUSTOMER).pw_uid)
  except (AttributeError,KeyError,ValueError,OSError):
   transport.close();return
  self.refused=False;super().connection_made(transport)
 def data_received(self,data):
  if not self.refused:return super().data_received(data)
 def connection_lost(self,exc):
  if not self.refused:return super().connection_lost(exc)
def open_listener():
 uid=realunit();parent=LISTENER.parent;roots(parent.parent);m=parent.lstat();gid=grp.getgrnam(CUSTOMER).gr_gid
 require(stat.S_ISDIR(m.st_mode) and m.st_uid==uid and m.st_gid==gid and stat.S_IMODE(m.st_mode)==0o2750)
 if LISTENER.exists() or LISTENER.is_symlink():
  m=LISTENER.lstat();require(stat.S_ISSOCK(m.st_mode) and m.st_uid==uid and m.st_nlink==1 and m.st_gid==gid)
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as prior:
   prior.settimeout(1)
   try:prior.connect(str(LISTENER))
   except ConnectionRefusedError:LISTENER.unlink()
   else:raise ValueError('Previous original field facade remains active')
 sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
 try:
  sock.bind(str(LISTENER));LISTENER.chmod(0o660);m=LISTENER.lstat();require(m.st_uid==uid and m.st_gid==gid);sock.listen(12)
  return sock,(m.st_dev,m.st_ino)
 except BaseException:sock.close();raise
def main():
 import uvicorn
 import solslot_api.vault_card_field.isolated_checkout as original
 from types import SimpleNamespace
 from field_owner_publisher import attach
 realunit();require(hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest()==POLICY)
 b=binding.load_binding();window=original_window(b)
 credential=Path('/run/credentials')/UNIT/'field-session-binding'
 meta=credential.lstat();require(stat.S_ISREG(meta.st_mode) and not meta.st_mode&0o077 and meta.st_size<=256)
 nonce=credential.read_text('ascii');require(re.fullmatch(r'[A-Za-z0-9_-]{64,120}',nonce) is not None)
 cfg=SimpleNamespace(network='testnet11',stripe_mode='test',deployment_generation_id=b['scope']['generationId'],generation_customer_public_origin='https://solslot.com',vault_session_jwt_secret=nonce)
 api=build(b,cfg,intake=window);detach=attach(OWNER,UNIT)
 sock,identity=open_listener()
 try:
  cfg=uvicorn.Config(api,interface='asgi3',http=CustomerAPIProtocol,ws='none',lifespan='off',proxy_headers=False,access_log=False,log_level='warning',workers=1,timeout_keep_alive=3,limit_concurrency=12)
  uvicorn.Server(cfg).run(sockets=[sock])
 finally:
  sock.close();detach()
  try:
   m=LISTENER.lstat()
   if (m.st_dev,m.st_ino)==identity and stat.S_ISSOCK(m.st_mode) and m.st_uid==os.geteuid():LISTENER.unlink()
  except FileNotFoundError:pass
if __name__=='__main__':main()
