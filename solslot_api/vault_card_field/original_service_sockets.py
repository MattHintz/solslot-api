"""Attach a narrow Unix endpoint to a genuinely running original application. No independent signer, provider key, TCP listener or general proxy."""
import asyncio,contextlib,grp,http.client,json,os,pwd,re,socket,stat,struct,time
from pathlib import Path
from starlette.responses import JSONResponse
from starlette.requests import Request
from uvicorn.protocols.http.h11_impl import H11Protocol
from solslot_api.vault_card_field import on_demand_binding as binding
RUN=Path('/run/solslot-field-card-r1')
FACADE='solslot-field-facade';CUSTOMER='solslot-api';WORKER='solslot-field-worker'
VAULT='0xee7fc9daeb6b72a140439557ca1bf3cdfa4d946bad3f7afe050ede41a9e26eca'
COLLECTION='0x2186273445db018251c1d046f09f48f9a1d978aa373bac4bea126ebe5fd98653'
PAID='payment_intent.succeeded'
ALLOWED={PAID,'charge.refunded','refund.created','refund.updated','refund.failed','charge.dispute.created','charge.dispute.updated','charge.dispute.closed'}
CALLBACK='/stripe/field-card/0x79ccf8528ae6d2844149a1a0d6f1567c1d0134cc6fa012056e2f5d46d79ec17a/webhook'
WORKHOOK='/stripe/vault-card/webhook';PRIVATE={'Cache-Control':'private, no-store'}
ROLES={'snapshot':(CUSTOMER,'solslot-ae320-private-api.service','worker-snapshot','snapshot.sock'),'session':(CUSTOMER,'solslot-ae320-private-api.service','original-session','original-session.sock'), 'worker':(WORKER,'solslot-field-card-worker.service','worker','worker.sock'), 'facade':(FACADE,'solslot-field-card-facade.service','facade','facade.sock')}
def require(x):
 if not x:raise ValueError('Original service is unavailable')
def roots(p):
 for t in (p,*p.parents):
  m=t.lstat();require(stat.S_ISDIR(m.st_mode) and not m.st_uid and not m.st_mode&0o022)
def ids(role):
 owner,unit,leaf,name=ROLES[role];uid=pwd.getpwnam(owner).pw_uid
 require(uid!=0 and os.geteuid()==uid and any(unit in l.split(':',2)[-1].split('/') for l in Path('/proc/self/cgroup').read_text().splitlines()))
 return uid,grp.getgrnam(CUSTOMER if role=='facade' else WORKER if role=='snapshot' else FACADE).gr_gid,RUN/leaf/name
def attach_socket(role):
 uid,gid,addr=ids(role);parent=addr.parent;roots(parent.parent);m=parent.lstat()
 require(stat.S_ISDIR(m.st_mode) and m.st_uid==uid and m.st_gid==gid and stat.S_IMODE(m.st_mode)==0o2750)
 if addr.exists() or addr.is_symlink():
  m=addr.lstat();require(stat.S_ISSOCK(m.st_mode) and m.st_uid==uid and m.st_nlink==1 and m.st_gid==gid)
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as prior:
   prior.settimeout(1)
   try:prior.connect(str(addr))
   except ConnectionRefusedError:addr.unlink()
   else:raise ValueError('Previous original listener remains active')
 listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
 try:
  listener.bind(str(addr));addr.chmod(0o660);m=addr.lstat();require(m.st_uid==uid and m.st_gid==gid);listener.listen(12)
 except BaseException:listener.close();raise
 def close():
  listener.close()
  try:
   q=addr.lstat()
   if (q.st_dev,q.st_ino)==(m.st_dev,m.st_ino) and stat.S_ISSOCK(q.st_mode) and q.st_uid==uid:addr.unlink()
  except FileNotFoundError:pass
 return listener,close
def only_peer(owner):
 class OwnerHTTP(H11Protocol):
  def connection_made(self,transport):
   self.refused=True
   try:
    sock=transport.get_extra_info('socket')
    require(sock.family==socket.AF_UNIX and struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]==pwd.getpwnam(owner).pw_uid)
   except (OSError,ValueError,KeyError,AttributeError):transport.close();return
   self.refused=False;super().connection_made(transport)
  def data_received(self,data):
   if not self.refused:return super().data_received(data)
  def connection_lost(self,exc):
   if not self.refused:return super().connection_lost(exc)
 return OwnerHTTP
async def body(receive,limit):
 data=bytearray()
 while True:
  msg=await receive()
  if msg['type']!='http.request':raise ValueError('Incomplete request')
  data.extend(msg.get('body',b''))
  if len(data)>limit:raise OverflowError('Body limit')
  if not msg.get('more_body'):return bytes(data)
def replay(data):
 done=False
 async def read():
  nonlocal done
  if done:return {'type':'http.disconnect'}
  done=True;return {'type':'http.request','body':data,'more_body':False}
 return read

def verify_peer_path(address,owner,gname):
 uid=pwd.getpwnam(owner).pw_uid;gid=grp.getgrnam(gname).gr_gid;require(uid!=0)
 roots(address.parent.parent);m=address.parent.lstat()
 require(stat.S_ISDIR(m.st_mode) and m.st_uid==uid and m.st_gid==gid and stat.S_IMODE(m.st_mode)==0o2750)
 node=address.lstat();require(stat.S_ISSOCK(node.st_mode) and node.st_uid==uid and node.st_gid==gid and node.st_nlink==1 and stat.S_IMODE(node.st_mode)==0o660)
 return uid
class _NoTCP(http.client.HTTPConnection):
 def connect(self):raise OSError('Only the enrolled local service can receive this request')
def signed_forward(role,raw,signature):
 require(role in ('worker','facade') and isinstance(raw,bytes) and len(raw)<=262144)
 require(isinstance(signature,bytes) and 0<len(signature)<=4096 and all(32<=n<=126 for n in signature))
 owner,_,leaf,name=ROLES[role];addr=RUN/leaf/name;uid=verify_peer_path(addr,owner,FACADE if role=='worker' else CUSTOMER)
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
  sock.settimeout(20);sock.connect(str(addr));require(struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]==uid)
  conn=_NoTCP('solslot.com');conn.sock=sock
  try:
   conn.request('POST',WORKHOOK if role=='worker' else CALLBACK,body=raw,headers={'Stripe-Signature':signature.decode('ascii'),'Content-Type':'application/json','Connection':'close','Accept-Encoding':'identity'})
   response=conn.getresponse();res=response.read(4097);require(len(res)<=4096 and response.status in (200,400,401,403,404,409,413,429,503))
   if response.status==200:require(json.loads(res)=={'received':True})
   return response.status
  finally:conn.close()
async def callback_response(scope,receive,role,forward=None):
 if (scope['method'],scope['path'],scope.get('raw_path'),scope.get('query_string'))!=('POST',CALLBACK,CALLBACK.encode(),b''):return JSONResponse({'detail':'Unavailable.'},status_code=404,headers=PRIVATE)
 hs=scope['headers'];sigs=[v for k,v in hs if k.lower()==b'stripe-signature']
 if len(sigs)!=1 or not 0<len(sigs[0])<=4096 or any(n<32 or n>126 for n in sigs[0]):return JSONResponse({'detail':'Invalid signature.'},status_code=401,headers=PRIVATE)
 # Public provider notifications have no wallet dependency. Reject confusing credentials on both private hops.
 if any(k.lower() in {b'cookie',b'authorization',b'proxy-authorization'} for k,_ in hs):return JSONResponse({'detail':'Unavailable.'},status_code=400,headers=PRIVATE)
 try:
  raw=await body(receive,262144)
 except OverflowError:return JSONResponse({'detail':'Event too large.'},status_code=413,headers=PRIVATE)
 except ValueError:return JSONResponse({'detail':'Incomplete request.'},status_code=400,headers=PRIVATE)
 try:code=await asyncio.to_thread(forward or signed_forward,role,raw,sigs[0])
 except (OSError,KeyError,ValueError,TypeError,http.client.HTTPException):code=503
 return JSONResponse({'received':True} if code==200 else {'detail':'Payment notification unavailable.'},status_code=code,headers=PRIVATE)
async def public_callback(request:Request):
 return await callback_response(request.scope,request.receive,'facade')

def verified_event(settings,b,raw,sig,clock=time.time):
 # Runs inside the original worker. Its own checker loads its already enrolled credential; no key is returned.
 from solslot_api.vault_card_events import verified_payload,signing_key
 from solslot_api.vault_card_store import VaultCardStore
 from fastapi import HTTPException
 if not settings.vault_card_webhook_key_file:raise HTTPException(503,'Receiver unavailable')
 event=verified_payload(raw,sig,signing_key(settings.vault_card_webhook_key_file),int(clock()))
 if settings.stripe_mode!='test' or event.get('livemode') is not False or event.get('account',settings.stripe_account_id)!=settings.stripe_account_id:raise HTTPException(409,'Wrong account or mode')
 if event.get('type') not in ALLOWED:return False
 obj=event['data']['object'];meta=obj.get('metadata') or {};pid=obj.get('id') if event['type']==PAID else obj.get('payment_intent')
 if not isinstance(pid,str) or not re.fullmatch(r'pi_[A-Za-z0-9]+',pid):return False
 if meta.get('purchase_id') and meta['purchase_id']!=b['purchaseId']:return False
 if not Path(settings.payment_purchase_db_path).is_file():raise HTTPException(503,'No original purchase journal')
 store=VaultCardStore(settings.payment_purchase_db_path)
 from_meta=meta.get('rail')=='solslot_vault_card' and meta.get('purchase_id')==b['purchaseId']
 order=store.get(b['purchaseId']) if from_meta else store.by_payment_intent(pid)
 if order is None:return False
 s=b['scope']
 if (order.purchase_id,order.batch_hash,order.release_id,order.network,order.mode,order.vault_launcher_id,order.collection_id,order.generation_id,list(order.deed_launcher_ids),order.amount_minor)!=(b['purchaseId'],b['batchHash'],b['releaseId'],'testnet11','test',s['vaultLauncherId'],s['collectionId'],s['generationId'],s['deedLauncherIds'],606000) or order.bank_payment_configuration:return False
 if order.account_id!=settings.stripe_account_id or order.currency!='usd' or order.owner_key!=b['ownerPublicKey'] or order.vault_coin_id!=b['vaultCoinId'] or list(order.original_coin_ids)!=b['originalCoinIds'] or list(order.reserved_coin_ids)!=b['reservedCoinIds']:return False
 if order.payment_intent_id and order.payment_intent_id!=pid:return False
 return True
_SNAPSHOT='/internal/current-vault/'+VAULT
def selected_snapshot(row,b,clock=time.time):
 s=b['scope'];v=row['vault']
 require((row['schema'],row['network'],row['generationId'],row['authType'],row['owner'].lower(),row['ownerPublicKey'].lower(),v['vaultLauncherId'],v['currentCoinId'],v['identityVerified'])==('solslot.current-customer-session.v1','testnet11',s['generationId'],'chia_bls',b['ownerPublicKey'],b['ownerPublicKey'],s['vaultLauncherId'],b['vaultCoinId'],True))
 require(type(row['checkedAt']) is int and 0<=clock()-row['checkedAt']<=60 and binding.h32(row['p2VaultPuzzleHash']))
 return {k:row[k] for k in ('schema','network','generationId','authType','owner','ownerPublicKey','vault','p2VaultPuzzleHash','checkedAt')}
def enrolled_snapshot(vault,b):
 require(vault==VAULT==b['scope']['vaultLauncherId']);_,_,leaf,name=ROLES['snapshot'];path=RUN/leaf/name
 uid=verify_peer_path(path,CUSTOMER,WORKER)
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
  sock.settimeout(8);sock.connect(str(path));require(struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]==uid)
  c=_NoTCP('solslot.com');c.sock=sock
  try:
   c.request('GET',_SNAPSHOT,headers={'Connection':'close','Accept-Encoding':'identity'});res=c.getresponse();buf=res.read(16385)
   require(res.status==200 and len(buf)<=16384 and res.getheader('Content-Type','').split(';')[0]=='application/json')
   return selected_snapshot(json.loads(buf),b)
  finally:c.close()
class WorkerCurrentVault:
 def __init__(self,b,index,provider):
  self.binding=b;self.pin=binding.check(b);require(index.anchor is not None and provider is not None);self.index=index;self.provider=provider
 def current_vault_snapshot(self,vault):
  require(binding.check(binding.load_binding())==self.pin)
  return enrolled_snapshot(vault,self.binding)
def scoped_app(original,role,*,load=binding.load_binding,settings=None,current_customers=None):
 require(role in ('session','worker','snapshot'));session=role=='session';native_reader=None
 if role=='snapshot':
  from . import on_demand_native_reader
  native_reader=on_demand_native_reader.app(load=load)
 canonical='/customer/purchases/'+VAULT+'/card/'+COLLECTION
 async def app(scope,receive,send):
  async def reject(code):return await JSONResponse({'detail':'Original service is unavailable.'},status_code=code,headers=PRIVATE)(scope,receive,send)
  if scope['type']!='http':return await reject(404)
  p=scope['path'];method=scope['method'];q=scope.get('query_string',b'');hs=scope['headers']
  if scope.get('raw_path')!=p.encode() or any(k.lower() in (b'proxy-authorization',b'x-forwarded-for') for k,v in hs):return await reject(404)
  vals=lambda n:[v for k,v in hs if k.lower()==n]
  if session:
   if (method,p,q)!=('GET','/customer/session/'+VAULT,b''):return await reject(404)
   ck=vals(b'cookie')
   if vals(b'authorization') or len(ck)!=1 or len(ck[0])>8192 or not re.fullmatch(rb'solslot_vault_session_v2=[^;\s,]+',ck[0]):return await reject(401)
   return await original(scope,receive,send)
  try:b=load();binding.check(b)
  except (OSError,ValueError,KeyError,TypeError):return await reject(503)
  if (b['scope']['vaultLauncherId'],b['scope']['collectionId'])!=(VAULT,COLLECTION):return await reject(503)
  if role=='snapshot':
   if p==on_demand_native_reader.NATIVE_PATH:return await native_reader(scope,receive,send)
   if (method,p,q)!=('GET',_SNAPSHOT,b'') or vals(b'cookie') or vals(b'authorization'):return await reject(404)
   try:
    if current_customers is None:
     from solslot_api.app import app as primary
     customers=primary.state.generation_customers
    else:customers=current_customers()
    projection=selected_snapshot(customers.current_vault_snapshot(VAULT),b)
   except (AttributeError,KeyError,ValueError,OSError,TypeError,RuntimeError):return await reject(503)
   return await JSONResponse(projection,headers=PRIVATE)(scope,receive,send)
  if method=='POST' and p==WORKHOOK and not q:
   sig=vals(b'stripe-signature')
   if len(sig)!=1 or not 0<len(sig[0])<=4096 or vals(b'cookie') or vals(b'authorization'):return await reject(401)
   try:raw=await body(receive,262144)
   except OverflowError:return await reject(413)
   except ValueError:return await reject(400)
   from fastapi import HTTPException
   try:matching=verified_event(settings(),b,raw,sig[0].decode('ascii'))
   except HTTPException as e:return await reject(e.status_code)
   except (OSError,KeyError,TypeError,ValueError):return await reject(503)
   if not matching:return await JSONResponse({'received':True},headers=PRIVATE)(scope,receive,send)
   return await original(scope,replay(raw),send)
  if (method,p,q) not in (('GET',canonical,b''),('GET',canonical,('purchase='+b['purchaseId']).encode()),('POST',canonical+'/checkout',b'')):return await reject(404)
  token=vals(b'authorization')
  if vals(b'cookie') or len(token)!=1 or len(token[0])>8192 or not re.fullmatch(rb'Bearer [^\s,]+',token[0]):return await reject(401)
  # The native worker still verifies the request JWT and its signed window before handling this route.
  return await original(scope,receive,send)
 return app
async def attach_original(original,role,*,settings=None):
 """Called from the original app's own active lifespan. Its existing application and DB state stay in use."""
 import uvicorn
 require(role in ('session','worker','snapshot'));listener,close=attach_socket(role)
 class Child(uvicorn.Server):
  def capture_signals(self):return contextlib.nullcontext()
  def install_signal_handlers(self):pass
 config=uvicorn.Config(scoped_app(original,role,settings=settings),interface='asgi3',http=only_peer(WORKER if role=='snapshot' else FACADE),ws='none',lifespan='off',proxy_headers=False,access_log=False,log_level='warning',workers=1,timeout_keep_alive=3,limit_concurrency=12)
 server=Child(config);task=asyncio.create_task(server.serve(sockets=[listener]))
 try:
  for _ in range(100):
   if task.done():await task;raise ValueError('Original service did not listen')
   if server.started:break
   await asyncio.sleep(.02)
  require(server.started)
 except BaseException:server.should_exit=True;task.cancel();close();raise
 async def stop():
  server.should_exit=True
  try:await asyncio.wait_for(task,4)
  finally:close()
 return stop
def with_original_socket(asgi,role,*,settings=None):
 """Ordinary service startup stays available if its optional enrolled private socket has not been provisioned."""
 class Addon:
  def __init__(self):self.close=None;self.socket_attached=False
  async def __call__(self,scope,receive,send):
   if scope['type']!='lifespan':return await asgi(scope,receive,send)
   async def lifecycle(message):
    if message['type']=='lifespan.startup.complete':
     attached=[]
     try:
      attached.append(await attach_original(asgi,role,settings=settings))
      if role=='session':attached.append(await attach_original(asgi,'snapshot',settings=settings))
      async def detach():
       for stop in reversed(attached):await stop()
      self.close=detach;self.socket_attached=True
     except (OSError,KeyError,RuntimeError,ValueError):
      for stop in reversed(attached):await stop()
      self.close=None;self.socket_attached=False
    if message['type']=='lifespan.shutdown.complete' and self.close:
     try:await self.close()
     finally:self.close=None;self.socket_attached=False
    await send(message)
   return await asgi(scope,receive,lifecycle)
 return Addon()
