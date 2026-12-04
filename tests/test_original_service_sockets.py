import asyncio,grp,hmac,json,os,secrets,socket,stat,threading,time,types
from pathlib import Path
import httpx,pytest
from fastapi import FastAPI
from solslot_api.vault_card_field import original_service_sockets as u
from solslot_api.vault_card_field import on_demand_facade as f
from tests.test_on_demand_facade import specimen,isolated_binding

def test_real_socket_physical_leaves_agree_with_normal_api():
 from solslot_api.vault_card_field import on_demand_route as r
 for role,path in [('worker',f.INTERNAL),('session',f.SESSION),('facade',f.LISTENER)]:
  assert path==u.RUN/u.ROLES[role][2]/u.ROLES[role][3] and len(path.relative_to(u.RUN).parts)==2
 assert f.LISTENER==r.SOCKET and f.DB==Path('/var/lib/solslot-field-card-r1/single/intake/intake.sqlite3')

def test_disposable_original_socket_seal_and_kernel_peer(tmp_path,monkeypatch):
 from unittest.mock import Mock
 uid=os.geteuid();gid=os.getegid();assert uid
 for role in ('worker','facade','session','snapshot'):
  _,_,leaf,name=u.ROLES[role];folder=tmp_path/leaf;folder.mkdir();folder.chmod(0o2750);p=folder/name
  monkeypatch.setattr(u,'ids',lambda r:(uid,gid,p) if r==role else u.require(False))
  monkeypatch.setattr(u,'roots',lambda x:u.require(x==tmp_path))
  monkeypatch.setattr(u.pwd,'getpwnam',lambda name:types.SimpleNamespace(pw_uid=uid))
  monkeypatch.setattr(u.grp,'getgrnam',lambda name:types.SimpleNamespace(gr_gid=gid))
  srv,close=u.attach_socket(role)
  try:
   assert u.verify_peer_path(p,'test','test')==uid and stat.S_IMODE(p.lstat().st_mode)==0o660
   with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
    client.connect(str(p));assert f.peer(client)==uid
   folder.chmod(0o2770)
   with pytest.raises(ValueError):u.verify_peer_path(p,'test','test')
  finally:close()
  assert not p.exists()

@pytest.mark.asyncio
async def test_registered_provider_callback_detached_from_wallet_clock_preserves_exact_body(tmp_path,monkeypatch):
 from tests.test_independent_card import fixture
 fx=await fixture(tmp_path,monkeypatch);fx.x.s.generation_customer_public_origin='https://solslot.com'
 now=int(time.time());b=isolated_binding(fx,now-29000)
 monkeypatch.setattr(f.binding,'check',lambda v:f.binding.sha(f.binding.canonical(v)))
 seen=[]
 def forward(role,raw,sig):
  seen.append((role,raw,sig));return 200
 def no_buyer(*_):pytest.fail('callback must not need intake')
 app=f.build(b,fx.x.s,load=lambda:b,ready=no_buyer,intake=None,clock=lambda:now,session=fx.original_transport,worker=fx.card_transport,callback_forward=forward)
 raw=b'{ "signed" : true , "literal":"\\u0061" }\n';sig='t=1,v1=synthetic'
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://solslot.com') as c:
  headers={'stripe-signature':sig};assert (await c.get(u.CALLBACK)).status_code==404
  assert (await c.post(u.CALLBACK,content=raw)).status_code==401
  assert (await c.post(u.CALLBACK,headers=[('stripe-signature',sig),('stripe-signature',sig)],content=raw)).status_code==401
  assert (await c.post(u.CALLBACK,headers={'stripe-signature':sig,'cookie':'no=wallet'},content=raw)).status_code==400
  assert (await c.post(u.CALLBACK+'?purchase=other',headers=headers,content=raw)).status_code==404
  assert (await c.post(u.CALLBACK,headers=headers,content=b'0'*262145)).status_code==413
  assert not seen
  reply=await c.post(u.CALLBACK,headers=headers,content=raw);assert reply.json()=={'received':True} and reply.headers['cache-control']=='private, no-store' and seen==[('worker',raw,sig.encode())]
 # Ordinary API's registered route forwards solely to the same enrolled facade, with no buyer cookie.
 public=FastAPI();public.add_api_route(u.CALLBACK,u.public_callback,methods=['POST']);monkeypatch.setattr(u,'signed_forward',forward)
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=public),base_url='https://solslot.com') as c:
  assert (await c.post(u.CALLBACK,headers=headers,content=raw)).json()=={'received':True}
  assert seen[-1]==('facade',raw,sig.encode()) and (await c.get(u.CALLBACK)).status_code==405

@pytest.mark.asyncio
async def test_actual_original_verifier_idempotence_and_other_purchase_refusal(tmp_path,monkeypatch):
 from tests.test_independent_card import fixture
 from solslot_api import vault_card_events as ev
 x=await fixture(tmp_path,monkeypatch);order=x.p;x.x.store.save(order);b=isolated_binding(x,int(time.time()))
 b['scope']['deedLauncherIds']=list(order.deed_launcher_ids);b['originalCoinIds']=list(order.original_coin_ids);b['reservedCoinIds']=list(order.reserved_coin_ids)
 # Defensively exercise the original actual native fixture, which derives its own vault and amount.
 monkeypatch.setattr(u,'VAULT',order.vault_launcher_id);monkeypatch.setattr(u,'COLLECTION',order.collection_id);monkeypatch.setattr(u.binding,'check',lambda a:a==b)
 key=Path(x.x.s.vault_card_webhook_key_file).read_bytes()
 app=u.scoped_app(x.x.app,'worker',load=lambda:b,settings=lambda:x.x.s)
 def signed(kind,ref,eid,ts=None,livemode=False):
  now=int(time.time()) if ts is None else ts
  doc=dict(object='event',id=eid,type=kind,livemode=livemode,data={'object':{'id':'pi_Field' if kind==ev.PAID else 're_Field','payment_intent':'pi_Field','metadata':{'rail':'solslot_vault_card','purchase_id':ref}}})
  raw=json.dumps(doc,indent=2).encode();return {'content':raw,'headers':{'stripe-signature':f't={now},v1='+hmac.digest(key,str(now).encode()+b'.'+raw,'sha256').hex()}}
 inbox=ev.CardInbox(x.x.store.path)
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://worker.invalid') as c:
  sig=signed(ev.PAID,order.purchase_id,'evt_OnlyOne')
  assert (await c.post(u.WORKHOOK,**signed(ev.PAID,order.purchase_id,'evt_Old',ts=int(time.time())-900))).status_code==401
  assert (await c.post(u.WORKHOOK,**signed(ev.PAID,order.purchase_id,'evt_Live',livemode=True))).status_code==409
  assert (await c.post(u.WORKHOOK,**signed(ev.PAID,'0x'+'ab'*32,'evt_Foreign'))).json()=={'received':True}
  assert (await c.post(u.WORKHOOK,**signed('checkout.session.completed',order.purchase_id,'evt_Bank'))).json()=={'received':True}
  assert inbox.claim(int(time.time())) is None
  assert (await c.post(u.WORKHOOK,**sig)).json()=={'received':True} and (await c.post(u.WORKHOOK,**sig)).json()=={'received':True}
  row=inbox.claim(int(time.time()));assert row and row['purchase_id']==order.purchase_id and row['event_id']=='evt_OnlyOne'
  inbox.finish(row,'DONE');assert inbox.claim(int(time.time())+181) is None

@pytest.mark.asyncio
async def test_only_original_selected_live_snapshot_can_advance_native_reader(tmp_path,monkeypatch):
 from tests.test_independent_card import fixture
 x=await fixture(tmp_path,monkeypatch);now=int(time.time());b=isolated_binding(x,now);row=dict(x.observed)
 monkeypatch.setattr(u,'VAULT',x.route.vault);monkeypatch.setattr(u,'COLLECTION',x.route.collection);monkeypatch.setattr(u,'_SNAPSHOT','/internal/current-vault/'+x.route.vault)
 monkeypatch.setattr(u.binding,'check',lambda n:u.binding.sha(u.binding.canonical(n)))
 monkeypatch.setattr(u.binding,'load_binding',lambda:b)
 observer=types.SimpleNamespace(current_vault_snapshot=lambda _:row)
 app=u.scoped_app(None,'snapshot',load=lambda:b,current_customers=lambda:observer)
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://original.invalid') as c:
  assert (await c.get(u._SNAPSHOT+'/other')).status_code==404 and (await c.get(u._SNAPSHOT,headers={'cookie':'foo=bar'})).status_code==404
  row['registrationId']='private-value-is-never-exported'
  reply=await c.get(u._SNAPSHOT);assert reply.status_code==200 and 'registrationId' not in reply.json() and 'sessionExpiresAt' not in reply.json()
  doc=reply.json();assert doc['ownerPublicKey']==x.route.owner and doc['vault']==row['vault']
  monkeypatch.setattr(u,'enrolled_snapshot',lambda v,selected:doc if (v,selected)==(x.route.vault,b) else u.require(False))
  mirror=u.WorkerCurrentVault(b,x.x.r.customers.index,x.x.r.customers.provider)
  actual=await x.x.n.reconstruct(mirror,mirror.current_vault_snapshot(x.route.vault));assert actual.order.purchase_id==x.route.purchase
  row['checkedAt']=now-61;assert (await c.get(u._SNAPSHOT)).status_code==503
  row['checkedAt']=now;row['ownerPublicKey']='0x'+'5c'*48;assert (await c.get(u._SNAPSHOT)).status_code==503

def test_provider_socket_transmits_exact_signature_and_bytes(tmp_path,monkeypatch):
 monkeypatch.setattr(u,'RUN',tmp_path)
 sig=b't=1,v1=local';raw=b' { "only": 1 } \n'
 for role,route in [('worker',u.WORKHOOK),('facade',u.CALLBACK)]:
  owner,_,leaf,name=u.ROLES[role];parent=tmp_path/leaf;parent.mkdir();sock=socket.socket(socket.AF_UNIX);sock.bind(str(parent/name));sock.listen(1);sock.settimeout(3)
  monkeypatch.setattr(u,'verify_peer_path',lambda addr,identity,group:os.geteuid() if (addr,identity)==(parent/name,owner) else u.require(False));seen=[]
  def server():
   with sock.accept()[0] as c:
    data=b''
    while b'\r\n\r\n' not in data:data+=c.recv(8192)
    head,body=data.split(b'\r\n\r\n',1)
    while len(body)<len(raw):body+=c.recv(8192)
    seen.append((head,body));msg=b'{"received":true}';c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(msg)).encode()+b'\r\n\r\n'+msg)
  th=threading.Thread(target=server,daemon=True);th.start()
  try:
   assert u.signed_forward(role,raw,sig)==200;th.join(4);head,actual=seen[0];assert actual==raw and head.startswith(('POST '+route+' HTTP/1.1').encode()) and b'Stripe-Signature: '+sig in head and b'Authorization:' not in head and b'Cookie:' not in head
  finally:sock.close()
