import asyncio,json,os,socket,sqlite3,threading,time,types
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock
import httpx,pytest
from solslot_api.vault_card_field import on_demand_facade as f

def hash32(ch):return '0x'+ch*32
def specimen():
 template=json.loads(Path(f.binding.__file__).with_name('on-demand-economic-template.json').read_bytes())
 now=int(time.time())
 s=dict(template['scopeFixed'],validFrom=now-30,paymentExpiresAt=now+7170,expiresAt=now+21570,authorizationNonce=hash32('62'),batchNonce=hash32('63'))
 b=dict(schema='solslot.on-demand-native-card-binding.v1',templateSha256=f.binding.TEMPLATE_SHA,releaseId=f.binding.scope_reference(s),purchaseId=hash32('22'),batchHash=hash32('33'),scope=s,fundingSource=f.binding.FUNDING,originalCoinIds=s['originalCoinIds'],reservedCoinIds=[hash32('52'),hash32('53')],recoveryExpiresAt=s['expiresAt']+7200,vaultCoinId=hash32('44'),ownerPublicKey='0x'+'45'*48)
 f.binding.check(b);return b
def private_journal(b,p,m):
 d=p/'intake';d.mkdir(mode=0o700);db=d/'intake.sqlite3';m.setattr(f,'DB',db);m.setattr(f,'realunit',os.geteuid)
 m.setattr(f,'roots',lambda v:None if v==p else f.require(False))
 return db
def test_native_binding_pins_public_identity_and_never_uses_old_date():
 b=specimen()
 with pytest.raises(ValueError):f.binding.check(dict(b,purchaseId=next(iter(f.binding.RETIRED))))
 with pytest.raises(ValueError):f.binding.check(dict(b,ownerPublicKey=None))
 assert f.paths(b)[0].split('/')[3]==b['releaseId'] and f.paths(b)[1].endswith(b['scope']['collectionId'])
def test_journal_from_first_click_deadline_and_restart(tmp_path,monkeypatch):
 b=specimen();p=private_journal(b,tmp_path,monkeypatch);w=f.original_window(b);assert w.deadline() is None and p.stat().st_mode&0o777==0o600
 s=b['scope'];assert w.latest_start==s['paymentExpiresAt']-1950-900 and w.final_admission==s['paymentExpiresAt']-1950
 assert not w.admit('checkout',s['validFrom']+1,preflight_ready=True)
 assert w.admit('prepare',s['validFrom']+2,preflight_ready=True);w=f.original_window(b);assert w.deadline()==s['validFrom']+902
 assert not w.admit('prepare',s['validFrom']+902,preflight_ready=True)
 with pytest.raises(ValueError):f.original_window(dict(b,purchaseId=hash32('70')))
 assert w.deadline()==s['validFrom']+902
def test_storage_refuses_unrelated_or_linked_file(tmp_path,monkeypatch):
 b=specimen();p=private_journal(b,tmp_path,monkeypatch);o=tmp_path/'other';o.write_bytes(b'unrelated');o.chmod(0o600);p.symlink_to(o)
 with pytest.raises(ValueError):f.original_window(b)
 assert o.read_bytes()==b'unrelated';p.unlink();p.touch(mode=0o600)
 with closing(sqlite3.connect(p)) as db:db.execute('CREATE TABLE existing(v TEXT)')
 original=p.read_bytes()
 with pytest.raises(ValueError):f.original_window(b)
 assert p.read_bytes()==original
def isolated_binding(x,now):
 r=x.route
 return dict(schema='local-original-service-disposable',releaseId=r.release,purchaseId=r.purchase,batchHash=r.batch,vaultCoinId=r.vault_coin,ownerPublicKey=r.owner,scope=dict(vaultLauncherId=r.vault,collectionId=r.collection,generationId=r.generation,validFrom=now-10,paymentExpiresAt=now+7200,expiresAt=now+21600))
@pytest.mark.asyncio
async def test_genuine_original_owner_session_single_prepare_and_closed_status(tmp_path,monkeypatch):
 from tests.test_independent_card import fixture
 x=await fixture(tmp_path,monkeypatch);x.x.s.generation_customer_public_origin='https://solslot.com';x.x.s.vault_card_return_origin='https://solslot.com';now=int(time.time());b=isolated_binding(x,now)
 # Only the immutable business coordinates differ for this disposable original native branch.
 # Real session verification and original wallet/purchase/worker logic are exercised below.
 monkeypatch.setattr(f.binding,'check',lambda v:f.binding.sha(f.binding.canonical(v)))
 w=f.IntakeWindow(str(tmp_path/'intake.sqlite3'),b['purchaseId'],now-10,now+4350,now+5250)
 seen=[];original=x.card_transport
 class Reads(httpx.AsyncBaseTransport):
  async def handle_async_request(self,q):seen.append(q.method);return await original.handle_async_request(q)
 gate=[True];selected=[b]
 app=f.build(b,x.x.s,load=lambda:selected[0],ready=lambda b,n:gate[0],intake=w,session=x.original_transport,worker=Reads())
 path=f.paths(b)[0];url=path+'?purchase='+b['purchaseId'];body=f.binding.canonical(dict(purchaseId=b['purchaseId'],batchHash=b['batchHash'],intent='prepare'));hs={'origin':'https://solslot.com','content-type':'application/json'}
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://solslot.com') as c:
  assert (await c.get(url)).status_code==401 and seen==[]
  c.cookies.set(f.COOKIE,x.x.r.recovery);assert (await c.get(url)).status_code==403 and not seen
  c.cookies.set(f.COOKIE,x.x.r.token)
  gate[0]=False;assert (await c.get(url)).status_code==503 and (await c.post(path+'/checkout',headers=hs,content=body)).status_code==503
  assert w.deadline() is None and x.x.store.get(b['purchaseId']) is None
  gate[0]=True
  assert (await c.get(url)).status_code==200 and (await c.get(url)).json()['purchaseId']==b['purchaseId'] and all(m=='GET' for m in seen)
  assert (await c.get(path)).status_code==404 and (await c.post(path+'/checkout',headers={'origin':'https://wrong.invalid'},content=body)).status_code==403
  wrong=f.binding.canonical(dict(purchaseId=b['purchaseId'],batchHash=hash32('f3'),intent='prepare'));assert (await c.post(path+'/checkout',headers=hs,content=wrong)).status_code==409
  reply=await c.post(path+'/checkout',headers=hs,content=body); assert reply.status_code==200 and reply.json()['reservationRequested']
  deadline=w.deadline(); gate[0]=False
  assert (await c.post(path+'/checkout',headers=hs,content=body)).status_code==503 and w.deadline()==deadline
  assert not x.x.seen and seen.count('POST')==1
  assert (await c.post('/stripe/field-card/'+b['releaseId']+'/webhook')).status_code==404
  selected[0]=dict(b,purchaseId=hash32('c3'));assert (await c.get(url)).status_code==503
@pytest.mark.asyncio
async def test_original_owner_can_reopen_terminal_receipt_when_readiness_is_closed(tmp_path,monkeypatch):
 from tests.test_independent_card import fixture
 x=await fixture(tmp_path,monkeypatch);x.x.s.generation_customer_public_origin='https://solslot.com';x.x.s.vault_card_return_origin='https://solslot.com';now=int(time.time());b=isolated_binding(x,now)
 monkeypatch.setattr(f.binding,'check',lambda v:f.binding.sha(f.binding.canonical(v)))
 async with x.client as c:
  c.cookies.set(f.COOKIE,x.x.r.token);record=(await c.get(x.url)).json()
 record.update(state='REFUNDED',reservationRequested=True,paymentReceived=True)
 calls=[]
 def saved(req):calls.append((req.method,dict(req.url.params)));return httpx.Response(200,json=record)
 app=f.build(b,x.x.s,load=lambda:b,ready=lambda *_:False,intake=Mock(),session=x.original_transport,worker=httpx.MockTransport(saved))
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://solslot.com') as c:
  q=f.paths(b)[0]+'?purchase='+b['purchaseId']
  assert (await c.get(q)).status_code==401 and not calls
  c.cookies.set(f.COOKIE,x.x.r.token);reply=await c.get(q);assert reply.status_code==200 and reply.json()['state']=='REFUNDED' and 'checkoutUrl' not in reply.json()
  assert calls==[('GET',{'purchase':b['purchaseId']})]
@pytest.mark.parametrize('role',['session','worker'])
def test_outbound_checks_the_real_process_before_forwarding_only_required_credentials(tmp_path,monkeypatch,role):
 b=specimen();save=tmp_path/'peer.sock';sock=socket.socket(socket.AF_UNIX);sock.bind(str(save));save.chmod(0o600);sock.listen(3);sock.settimeout(4)
 target=f.CUSTOMER if role=='session' else f.WORKER;monkeypatch.setattr(f,'SESSION' if role=='session' else 'INTERNAL',save);monkeypatch.setattr(f.sockets,'verify_peer_path',lambda addr,owner,group:os.geteuid() if (addr,owner,group)==(save,target,f.OWNER) else f.require(False));monkeypatch.setattr(f.pwd,'getpwnam',lambda n:types.SimpleNamespace(pw_uid=os.geteuid()) if n==target else f.require(False))
 result=[]
 def server():
  with sock.accept()[0] as conn:
   conn.settimeout(3);buf=b''
   while b'\r\n\r\n' not in buf:
    chunk=conn.recv(8192)
    if not chunk:break
    buf+=chunk
   result.append(buf);conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}')
 th=threading.Thread(target=server,daemon=True);th.start();gate=[True];secret=os.urandom(48);deadline=b['scope']['validFrom']+900
 t=f.OriginalTransport(b,role,lambda:b,lambda *_:gate[0],settings=types.SimpleNamespace(vault_session_jwt_secret=secret),intake=types.SimpleNamespace(deadline=lambda:deadline))
 path=f.paths(b)[2] if role=='session' else f.paths(b)[1]+'?purchase='+b['purchaseId'];url='https://'+('original' if role=='session' else 'field')+'.invalid'
 now=int(time.time());claims=dict(iss=f.auth.VAULT_SESSION_ISSUER,aud=f.auth.VAULT_SESSION_AUDIENCE,iat=now,exp=now+80,sub=b['ownerPublicKey'],scope='vault',authType='chia_bls',network='testnet11',protocolVersion='solslot-v2',generationId=b['scope']['generationId'],vaultLauncherId=b['scope']['vaultLauncherId'])
 hs={'cookie':f.COOKIE+'=local-synthetic'} if role=='session' else {'authorization':'Bearer '+f.auth.pyjwt.encode(claims,secret,algorithm='HS256')}
 try:
  async def ex():
   async with httpx.AsyncClient(base_url=url,transport=t) as c:
    assert (await c.post('/unchosen',headers=hs)).status_code==503
    assert (await c.get(path,headers={**hs,'x-unrelated':'do-not-forward'})).status_code==200
  asyncio.run(ex());th.join(4);assert len(result)==1 and result[0].startswith(('GET '+path+' HTTP/1.1').encode()) and b'x-unrelated' not in result[0].lower()
  if role=='worker':
   hdr={k.lower():v.strip() for line in result[0].split(b'\r\n')[1:] if b':' in line for k,v in [line.split(b':',1)]}
   token=f.auth.pyjwt.decode(hdr[b'authorization'][7:],secret,algorithms=['HS256'],audience=f.auth.VAULT_SESSION_AUDIENCE,issuer=f.auth.VAULT_SESSION_ISSUER)
   assert (token['fieldRelease'],token['fieldPurchase'],token['fieldBatch'],token['fieldBuyerDeadline'],int(hdr[b'x-solslot-field-window-end']))==(b['releaseId'],b['purchaseId'],b['batchHash'],deadline,deadline) and token['exp']==claims['exp']
 finally:sock.close()
def test_rejected_kernel_peer_never_reaches_http(monkeypatch):
 proto=object.__new__(f.CustomerAPIProtocol);t=Mock();t.get_extra_info.return_value=types.SimpleNamespace(family=socket.AF_UNIX)
 monkeypatch.setattr(f,'peer',lambda _:os.geteuid()+1);monkeypatch.setattr(f.pwd,'getpwnam',lambda _:types.SimpleNamespace(pw_uid=os.geteuid()))
 proto.connection_made(t);proto.data_received(b'GET / HTTP/1.1\r\n');proto.connection_lost(None);assert proto.refused and t.close.call_count==1
