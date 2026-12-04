"""One selected card endpoint on the existing authenticated vault route. No provider or signing authority."""
from __future__ import annotations
import asyncio,http.client,json,os,pwd,socket,stat,struct,time
from pathlib import Path
from urllib.parse import urlsplit
from fastapi import HTTPException
from . import on_demand_binding as binding
from solslot_api import credential_auth as auth
PRIVATE={'Cache-Control':'private, no-store'}
SOCKET=Path('/run/solslot-field-card-r1/facade/facade.sock')
def reject(code,why):raise HTTPException(code,why,headers=PRIVATE)
def only_card(request):
 vals=request.query_params.getlist('rail')
 if not vals:return False
 if vals!=['card']:reject(400,'Unknown or ambiguous payment rail')
 if any(k not in ('rail','purchase') for k in request.query_params) or len(request.query_params.getlist('purchase'))>1:reject(400,'Unexpected payment query')
 return True
def selects(request,*,purchase=None,click=None):
 if only_card(request):return True
 target=purchase or (getattr(click,'purchaseId',None) if click else None)
 if not target:return False
 try:b=binding.load_binding()
 except FileNotFoundError:return False
 except (ValueError,OSError,TypeError,KeyError):return False
 if target!=b['purchaseId']:return False
 if len(request.query_params.getlist('purchase'))>1 or any(k!='purchase' for k in request.query_params):reject(400,'Unexpected selected purchase query')
 return True
def current_ready(b,now):
 try:
  d=binding.protected_json(binding.READINESS_FILE)
  return (set(d)=={'schema','bindingSha256','state','checkedAt','fundingConfirmed','bankRecoveryHealthy','fieldRecoveryHealthy','validatorsHealthy','senderHealthy'} and
          d['schema']=='solslot.on-demand-card-readiness.v1' and d['bindingSha256']==binding.check(b) and d['state']=='READY'
          and type(d['checkedAt'])==int and 0<=now-d['checkedAt']<90 and all(d[k] is True for k in ('fundingConfirmed','bankRecoveryHealthy','fieldRecoveryHealthy','validatorsHealthy','senderHealthy')))
 except (OSError,KeyError,TypeError,ValueError):return False
def project(doc,b,now,ready):
 s=b['scope']
 if (not isinstance(doc,dict) or (doc.get('schema'),doc.get('mode'),doc.get('network'),doc.get('generationId'),doc.get('vaultLauncherId'),doc.get('collectionId'),doc.get('purchaseId'),doc.get('batchHash'))!=('solslot.vault-card-order.v1','test','testnet11',s['generationId'],s['vaultLauncherId'],s['collectionId'],b['purchaseId'],b['batchHash']) or doc.get('bankPayment') or 'us_bank_account' in doc.get('paymentMethods',[]) or doc.get('quantity')!=2 or doc.get('amountMinor')!=606000 or doc.get('currency')!='usd' or doc.get('deedLauncherIds')!=s['deedLauncherIds'] or doc.get('expiresAt')!=s['expiresAt']):reject(503,'Selected card receipt differs')
 paid=doc.get('paymentReceived');held=doc.get('reservationRequested');state=doc.get('state')
 if type(paid)!=bool or type(held)!=bool:reject(503,'Original payment state is unavailable')
 expires=min(doc.get('paymentExpiresAt') if type(doc.get('paymentExpiresAt')) is int else s['paymentExpiresAt'],s['paymentExpiresAt'])
 action='none'
 if not paid and ready and s['validFrom']<=now<expires:
  if state=='AWAITING_RESERVATION' and not held and now<=s['paymentExpiresAt']-1950-900:action='prepare'
  elif state=='READY' and held and now<s['paymentExpiresAt']-1950:action='checkout'
  elif state=='CHECKOUT_OPEN' and held:action='checkout'
 if not ready and not held and not paid and state not in ('EXPIRED','REFUNDED','DELIVERED','REVIEW_REQUIRED'):reject(503,'Independent card is unavailable')
 selected=dict(doc);selected.pop('checkoutUrl',None)
 if doc.get('checkoutUrl') and action=='checkout':
  url=urlsplit(doc['checkoutUrl'])
  if url.scheme!='https' or url.hostname!='checkout.stripe.com' or url.username is not None or url.password is not None or url.port not in (None,443):reject(503,'Original Stripe checkout link differs')
  selected['checkoutUrl']=doc['checkoutUrl']
 cap=min(expires,s['paymentExpiresAt']-1950-(900 if action=='prepare' else 0)) if state in ('READY','AWAITING_RESERVATION') else expires
 if type(doc.get('buyerWindowEndsAt')) is int:cap=min(cap,doc['buyerWindowEndsAt'])
 if action!='none' and now>=cap:action='none'
 if action!='none':selected['paymentExpiresAt']=expires
 selected['cardSelection']=dict(schema='solslot.selected-card.v1',purchaseId=b['purchaseId'],batchHash=b['batchHash'],action=action,expiresAt=None if action=='none' else cap)
 return selected
def call_facade(method,b,cookie,click=None):
 # Only this original facade already accepts the one vault cookie and passes it to its original owner for independent verification.
 if method not in ('GET','POST') or not cookie or len(cookie)>8192 or any(ord(c)<33 or ord(c)>126 or c in ';,' for c in cookie):reject(401,'Verified vault session required')
 scope=b['scope'];route='/customer/field-card/'+b['releaseId']+'/'+scope['vaultLauncherId']+'/card/'+scope['collectionId']
 uid=pwd.getpwnam('solslot-field-facade').pw_uid
 leaf=SOCKET.parent.lstat()
 if not stat.S_ISDIR(leaf.st_mode) or leaf.st_uid!=uid or leaf.st_mode&0o022:raise ValueError('Invalid enrolled facade directory')
 for p in SOCKET.parent.parents:
  st=p.lstat()
  if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode&0o022:raise ValueError('Unsafe facade directory')
 st=SOCKET.lstat()
 if not stat.S_ISSOCK(st.st_mode) or st.st_uid!=uid or st.st_mode&0o007:raise ValueError('Unregistered original facade')
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
  sock.settimeout(105);sock.connect(str(SOCKET))
  if struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]!=uid:raise ValueError('Different original facade')
  # No other cookie, bearer, provider data, external URL or redirect is accepted.
  headers={'Cookie':auth.VAULT_SESSION_COOKIE+'='+cookie,'Connection':'close','Accept':'application/json'}
  if method=='POST':route+='/checkout';headers.update({'Origin':'https://solslot.com','Content-Type':'application/json'})
  else:route+='?purchase='+b['purchaseId']
  conn=http.client.HTTPConnection('field-facade.local');conn.sock=sock
  try:
   conn.request(method,route,body=None if click is None else binding.canonical(click),headers=headers);rsp=conn.getresponse();body=rsp.read(131073)
   if len(body)>131072 or rsp.status!=200:reject(rsp.status if rsp.status in (401,403,404,409,503) else 503,'Selected card is unavailable')
   return json.loads(body)
  finally:conn.close()
async def serve(request,response,settings,vault,collection,click=None,purchase=None,*,load=binding.load_binding,backend=call_facade,ready=current_ready,clock=time.time):
 response.headers.update(PRIVATE)
 from solslot_api.vault_card_checkout import verify_vault_session,owner_context,_origin
 try:
  verify_vault_session(settings,request,vault)
  if click:
   if request.headers.getlist('origin')!=['https://solslot.com']:reject(403,'Original checkout origin required')
   _origin(request,settings)
  if settings.network!='testnet11' or settings.stripe_mode!='test':reject(503,'Independent card is unavailable')
  b=load();binding.check(b);s=b['scope']
  if (vault,collection,settings.deployment_generation_id)!=(s['vaultLauncherId'],s['collectionId'],s['generationId']) or purchase not in (None,b['purchaseId']):reject(404,'Selected card unavailable')
  if click and (click.purchaseId,click.batchHash)!=(b['purchaseId'],b['batchHash']):reject(409,'Original purchase or batch differs')
  cookie=request.cookies.get(auth.VAULT_SESSION_COOKIE)
  baseline=await asyncio.to_thread(backend,'GET',b,cookie)
  doc=project(baseline,b,clock(),ready(b,clock()))
  if not click or doc['cardSelection']['action']=='none':
   if (not request.query_params.getlist('rail') and not doc.get('paymentReceived') and doc['cardSelection']['action']=='none'
       and (doc['state'] in ('READY','CHECKOUT_OPEN') or doc['state']=='AWAITING_RESERVATION' and not doc['reservationRequested'])):
    reject(503,'Original payment action is unavailable')
   doc.pop('checkoutUrl',None);return doc
  if doc['cardSelection']['action']!=click.intent:reject(409,'Refresh the original card state')
  # Recheck the fully authenticated owner, selected binding and availability immediately before dispatch.
  owner_context(request,settings,vault)
  if binding.check(load())!=binding.check(b) or not ready(b,clock()):reject(503,'Original card is unavailable')
  fresh=await asyncio.to_thread(backend,'POST',b,cookie,click.model_dump())
  return project(fresh,b,clock(),ready(b,clock()))
 except HTTPException as e:
  e.headers=dict(e.headers or {},**PRIVATE);raise
 except (OSError,ValueError,KeyError,TypeError,TimeoutError):reject(503,'Independent card is unavailable')
