import asyncio,hashlib,json,sqlite3,ssl,threading
from types import SimpleNamespace
import httpx,pytest
from fastapi import FastAPI
from solslot_api import field_registration as f
from solslot_api import field_registered_coordinator as coordinator,field_registered_validator as validator

def row(day='tonight',mode='OBSERVE'):
    rel,pur,batch,head,start,*_=f.SLOTS[day]
    r=dict(schema='solslot.field-validator-registration.v1',action=f.ACTION,cardDecision=f.CARD,network='testnet11',
           schedule=day,release=rel,purchase=pur,batch=batch,validatorHead=head,activeScopes=[rel],mode=mode,checkedAt=start)
    if day=='tomorrow':r['tonightUse']=dict(release=f.SLOTS['tonight'][0],observedAll=True,**{k:0 for k in f.ZERO})
    return r

def ledger():
    from solslot_api.validator_ledger import ValidatorLedger
    return ValidatorLedger(':memory:')
def holds(r):return {'purchaseId':r['purchase'],'batchHash':r['batch'],'releaseId':r['release']}
def settle(r):return {'claim':{'network':'testnet11','purchase_artifact':{'schema':'solslot.purchase-batch.v1','purchaseId':r['purchase'],'batchHash':r['batch']},'stripe_evidence':{'test':True}},'claimHash':'fixture'}
def encode(x):return json.dumps(x).encode()
def ready(r,op):
    return b'' if op==f.GET else encode((holds if op==f.HOLD else settle)(r))
def stub(settings,l,p,r,op,raw):
    async def response():return dict(releaseId=r['release'],purchaseId=r['purchase'],batchHash=r['batch'],signerIndex=settings.signer_index)
    return response()

async def request(r,op,raw=b'',field=True,tls=f.TLS_PEER,audit=False,ledger_=None,handle=stub):
    ordinary=FastAPI();ordinary.state.validator_ledger=ledger_ or ledger();ordinary.state.generation_provider=object()
    @ordinary.get(f.BASE+'ready')
    async def bank():return {'bank':'ordinary'}
    seen={};out=[]
    a=validator.EnrolledValidator(ordinary,SimpleNamespace(signer_index=1),load=lambda:r,clock=lambda:r['checkedAt']+2,handle=handle)
    async def input_():return {'type':'http.request','body':raw,'more_body':False}
    async def output(x):
        if x['type']=='http.response.start':seen['status']=x['status']
        else:out.append(x.get('body'))
    method,path=op
    h=[(f.HEADER,r['release'].encode())] if field else []
    if audit:h.append((f.MODE,b'audit'))
    await a(dict(type='http',http_version='1.1',method=method,path=path,raw_path=path.encode(),query_string=b'',scheme='https',headers=h,state={'solslot_validator_peer':tls},server=('127.0.0.1',9544),client=('127.0.0.1',10000),root_path=''),input_,output)
    return seen['status'],json.loads(b''.join(out))
@pytest.mark.parametrize('day',f.SLOTS)
@pytest.mark.parametrize('op',f.METHODS)
def test_exact_methods_in_each_registered_application(day,op):
    r=row(day,'READY');st,body=asyncio.run(request(r,op,ready(r,op)));assert st==200 and body['purchaseId']==r['purchase']
@pytest.mark.parametrize('day',f.SLOTS)
def test_bank_unmodified_and_no_credit_for_closed_order(day):
    r=row(day);assert asyncio.run(request(r,f.GET,field=False))==(200,{'bank':'ordinary'})
    assert asyncio.run(request(r,f.HOLD,encode(holds(r))))[0]==503
    assert asyncio.run(request(r,f.SETTLE,encode(settle(r))))[0]==503
    assert asyncio.run(request(r,f.GET,tls='not-the-coordinator'))[0]==503
@pytest.mark.parametrize('case',['order','release','batch','alternate','redirect','oversize','duplicate','late','unknown-prior','stale'])
def test_immutable_boundaries(case):
    r=row('tomorrow','READY');op=f.HOLD;raw=encode(holds(r));now=r['checkedAt']+2
    if case in ('order','release','batch'):raw=encode(holds(r)|{{'order':'purchaseId','release':'releaseId','batch':'batchHash'}[case]:'other'})
    if case=='alternate':r['activeScopes'].append(f.SLOTS['tonight'][0])
    if case=='redirect':op=('POST','https://elsewhere')
    if case=='oversize':raw=b' '*262145
    if case=='duplicate':raw=raw[:-1]+b',"purchaseId":"second"}'
    if case=='late':now=f.SLOTS['tomorrow'][5]
    if case=='unknown-prior':r['tonightUse'][f.ZERO[0]]=False
    if case=='stale':now+=100
    with pytest.raises(ValueError):f.check(r,*op,raw,now)
def test_owner_counts_real_domain_rows_and_never_emits_signature_or_other_order():
    r=row();l=ledger()
    assert asyncio.run(request(r,f.GET,audit=True,ledger_=l))[1]['authorizationCount']==0
    claims=[(holds(r),1),(holds(r),2),(holds(r)|{'releaseId':'other'},3)]
    for claim,i in claims:
        l._conn.execute('INSERT INTO inventory_reservation_history VALUES (?,?,?,?,?,?)',(str(i),json.dumps(claim),'child'+str(i),'coin'+str(i),'fixture-private-signature',10))
    l._conn.execute('INSERT INTO stripe_settlement_signatures VALUES (?,?,?,?,?,?,?,?)',('s','{}',r['purchase'],'pi-x','r','d','fixture-private-signature',10))
    l._conn.execute('INSERT INTO stripe_settlement_signatures VALUES (?,?,?,?,?,?,?,?)',('t','{}','other','pi-y','r2','d2','fixture-private-signature',11))
    st,b=asyncio.run(request(r,f.GET,audit=True,ledger_=l));assert st==200 and b['authorizationCount']==3 and b['reservationAuthorizations']==2 and b['settlementAuthorizations']==1
    assert 'fixture-private-signature' not in str(b) and 'other' not in str(b)
@pytest.mark.parametrize('slot',(0,1))
@pytest.mark.parametrize('op',f.METHODS)
def test_coordinator_fixed_peer_scope_and_deadline_override(slot,op):
    r=row(mode='READY');capt=[]
    def outbound(re):
        capt.append(re);return httpx.Response(200,json=holds(r)|{'signerIndex':slot})
    settings=SimpleNamespace(network='testnet11',stripe_mode='test',zkpassport_validator_urls=['https://10.77.0.'+str(i)+':9544' for i in (10,11,12)],zkpassport_validator_timeout_seconds=2)
    result=asyncio.run(coordinator.forward(slot,*op,ready(r,op),audit=False,settings=settings,row=r,client_factory=lambda s:httpx.AsyncClient(transport=httpx.MockTransport(outbound),timeout=s.zkpassport_validator_timeout_seconds),clock=lambda:r['checkedAt']+2))
    assert result[0]==200 and len(capt)==1;req=capt[0]
    assert str(req.url)=='https://'+f.HOSTS[slot]+':9544'+op[1] and req.headers[f.HEADER.decode()]==r['release'] and req.headers.get('authorization') is None
    assert req.extensions['timeout']['read']==(65 if op==f.GET else 50)
def test_reservation_bounded_by_remaining_intake():
    r=row(mode='READY');r['checkedAt']=f.SLOTS['tonight'][5]-7
    s=SimpleNamespace(network='testnet11',stripe_mode='test',zkpassport_validator_urls=['https://10.77.0.'+str(i)+':9544' for i in (10,11,12)])
    def send(req):
        assert req.extensions['timeout']['read']==7
        return httpx.Response(200,json=holds(r)|{'signerIndex':0})
    assert asyncio.run(coordinator.forward(0,*f.HOLD,encode(holds(r)),audit=False,settings=s,row=r,client_factory=lambda s:httpx.AsyncClient(transport=httpx.MockTransport(send)),clock=lambda:r['checkedAt']))[0]==200
def test_actual_mutual_tls_socket_is_required_for_field_only(tmp_path,monkeypatch):
    import datetime,ipaddress,socket,time,uvicorn
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
    now=datetime.datetime.now(datetime.timezone.utc)
    def new(name,*,issuer=None,key=None,purpose=None):
        sk=ec.generate_private_key(ec.SECP256R1());subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
        b=x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject).public_key(sk.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=2)).not_valid_after(now+datetime.timedelta(minutes=15)).add_extension(x509.BasicConstraints(ca=issuer is None,path_length=None),True)
        if purpose:b=b.add_extension(x509.ExtendedKeyUsage([purpose]),False)
        if purpose==ExtendedKeyUsageOID.SERVER_AUTH:b=b.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),False)
        cert=b.sign(key or sk,hashes.SHA256());cp=tmp_path/(name+'.crt');kp=tmp_path/(name+'.key')
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM));kp.write_bytes(sk.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        return sk,cert,str(cp),str(kp)
    key,ca,cap,_=new('disposable-ca');_,_,srv,srvkey=new('validator',issuer=ca,key=key,purpose=ExtendedKeyUsageOID.SERVER_AUTH)
    _,client,crt,ckey=new('coordinator',issuer=ca,key=key,purpose=ExtendedKeyUsageOID.CLIENT_AUTH)
    _,_,other,otherkey=new('other',issuer=ca,key=key,purpose=ExtendedKeyUsageOID.CLIENT_AUTH)
    monkeypatch.setattr(f,'TLS_PEER',client.fingerprint(hashes.SHA256()).hex())
    r=row();ordinary=FastAPI();ordinary.state.validator_ledger=ledger();ordinary.state.generation_provider=object()
    @ordinary.get(f.GET[1])
    async def original():return {'bank':'unchanged'}
    a=validator.EnrolledValidator(ordinary,SimpleNamespace(signer_index=1),load=lambda:r,clock=lambda:r['checkedAt']+1,handle=stub)
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));s.listen();port=s.getsockname()[1]
        server=uvicorn.Server(uvicorn.Config(a,host='127.0.0.1',port=port,http=validator.FieldTLSHTTP,ssl_certfile=srv,ssl_keyfile=srvkey,ssl_ca_certs=cap,ssl_cert_reqs=ssl.CERT_REQUIRED,log_level='critical',proxy_headers=False))
        th=threading.Thread(target=lambda:server.run(sockets=[s]),daemon=True);th.start()
        try:
            for _ in range(250):
                if server.started:break
                time.sleep(.01)
            assert server.started
            for cert,k,expected in ((crt,ckey,200),(other,otherkey,503)):
                context=ssl.create_default_context(cafile=cap);context.load_cert_chain(cert,k)
                with httpx.Client(verify=context,trust_env=False,timeout=4) as c:
                    u='https://127.0.0.1:'+str(port)+f.GET[1]
                    assert c.get(u).json()=={'bank':'unchanged'}
                    z=c.get(u,headers={f.HEADER.decode():r['release'],f.MODE.decode():'audit','x-forwarded-client-cert':f.TLS_PEER})
                    assert z.status_code==expected
                    if expected==200:assert z.json()['authorizationCount']==0
        finally:server.should_exit=True;th.join(5)
def test_original_coordinator_lifespan_remains_healthy_without_field_sockets(monkeypatch):
    async def ordinary(scope,receive,send):
        messages=({'type':'lifespan.startup.complete'},{'type':'lifespan.shutdown.complete'})
        for m in messages:await send(m)
    monkeypatch.delenv('LISTEN_FDS',raising=False);responses=[]
    async def send(m):responses.append(m)
    asyncio.run(coordinator.EnrolledCoordinator(ordinary,SimpleNamespace())({'type':'lifespan'},None,send))
    assert responses==[{'type':'lifespan.startup.complete'},{'type':'lifespan.shutdown.complete'}]
@pytest.mark.parametrize('external',['https://other/v1/generation/vault-card/ready','/health','/v1/generation/vault-card/ready?operation=other'])
def test_original_local_request_will_not_relay_unregistered_route(external):
    async def run():
        r=asyncio.StreamReader();r.feed_data(('GET '+external+' HTTP/1.1\r\nHost: local\r\n\r\n').encode());r.feed_eof()
        with pytest.raises(ValueError):await coordinator.read_request(r)
    asyncio.run(run())
def test_real_originals_report_only_consistent_counts_and_cannot_substitute_zero():
    r=row();clock=lambda:r['checkedAt']+5
    s=SimpleNamespace(network='testnet11',stripe_mode='test',zkpassport_validator_urls=['https://10.77.0.'+str(i)+':9544' for i in (10,11,12)])
    async def exercise(fail):
        def send(re):
            idx=f.HOSTS.index(re.url.host);assert re.headers[f.MODE.decode()]=='audit' and re.method=='GET'
            if fail and idx==0:return httpx.Response(503,json={})
            return httpx.Response(200,json=dict(release=r['release'],purchaseId=r['purchase'],batchHash=r['batch'],signerIndex=idx,reservationAuthorizations=idx,settlementAuthorizations=0,authorizationCount=idx,checkedAt=clock()))
        return await coordinator.audit_original_owners(s,load=lambda:r,clock=clock,client_factory=lambda s:httpx.AsyncClient(transport=httpx.MockTransport(send)))
    res=asyncio.run(exercise(False));assert [x['authorizationCount'] for x in res['validators']]==[0,1]
    with pytest.raises(ValueError):asyncio.run(exercise(True))
