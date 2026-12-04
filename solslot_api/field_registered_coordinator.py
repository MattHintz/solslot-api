"""Own the two narrowly scoped field UDS inside the already enrolled Azure API application."""
import asyncio,hashlib,json,os,pwd,socket,ssl,struct,time
from contextlib import asynccontextmanager
import h11
from . import field_registration as f

FDS=('/run/solslot-field-card-r1/validator-0.sock','/run/solslot-field-card-r1/validator-1.sock')
async def forward(slot,method,path,raw,*,audit,settings,row,client_factory,clock=time.time):
    f.check(row,method,path,raw,clock(),audit=audit)
    if slot not in (0,1) or settings.network!='testnet11' or settings.stripe_mode!='test' or tuple(settings.zkpassport_validator_urls)!=tuple('https://10.77.0.'+str(i)+':9544' for i in (10,11,12)):raise ValueError('Original committee registration differs')
    headers={f.HEADER.decode():row['release'],'accept':'application/json'}
    if audit:headers[f.MODE.decode()]='audit'
    if method=='POST':headers['Content-Type']='application/json'
    _,_,_,_,_,last,native,end=f.terms(row,clock())
    bound = min(65 if method=='GET' else 50, (end if method=='GET' else (last if (method,path)==f.HOLD else native))-clock())
    if bound<=0:raise ValueError('Field deadline elapsed')
    async with asyncio.timeout(bound), client_factory(settings) as client:
        url='https://'+f.HOSTS[slot]+':9544'+path
        async with client.stream(method,url,content=raw if method=='POST' else None,headers=headers,
                                 follow_redirects=False,timeout=bound) as response:
            if response.status_code not in (200,403,404,409,503):raise ValueError('Unconfirmed original committee response')
            body=bytearray()
            async for b in response.aiter_bytes():
                if len(body)+len(b)>131072:raise ValueError('Oversized original response')
                body.extend(b)
            if response.status_code!=200:return response.status_code,b'{"detail":"FIELD_VALIDATOR_UNAVAILABLE"}'
            answer=f.document(body)
            if audit:
                if (answer.get('release'),answer.get('purchaseId'),answer.get('batchHash'),answer.get('signerIndex'))!=(row['release'],row['purchase'],row['batch'],slot):raise ValueError('Different committee response')
            elif (answer.get('signerIndex')!=slot or (method,path) in (f.GET,f.HOLD) and (answer.get('purchaseId'),answer.get('batchHash'),answer.get('releaseId'))!=(row['purchase'],row['batch'],row['release'])):raise ValueError('Different named peer or order')
            return 200,bytes(body)

def owned_fds():
    if os.environ.get('LISTEN_PID')!=str(os.getpid()) or os.environ.get('LISTEN_FDS')!='2':raise ValueError('Two enrolled systemd sockets required')
    names=os.environ.get('LISTEN_FDNAMES','').split(':')
    if set(names)!={'field-validator-0','field-validator-1'}:raise ValueError('Unregistered descriptors')
    result=[]
    try:
        for i,path in enumerate(FDS):
            s=socket.fromfd(3+names.index('field-validator-'+str(i)),socket.AF_UNIX,socket.SOCK_STREAM);result.append(s)
            if s.getsockname()!=path or not s.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN):raise ValueError('Unexpected activation socket')
        return result
    except BaseException:
        for s in result:s.close()
        raise

async def read_request(rd):
    conn=h11.Connection(h11.SERVER,max_incomplete_event_size=8192);request=None;data=bytearray()
    async with asyncio.timeout(8):
        while True:
            event=conn.next_event()
            if event is h11.NEED_DATA:
                chunk=await rd.read(32768)
                if not chunk:raise ValueError('Incomplete local request')
                conn.receive_data(chunk)
            elif isinstance(event,h11.Request):
                if request is not None:raise ValueError('More than one request')
                req=(event.method.decode('ascii'),event.target.decode('ascii'))
                if req not in f.METHODS:raise ValueError('Unknown operation')
                headers=list(event.headers)
                if any(k in (b'authorization',b'cookie',f.HEADER,b'transfer-encoding') for k,v in headers):raise ValueError('Authority cannot be supplied by caller')
                flags=[v for k,v in headers if k==f.MODE]
                if flags not in ([],[b'audit']):raise ValueError('Unknown inspection')
                request=(*req,bool(flags))
            elif isinstance(event,h11.Data):
                if len(data)+len(event.data)>262144:raise ValueError('Local message too large')
                data.extend(event.data)
            elif isinstance(event,h11.EndOfMessage):
                if request is None or conn.trailing_data[0]:raise ValueError('Ambiguous local operation')
                return (*request,bytes(data))
            else:raise ValueError('Unexpected local event')

async def serve_peer(rd,wr,index,settings,*,load=f.registered,client_factory=None):
    status=503;body=b'{"detail":"FIELD_VALIDATOR_UNAVAILABLE"}'
    try:
        sock=wr.get_extra_info('socket')
        _,uid,_=struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
        if uid!=pwd.getpwnam('solslot-field-worker').pw_uid:raise ValueError('Unauthorized local worker')
        method,path,audit,raw=await read_request(rd)
        if client_factory is None:
            from solslot_api.validator_quorum import _private_validator_client
            client_factory=_private_validator_client
        status,body=await forward(index,method,path,raw,audit=audit,settings=settings,row=load(),client_factory=client_factory)
    except Exception:
        pass
    finally:
        try:
            wr.write(('HTTP/1.1 %s Response\r\nContent-Type: application/json\r\nCache-Control: private, no-store\r\nConnection: close\r\nContent-Length: %d\r\n\r\n'%(status,len(body))).encode()+body)
            await wr.drain()
        finally:wr.close();await wr.wait_closed()


async def audit_original_owners(settings,*,load=f.registered,client_factory=None,clock=time.time):
    row=load()
    if client_factory is None:
        from solslot_api.validator_quorum import _private_validator_client
        client_factory=_private_validator_client
    async def one(slot):
        status,body=await forward(slot,*f.GET,b'',audit=True,settings=settings,row=row,client_factory=client_factory,clock=clock)
        if status!=200:raise ValueError('Named validator did not report')
        record=f.document(body)
        fields={'release','purchaseId','batchHash','signerIndex','reservationAuthorizations','settlementAuthorizations','authorizationCount','checkedAt'}
        if set(record)!=fields or any(type(record[k]) is not int or record[k]<0 for k in ('reservationAuthorizations','settlementAuthorizations','authorizationCount','checkedAt')) or record['reservationAuthorizations']+record['settlementAuthorizations']!=record['authorizationCount'] or not 0<=clock()-record['checkedAt']<75:raise ValueError('Inconsistent count from original holder')
        return record
    records=await asyncio.gather(one(0),one(1))
    return dict(state='ORIGINAL_VALIDATOR_ORDER_AUDIT',action=f.ACTION,network='testnet11',release=row['release'],purchase=row['purchase'],checkedAt=int(clock()),validators=records)
async def report_audit(settings):
    while True:
        try:
            evidence=await audit_original_owners(settings)
            # Existing service journal receives only the exact counts, timestamps and public references.
            print(json.dumps(evidence,sort_keys=True,separators=(',',':')),flush=True)
        except Exception:
            pass
        await asyncio.sleep(55)

class EnrolledCoordinator:
    """The public bank boundary is unchanged. Only the original process owns the two private sockets."""
    def __init__(self,ordinary,settings):
        self.ordinary,self.settings=ordinary,settings
        self.selected_browser=os.getenv('SOLSLOT_REGISTER_ON_DEMAND_BROWSER')=='1'
        if self.selected_browser:
            from .field_registered_browser import install_inside_original
            from .vault_card_field.original_service_sockets import with_original_socket
            install_inside_original();self.ordinary=with_original_socket(ordinary,'session',settings=settings)
    async def __call__(self,scope,receive,send):
        if scope['type']=='http' and self.selected_browser:
            from .field_registered_browser import HOOK,original_field_event
            if scope['path']==HOOK:return await original_field_event(scope,receive,send)
        if scope['type']!='lifespan':return await self.ordinary(scope,receive,send)
        servers=[];sockets=[];audit=[]
        async def close():
            while audit:
                task=audit.pop();task.cancel()
                try:await task
                except asyncio.CancelledError:pass
            while servers:
                srv=servers.pop();srv.close();await srv.wait_closed()
            while sockets:sockets.pop().close()
        async def original_send(event):
            if event['type']=='lifespan.startup.complete':
                try:
                    sockets.extend(owned_fds())
                    for i,s in enumerate(sockets):
                        async def offer(r,w,index=i):await serve_peer(r,w,index,self.settings)
                        servers.append(await asyncio.start_unix_server(offer,sock=s))
                    audit.append(asyncio.create_task(report_audit(self.settings)))
                except (ValueError,OSError,RuntimeError):
                    # Ordinary bank uptime remains independent; no field receiver is ready.
                    await close()
            elif event['type']=='lifespan.shutdown.complete':await close()
            await send(event)
        try:await self.ordinary(scope,receive,original_send)
        finally:await close()
