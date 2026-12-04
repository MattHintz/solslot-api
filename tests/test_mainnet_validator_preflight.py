"""Only disposable, per-test keys, state, release and transport are used."""
import asyncio, json
from hashlib import sha256
from pathlib import Path

from chia_rs import AugSchemeMPL
from fastapi.testclient import TestClient
import httpx, pytest

from solslot_api.generation_preparation import SOURCE_KEYS
from solslot_api.launch_control import _source_manifest_hash
from solslot_api.mainnet_validator_preflight import build_app, validate_inputs, MAINNET_GENESIS
from solslot_puzzles.zkpassport_bridge_driver import require_genesis_validator_set
from scripts.check_mainnet_founder_validators import check, https_origin

def dump(path,value):
    raw=json.dumps(value).encode();path.write_bytes(raw);return sha256(raw).hexdigest()

@pytest.fixture
def env(tmp_path):
    p=tmp_path; keys=[]; creds=[]
    for i in range(3):
        seed=__import__('secrets').token_bytes(32)
        priv=AugSchemeMPL.key_gen(seed);keys.append(bytes(priv.get_g1()));c=p/f'fixture-{i}.seed';c.write_text(seed.hex());c.chmod(0o600);creds.append(c)
    src={k:'23'*20 for k in SOURCE_KEYS};gen='0x'+'45'*32;tag='fixture-only'
    m=dict(kind='solslot-release-source-manifest',sourceShas=src,network='mainnet',testOnly=False,releaseId=tag,generationId=gen,evmChainId=8453);m['manifestHash']=_source_manifest_hash(m)
    evidence=dump(p/'sources.json',dict(network='mainnet',testOnly=False,releaseId=tag,releaseTag=tag,completeReleaseManifest=True,releaseRefsVerified=True,sourceManifest=m,manifestHash=m['manifestHash']))
    dump(p/'release.json',dict(schemaVersion=2,protocolVersion='solslot-v2',api_commit=src['api'],protocol_commit=src['protocol']))
    v=dict(kind='solslot.mainnet.pre-genesis.validators.v1',network='mainnet',genesisChallenge=MAINNET_GENESIS,generationId=gen,releaseTag=tag,releaseEvidenceSha256=evidence,evmChainId=8453,validatorPubkeys=['0x'+k.hex() for k in keys],bridgePolicyHash='0x'+require_genesis_validator_set(keys,2).policy_hash.hex(),threshold=2)
    return p,creds,dump(p/'roster.json',v),v

def test_all_three_and_no_sign_routes(env):
    p,creds,pin,v=env
    responses=[]
    for i in range(3):
        with TestClient(build_app(p,pin,i,creds[i],p/'ledger')) as c:
            r=c.get('/health');assert r.status_code==200,r.text
            responses.append(r.json())
            for route in ['/v1/zkpassport/sign','/v1/generation/identity/sign','/v1/stripe/settlement','/openapi.json','/docs','/v1/whatever']:
                assert c.post(route,json={}).status_code==404
            assert c.post('/health',json={}).status_code==405
    async def test_probe(flip=False):
        urls=['https://10.0.1.'+str(i+1)+':9443' for i in range(3)]
        async def mock(req):
            i=urls.index(str(req.url).removesuffix('/health'))
            return httpx.Response(200,json=responses[(i+1)%3 if flip else i])
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock)) as c:
            return await check(c,validate_inputs(p,pin),urls,pin)
    assert len(asyncio.run(test_probe()))==3
    with pytest.raises(ValueError):asyncio.run(test_probe(True))

@pytest.mark.parametrize('field,wrong',[('network','testnet11'),('evmChainId',11155111),('evmChainId',1),('genesisChallenge','00'*32),('threshold',1),('releaseTag','other'),('generationId','0x'+'24'*32),('bridgePolicyHash','0x'+'99'*32)])
def test_wrong_context(env,field,wrong):
    p,_,_,v=env;v[field]=wrong;pin=dump(p/'roster.json',v)
    with pytest.raises(Exception):validate_inputs(p,pin)

def test_wrong_slot_build_or_changed_artifact(env):
    p,creds,pin,v=env
    with pytest.raises(Exception):
        with TestClient(build_app(p,pin,1,creds[0],p/'ledger')):pass
    with TestClient(build_app(p,pin,0,creds[0],p/'ledger')) as c:
        assert c.get('/health').status_code==200
        (p/'public-artifact.json').symlink_to(p/'missing');assert c.get('/health').status_code==503
        (p/'public-artifact.json').unlink()
        dump(p/'release.json',dict(schemaVersion=2,protocolVersion='solslot-v2',api_commit='14'*20,protocol_commit='23'*20))
        assert c.get('/health').status_code==503

@pytest.mark.parametrize('origin',['http://10.0.0.1','https://169.254.169.254','https://8.8.8.8','https://test.example.com','https://u@10.0.0.1','https://10.0.0.1/key'])
def test_private_tls_origins(origin):
    with pytest.raises(ValueError):https_origin(origin)

def test_unpinned_and_duplicate(env):
    p,creds,pin,v=env
    with pytest.raises(ValueError):validate_inputs(p,'0'*64)
    v['validatorPubkeys'][0]=v['validatorPubkeys'][1];pin=dump(p/'roster.json',v)
    with pytest.raises(ValueError):validate_inputs(p,pin)

def test_mutual_tls_on_real_socket(env):
    from datetime import datetime, timedelta, timezone
    import ipaddress, ssl, socket, threading, time
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    import uvicorn
    p,creds,pin,v=env
    def cert(name,issuer=None,use=None):
        key=ec.generate_private_key(ec.SECP256R1())
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
        now=datetime.now(timezone.utc)
        tpl=x509.CertificateBuilder().subject_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1))
        tpl=tpl.issuer_name(issuer[0].subject if issuer else subject).add_extension(x509.BasicConstraints(ca=issuer is None,path_length=None),critical=True)
        if use:
            tpl=tpl.add_extension(x509.ExtendedKeyUsage([use]),critical=True)
            if use==ExtendedKeyUsageOID.SERVER_AUTH:
                tpl=tpl.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False)
        c=tpl.sign(issuer[1] if issuer else key,hashes.SHA256())
        f=p/(name+".crt");f.write_bytes(c.public_bytes(serialization.Encoding.PEM))
        k=p/(name+".key");k.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        k.chmod(0o600)
        return c,key,str(f),str(k)
    ca=cert("test-ca");server=cert("test-server",ca,ExtendedKeyUsageOID.SERVER_AUTH);cl=cert("test-client",ca,ExtendedKeyUsageOID.CLIENT_AUTH)
    app=build_app(p,pin,2,creds[2],p/'ledger')
    sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1];sock.listen()
    cfg=uvicorn.Config(app,ssl_ca_certs=ca[2],ssl_certfile=server[2],ssl_keyfile=server[3],ssl_cert_reqs=ssl.CERT_REQUIRED,log_level='error')
    srv=uvicorn.Server(cfg)
    thread=threading.Thread(target=srv.run,kwargs={"sockets":[sock]},daemon=True);thread.start()
    try:
        for _ in range(100):
            if srv.started:break
            time.sleep(.05)
        assert srv.started
        url=f"https://127.0.0.1:{port}/health"
        plain=ssl.create_default_context(cafile=ca[2])
        with httpx.Client(verify=plain,trust_env=False,timeout=5) as c, pytest.raises(httpx.TransportError):
            c.get(url)
        ctx=ssl.create_default_context(cafile=ca[2]);ctx.load_cert_chain(certfile=cl[2],keyfile=cl[3])
        with httpx.Client(verify=ctx,trust_env=False,timeout=5) as c:
            r=c.get(url);assert r.status_code==200 and r.json()["publicKey"]==v["validatorPubkeys"][2]
            assert c.post(url.replace("/health","/v1/zkpassport/sign"),json={}).status_code==404
    finally:
        srv.should_exit=True;thread.join(5);sock.close()
        assert not thread.is_alive()
