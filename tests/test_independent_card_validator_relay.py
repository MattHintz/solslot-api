import httpx
import pytest
from solslot_api.vault_card_field.validator_relay import CommitteeRelay

@pytest.mark.asyncio
async def test_isolates_two_existing_transport_recipients_and_drops_client_credentials():
    calls=[]
    def capture(index):
        async def run(request):
            calls.append((index,request.method,request.url.path,request.content,dict(request.headers)))
            return httpx.Response(200,json={'signerIndex':index})
        return httpx.MockTransport(run)
    async with httpx.AsyncClient(transport=CommitteeRelay([capture(0),capture(1)])) as ingress:
        assert (await ingress.get('https://10.77.0.10:9544/v1/generation/vault-card/ready')).json()=={'signerIndex':0}
        await ingress.post('https://10.77.0.11:9544/v1/generation/vault-card/reservation',json={'original':True},headers={'authorization':'disposable','cookie':'disposable'})
        await ingress.post('https://10.77.0.10:9544/v1/generation/vault-card/settlement',json={'fixture':1})
    assert [c[0] for c in calls]==[0,1,0]
    assert 'authorization' not in calls[1][4] and 'cookie' not in calls[1][4] and calls[1][3]==b'{"original":true}'

@pytest.mark.asyncio
@pytest.mark.parametrize(('method','url'),[
    ('POST','https://10.77.0.10:9544/v1/generation/vault-card/ready'),
    ('POST','https://10.77.0.12:9544/v1/generation/vault-card/settlement'),
    ('GET','https://10.77.0.11:9544/v1/generation/vault-card/ready?other=1'),
    ('GET','https://10.77.0.11:9544/v1/generation/vault-card/%72eady'),
    ('GET','https://user:disposable@10.77.0.11:9544/v1/generation/vault-card/ready'),
    ('GET','http://10.77.0.11:9544/v1/generation/vault-card/ready'),
    ('GET','https://10.77.0.11:8796/v1/generation/vault-card/ready'),
    ('POST','https://10.77.0.11:9544/v1/generation/identity/recover')])
async def test_other_routes_do_not_contact_any_peer(method,url):
    def stop(request):pytest.fail('Different route reached a committee peer')
    async with httpx.AsyncClient(transport=CommitteeRelay([httpx.MockTransport(stop)]*2)) as c:
        with pytest.raises(httpx.RequestError):await c.request(method,url)
