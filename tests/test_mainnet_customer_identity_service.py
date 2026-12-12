from types import SimpleNamespace as NS

import httpx
import pytest
from fastapi.testclient import TestClient

from solslot_api.config import Settings, get_settings
from solslot_api import mainnet_customer_identity_service as service
from solslot_api.generation_customer_identity_runtime import CurrentCustomerIdentityRuntime
from solslot_api.generation_customer_identity_context import MainnetCustomerIdentityProfile
from tests.test_generation_customer_identity_context import profile as synthetic_profile

from tests.test_generation_customer_routes import customer
from tests.test_generation_genesis_core import core
from tests.test_genesis_customer_vaults import genesis_with_enrolled_custody_keys
from tests.test_generation_customer_purchase_native import real_synthetic_identity_policy

def settings(**changes):
    values=dict(network='mainnet',runtime_environment='test',mainnet_customer_identity_only=True,
        alpha_writes_enabled=False,minting_enabled=False,protocol_fee_funding_enabled=False,
        generation_customer_enabled=True,deployment_generation_id='0x'+'11'*32,
        vault_session_cookie_path='/protocol-api/mainnet/customer',generation_customer_public_origin='https://solslot.com',
        vault_session_jwt_secret='synthetic-owner-session-for-identity-tests')
    return Settings(_env_file=None,**(values|changes))


@pytest.mark.parametrize('flag',['mainnet_customer_registration_only','mainnet_confirmed_admin_only',
                                  'generation_customer_purchase_enabled','generation_execution_enabled'])
def test_mainnet_identity_cannot_substitute_for_another_runtime(flag):
    with pytest.raises(ValueError):settings(**{flag:True})


@pytest.mark.parametrize('enabled',[False,True])
def test_unconfigured_issuer_reports_unavailable_without_opening_other_workflows(monkeypatch,enabled):
    s=settings(generation_customer_identity_enabled=enabled)
    monkeypatch.setattr(service,'get_settings',lambda:s)
    def unexpected(*args):pytest.fail('unconfigured issuance must not open a node or a key')
    monkeypatch.setattr(service,'identity_node',unexpected)
    app=service.create_app()
    app.dependency_overrides[get_settings]=lambda:s
    with TestClient(app,base_url='https://solslot.com') as client:
        result=client.get('/customer/identity/profile')
        assert result.status_code==503 and result.json()['detail']['code']=='CURRENT_ID_UNAVAILABLE'
        assert 'no-store' in result.headers['cache-control']
        assert client.get('/customer/registration/profile').status_code==404
        assert client.get('/customer/vaults/0x'+'12'*32+'/journey').status_code==404
        public=client.get('/openapi.json')
        assert public.status_code==404


@pytest.mark.asyncio
async def test_issuer_readiness_requires_two_distinct_healthy_slots_bound_to_this_profile(monkeypatch):
    from solslot_api import validator_quorum
    doc,_=synthetic_profile()
    doc['network']='mainnet'
    profile=MainnetCustomerIdentityProfile.model_validate(doc)
    urls=[f'https://issuer-{i}.invalid' for i in range(3)]
    rt=object.__new__(CurrentCustomerIdentityRuntime)
    rt.settings=NS(zkpassport_validator_urls=urls)
    rows=[dict(status='healthy',signerIndex=i,validatorPubkey=profile.validator_public_keys[i],
               apiCommit='synthetic',protocolCommit='synthetic',network='mainnet',evmChainId=8453,
               bridgePolicyHash=profile.bridge_policy_hash,evmAddresses={},artifactReady=False,ledgerReady=True,
               currentIdentityGeneration=profile.generation_id,currentIdentityProfileHash=profile.commitment,
               currentIdentityConfigured=True) for i in range(3)]
    def get(request):
        assert request.method=='GET' and request.url.path=='/health'
        row=rows[int(request.url.host[7])]
        return httpx.Response(status_code=200,json=row)
    monkeypatch.setattr(validator_quorum,'_private_validator_client',
        lambda _:httpx.AsyncClient(transport=httpx.MockTransport(get)))
    rows[2]['network']='testnet11'
    await rt.check_mainnet_issuers(profile)
    for field,wrong in (('signerIndex',0),('currentIdentityProfileHash','0x'+'ab'*32),
                        ('currentIdentityGeneration','0x'+'ab'*32),('ledgerReady',False),
                        ('currentIdentityConfigured',False),('evmChainId',11155111)):
        prior=rows[1][field];rows[1][field]=wrong
        with pytest.raises(ValueError,match='VALIDATOR_QUORUM_UNAVAILABLE'):
            await rt.check_mainnet_issuers(profile)
        rows[1][field]=prior


@pytest.mark.asyncio
@pytest.mark.parametrize('core',[('mainnet',(2,))],indirect=True)
async def test_independent_process_restores_registration_cookie_and_reads_while_funding_is_off(customer,tmp_path,monkeypatch):
    from hashlib import sha256
    import time
    from eth_account import Account
    from eth_account.messages import encode_typed_data
    from fastapi import FastAPI
    from solslot_api.generation_customer_context import current_customer_launch_bindings
    from solslot_api.genesis_customer_vaults import GenesisCustomerVaults
    from solslot_api.mainnet_registration_csrf import MainnetRegistrationCsrf,READABLE
    p=customer
    registration=p.app.routes[-1].app
    registration.add_middleware(MainnetRegistrationCsrf,secret=p.settings.vault_session_jwt_secret)
    p.settings.generation_customer_public_origin=origin='https://solslot.com'
    p.settings.eip712_chain_id=8453
    p.runtime.genesis_vaults=GenesisCustomerVaults(p.c.prep)
    prefix='/protocol-api/mainnet'
    registry=prefix+'/customer/registration'
    founder=p.c.prep.administrators[0]
    launcher=founder.custody.launcher_id
    generation=p.settings.deployment_generation_id
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=p.app),base_url=origin,headers={'Origin':origin}) as client:
        assert (await client.get(registry+'/profile')).status_code==200
        client.headers['X-XSRF-TOKEN']=client.cookies[READABLE]
        path=registry+'/session/'+launcher
        challenge=(await client.post(path+'/challenge',json={'generationId':generation})).json()
        signature=Account.sign_message(encode_typed_data(full_message=challenge['typedData']),bytes([founder.slot])*32).signature.hex()
        assert (await client.post(path+'/connect',json={'generationId':generation,'ownerAuth':{
            'challengeId':challenge['challengeId'],'signature':'0x'+signature}})).status_code==200

        bindings=current_customer_launch_bindings(p.settings,p.index,now=int(time.time()))
        doc,_=synthetic_profile()
        doc.update(network='mainnet',generationId=generation,preparationManifest=p.c.prep.manifest_hash,
            poolLauncherId='0x'+bindings.pool_launcher.hex(),vaultModuleHash='0x'+bindings.vault_module.hex(),
            bridgePolicyHash=p.c.prep.bridge_policy_hash)
        pins=MainnetCustomerIdentityProfile.model_validate(doc).require_native(bindings)
        profile_path=tmp_path/'native-profile.json'
        profile_path.write_text(pins.model_dump_json(by_alias=True))
        configured=settings(deployment_generation_id=generation,generation_customer_identity_enabled=True,
            generation_customer_identity_profile_path=str(profile_path),
            generation_customer_identity_profile_hash='0x'+sha256(profile_path.read_bytes()).hexdigest(),
            vault_session_jwt_secret=p.settings.vault_session_jwt_secret,
            generation_customer_db_path=p.store.path,generation_operations_db_path=p.journal.path,
            vault_registry_path=p.registry._store.path,generation_index_db_path=str(tmp_path/'id-index'),
            zkpassport_ledger_db_path=str(tmp_path/'id-enrollments'),generation_customer_identity_funding_db_path=str(tmp_path/'id-fees'),
            generation_chain_anchor_hash=p.index.store.anchor_hash,generation_preparation_path=p.settings.generation_preparation_path,
            generation_preparation_hash=p.settings.generation_preparation_hash)
        async def verify(node,*,require_routes):
            assert node is p.node and require_routes is False
        async def noop():pass
        monkeypatch.setattr(service,'get_settings',lambda:configured)
        monkeypatch.setattr(service,'get_registry',lambda:p.registry)
        monkeypatch.setattr(service,'identity_node',lambda _:p.node)
        monkeypatch.setattr(service,'verify_node',verify)
        monkeypatch.setattr(service,'load_generation_read_anchor',lambda *args,**kwargs:p.index.anchor)
        monkeypatch.setattr(p.node,'primary',p.node,raising=False)
        monkeypatch.setattr(p.node,'start',noop,raising=False)
        monkeypatch.setattr(p.node,'close',noop,raising=False)
        # No real external verifier poll is performed with the synthetic profile.
        async def unavailable(self,*args):raise ValueError('CURRENT_ID_COMPATIBILITY_UNAVAILABLE')
        monkeypatch.setattr(CurrentCustomerIdentityRuntime,'refresh_compatibility',unavailable)
        app=service.create_app()
        app.dependency_overrides[get_settings]=lambda:configured
        leaf=prefix+'/customer/identity'
        root=FastAPI();root.mount(prefix,app)
        async with app.router.lifespan_context(app), httpx.AsyncClient(transport=httpx.ASGITransport(app=root),
                base_url=origin,headers={'Origin':origin},cookies=client.cookies) as issuer:
            assert app.state.generation_customers is not p.runtime
            assert app.state.generation_customers.faucet is None and app.state.generation_customers.submitter is None
            status=await issuer.get(leaf+'/profile')
            assert status.status_code==200,status.text
            assert status.json()['profileHash']==pins.commitment
            assert not status.json()['enrollmentEnabled'] and not status.json()['stampEnabled']
            vault=leaf+'/enrollments/'+launcher
            owner=await issuer.get(vault+'/session')
            assert owner.status_code==200 and owner.json()['network']=='mainnet' and owner.json()['scope']=='vault'
            assert (await issuer.get(vault)).json()['detail']['code']=='CURRENT_ID_NOT_STARTED'
            assert (await issuer.post(vault,json={'generationId':generation})).status_code==403
            blocked=await issuer.post(vault,json={'generationId':generation},headers={'X-XSRF-TOKEN':client.cookies[READABLE]})
            assert blocked.status_code==503 and blocked.json()['detail']['code']=='CURRENT_ID_STAMP_FEE_AUTHORITY_UNAVAILABLE'
            assert not app.state.generation_customer_identity.ledger.all_enrollments()
            assert p.node.pushes==0


@pytest.mark.asyncio
async def test_readiness_uses_only_reviewed_confirmed_unreserved_coins_and_rechecks_cache():
    import asyncio
    from chia_rs import Coin
    from chia_rs.sized_bytes import bytes32
    from chia_rs.sized_ints import uint64
    doc,_=synthetic_profile()
    doc['network']='mainnet'
    profile=MainnetCustomerIdentityProfile.model_validate(doc)
    row=profile.bridge_coins[0]
    bridge=Coin(bytes32.from_hexstr(row.parent_id),bytes32.from_hexstr(profile.bridge_policy_hash),uint64(1))
    fee=Coin(bytes32(b'f'*32),bytes32(b'p'*32),uint64(40))
    fee_id='0x'+fee.name().hex()
    used=set();seen=[];now=[100];held_fees=set()
    rt=object.__new__(CurrentCustomerIdentityRuntime)
    rt.authority=NS(fee_coin_ids=(fee_id,),funding_puzzle_hash='0x'+fee.puzzle_hash.hex(),maximum_fee_parent_mojos=40)
    rt._capacity_lock=asyncio.Lock();rt._capacity=None;rt.clock=lambda:now[0]
    rt.ledger=NS(enrollment_bridge_coin_ids=lambda:used)
    rt.funding_store=object()
    def choose(rows,*,min_amount,max_amount):
        assert min_amount==1 and max_amount==40
        return next((r for r in rows if '0x'+Coin.from_json_dict(r['coin']).name().hex() not in held_fees),None)
    rt.fee_submitter=NS(faucet=NS(select_coin=choose))
    records={}
    async def read(identity):
        seen.append(identity)
        return records.get(identity)
    rt.customers=NS(provider=NS(get_coin_record_by_name_primary=read))
    def record(coin):return {'coin':coin.to_json_dict(),'confirmed_block_index':2,'spent_block_index':0,'spent':False}
    records[fee_id]=record(fee)
    assert not await rt.has_enrollment_capacity(profile)
    records[row.coin_id]=record(bridge);now[0]+=16
    assert await rt.has_enrollment_capacity(profile)
    reads=len(seen);used.add(row.coin_id)
    assert not await rt.has_enrollment_capacity(profile) and len(seen)==reads
    used.clear();held_fees.add(fee_id)
    assert not await rt.has_enrollment_capacity(profile) and len(seen)==reads
    held_fees.clear()
    for changed in (dict(confirmed_block_index=0), dict(spent=True,spent_block_index=3), dict(coin=fee.to_json_dict())):
        records[row.coin_id]=record(bridge)|changed;now[0]+=16
        assert not await rt.has_enrollment_capacity(profile)
    records[row.coin_id]=record(bridge)
    for changed in (dict(confirmed_block_index=0),dict(spent=True,spent_block_index=3),dict(coin=bridge.to_json_dict())):
        records[fee_id]=record(fee)|changed;now[0]+=16
        assert not await rt.has_enrollment_capacity(profile)
    assert set(seen)=={coin.coin_id for coin in profile.bridge_coins}|{fee_id}
