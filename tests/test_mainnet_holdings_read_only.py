"""Real simulated Mainnet-spend evidence and private owner sessions; no network, keys or write endpoints."""
from contextlib import asynccontextmanager
import pytest
import httpx
from copy import deepcopy
from chia.types.blockchain_format.program import Program
from chia_rs import AugSchemeMPL
from chia_rs.sized_bytes import bytes32
from eth_account import Account
from eth_account.messages import encode_typed_data

from tests.test_generation_customer_routes import customer
from tests.test_generation_genesis_core import core
from tests.test_genesis_customer_vaults import genesis_with_enrolled_custody_keys
from solslot_api.genesis_customer_vaults import GenesisCustomerVaults
from solslot_api.collection_store import get_collection_store
from solslot_api.generation_customer_portfolio import read_current_portfolio
from solslot_api.generation_customer_portfolio_routes import holdings_router


@pytest.mark.parametrize('core',[('mainnet',(2,))],indirect=True)
@pytest.mark.asyncio
async def test_mainnet_owner_sees_existing_10000_sgt_and_unissued_assets_are_zero_only_after_full_read(customer, monkeypatch):
    p=customer
    p.runtime.genesis_vaults=GenesisCustomerVaults(p.c.prep)
    p.settings.eip712_chain_id=8453
    # Mount the same factory as production. Only its funded chain, keys, settings
    # and receipts come from the private, disposable Chia simulator fixture.
    from solslot_api import mainnet_registration_service as service
    from solslot_api.config import get_settings
    from solslot_api.mainnet_registration_csrf import READABLE
    from solslot_api.credential_auth import VAULT_SESSION_COOKIE
    p.settings.generation_customer_public_origin='https://solslot.com'
    p.client.base_url='https://solslot.com'
    p.client.headers['Origin']=p.settings.generation_customer_public_origin
    monkeypatch.setattr(service,'get_settings',lambda:p.settings)
    app=service.create_app()
    app.state.registration_provider=p.node
    app.state.generation_customers=p.runtime
    app.dependency_overrides[get_settings]=lambda:p.settings
    p.app.routes[-1].app=app
    profile=await p.client.get(p.customer_path+'/registration/profile')
    assert profile.status_code==200 and profile.headers['x-solslot-http-boundary']=='xsrf-v1'
    p.client.headers['X-XSRF-TOKEN']=p.client.cookies[READABLE]
    def no_collection_db():pytest.fail('Mainnet private GET cannot open a mutable collection store')
    app.dependency_overrides[get_collection_store]=no_collection_db
    entered=[]
    @asynccontextmanager
    async def pinned():
        entered.append(True)
        try: yield
        finally: entered.pop()
    monkeypatch.setattr(p.node,'registration_scope',pinned,raising=False)
    async def unspent(puzzle, *, include_spent=False,require_complete=False):
        assert include_spent is False and entered and require_complete
        return [r.to_json_dict() for r in await p.c.client.get_coin_records_by_puzzle_hash(
            bytes32.from_hexstr(puzzle),include_spent_coins=False)]
    monkeypatch.setattr(p.node,'get_coin_records_by_puzzle_hash_primary',unspent,raising=False)
    pushes, selections = p.node.pushes,p.node.selections
    def no_spending(*args,**kwargs): raise AssertionError('Read-only portfolio cannot sign, fund, or submit')
    monkeypatch.setattr(p.runtime.faucet, 'sign_delegated_spend', no_spending)
    monkeypatch.setattr(p.runtime.submitter,'submit',no_spending,raising=False)
    assert [(r.path,r.methods) for r in holdings_router.routes]==[('/customer/vaults/{launcher}/journey', {'GET'})]
    generation={'generationId':p.settings.deployment_generation_id}
    holders=p.c.prep.administrators[:2]  # Base and native Chia
    for i,holder in enumerate(holders):
        launcher=holder.custody.launcher_id
        path=p.customer_path+'/vaults/'+launcher+'/journey'
        login=p.customer_path+'/registration/session/'+launcher
        other=path.replace(launcher,holders[1-i].custody.launcher_id)
        missing = await p.client.get(path)
        assert missing.status_code==401 and 'no-store' in missing.headers['cache-control']
        challenge=await p.client.post(login+'/challenge',json=generation)
        assert challenge.status_code==200,challenge.text
        ch=challenge.json()
        if holder.custody_auth_type==1:
            message=Program.to(('Chia Signed Message',bytes.fromhex(ch['messageHex'][2:]))).get_tree_hash()
            signature='0x'+bytes(AugSchemeMPL.sign(p.c.native_keys[holder.slot],message)).hex()
        else:
            signature='0x'+Account.sign_message(encode_typed_data(full_message=ch['typedData']),bytes([holder.slot])*32).signature.hex()
        signed=(await p.client.post(login+'/connect',json={**generation,'ownerAuth':{'challengeId':ch['challengeId'],'signature':signature}}))
        assert signed.status_code==200,signed.text
        header=signed.headers['set-cookie'].lower()
        assert all(x in header for x in ['secure','httponly','samesite=strict','max-age=900','path='+p.customer_path])
        assert 'domain=' not in header
        other_owner=await p.client.get(other)
        assert other_owner.status_code==403 and 'no-store' in other_owner.headers['cache-control']
        r=await p.client.get(path)
        assert r.status_code==200,r.text
        assert r.headers['cache-control']=='private, no-store' and r.headers['x-solslot-http-boundary']=='xsrf-v1' and 'set-cookie' not in r.headers
        v=r.json()
        assert v['network']=='mainnet' and v['verification']['generationId']==generation['generationId']
        assert v['vault']['launcherId']==launcher and v['balances']['sgtMojos']=='10000'
        assert v['balances']['sgtLockedMojos']==v['balances']['solsMojos']=='0'
        assert v['holdings']==[] and v['verification']['mintedDeedsChecked']==0
        assert all(not entry['available'] and entry['state']=='NOT_YET_AVAILABLE' for entry in v['capabilities'].values())
        assert (await p.client.post(path,json={})).status_code==405
        assert (await p.client.post(path.removesuffix('journey')+'deed-swaps/'+launcher+'/prepare',json={})).status_code==404
        assert (await p.client.get(path.replace('/mainnet/','/next/'))).status_code==404
        async def offline(*args,**kwargs): raise OSError('test chain offline')
        async def timeout(*args,**kwargs): raise httpx.ReadTimeout('synthetic provider timeout')
        async def wrong_network():
            return {'network_name':'mainnet','genesis_challenge':'00'*32,'network_prefix':'xch'}
        for method, fault in [('get_coin_records_by_puzzle_hash_primary',offline),('get_coin_records_by_puzzle_hash_primary',timeout),('get_network_info_primary',wrong_network)]:
            with monkeypatch.context() as m:
                m.setattr(p.node,method,fault)
                bad=await p.client.get(path)
                assert bad.status_code==503 and bad.json()['detail']['code']=='CURRENT_PORTFOLIO_UNAVAILABLE'
                assert 'balances' not in bad.json() and 'holdings' not in bad.json() and 'retry-after' in bad.headers
        with monkeypatch.context() as m:
            m.setattr(p.index, 'verified', False)
            unavailable=await p.client.get(path)
            assert unavailable.status_code==503 and 'balances' not in unavailable.json()
            assert 'no-store' in unavailable.headers['cache-control'] and 'retry-after' in unavailable.headers
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=p.app),base_url=p.client.base_url) as stranger:
            token=p.client.cookies.get(VAULT_SESSION_COOKIE)
            assert token
            bearer=await stranger.get(path,headers={'Authorization': 'Bearer '+token})
            assert bearer.status_code==401 and 'balances' not in bearer.json()
        assert (await p.client.get(path)).status_code==200
        snapshot=deepcopy(p.runtime.current_vault_snapshot(launcher))
        snapshot['generationId']='0x'+'ab'*32
        with pytest.raises(ValueError,match='generation'):
            await read_current_portfolio(snapshot=snapshot,evidence=p.index.evidence,sgt_bindings=p.index.anchor.issuance.bindings(),
                provider=p.node,expected_network='mainnet',metadata_for_edition=lambda _:pytest.fail('unexpected'))
        assert (await p.client.get(path)).json()['balances']['sgtMojos']=='10000'
        assert (await p.client.post(p.customer_path+'/registration/session/disconnect',json=generation)).status_code==200
    assert (p.node.pushes,p.node.selections)==(pushes,selections)


@pytest.mark.asyncio
@pytest.mark.parametrize('document',[{}, {'success':False,'coin_records':[]}, {'success':True}, {'success':True,'coin_records':None}, {'success':True,'coin_records':{}}, {'success':True,'coin_records':[]}])
async def test_only_an_explicit_successful_empty_chain_read_means_zero(document,monkeypatch):
    from unittest.mock import AsyncMock
    from solslot_api.coinset_client import CoinsetClient
    from solslot_api.mainnet_registration_provider import RegistrationCoinset
    for cls in (CoinsetClient,RegistrationCoinset):
        node=cls('https://unused.invalid')
        read=AsyncMock(return_value=document)
        monkeypatch.setattr(node,'_post',read)
        try:
            if document=={'success':True,'coin_records':[]}:
                assert await node.get_coin_records_by_puzzle_hash('0x'+'01'*32,require_complete=True)==[]
            else:
                with pytest.raises(ValueError,match='complete'):
                    await node.get_coin_records_by_puzzle_hash('0x'+'01'*32,require_complete=True)
            read.assert_awaited_once_with('/get_coin_records_by_puzzle_hash',{'puzzle_hash':'0x'+'01'*32,'include_spent_coins':False})
        finally:
            await node.close()

def test_actual_isolated_registration_factory_has_just_one_vault_reader(monkeypatch):
    from solslot_api import mainnet_registration_service as service
    from types import SimpleNamespace
    monkeypatch.setattr(service, 'get_settings', lambda: SimpleNamespace(vault_session_jwt_secret='local-test-only'))
    app = service.create_app()
    actual = {k: set(v) for k, v in app.openapi()['paths'].items() if k.startswith('/customer/vaults/')}
    assert actual == {'/customer/vaults/{launcher}/journey': {'get'}}


@pytest.mark.asyncio
@pytest.mark.parametrize('core', ['mainnet'], indirect=True)
async def test_registered_owner_holdings_recovers_cold_and_expired_custody(customer, monkeypatch):
    from asyncio import gather
    from unittest.mock import AsyncMock
    from tests.test_generation_customer_portfolio import connected

    p = customer
    p.app.routes[-1].app.include_router(holdings_router)
    registration = await connected(p)
    identity, launcher = registration['registrationId'], registration['vaultLauncherId']
    assert p.runtime.genesis_launcher(launcher) is None
    path = p.customer_path+'/vaults/'+launcher+'/journey'

    async def unspent(puzzle, *, include_spent, require_complete):
        assert not include_spent and require_complete
        return [r.to_json_dict() for r in await p.c.client.get_coin_records_by_puzzle_hash(
            bytes32.from_hexstr(puzzle), include_spent_coins=False)]
    monkeypatch.setattr(p.node,'get_coin_records_by_puzzle_hash_primary',unspent,raising=False)
    pushes, selections = p.node.pushes,p.node.selections
    observe = AsyncMock(wraps=p.runtime.observe_current_vault)
    monkeypatch.setattr(p.runtime, 'observe_current_vault', observe)

    warm = await p.client.get(path)
    assert warm.status_code == 200, warm.text
    # Isolated customer with no issued assets. Even these zero balances require a full native read.
    assert warm.json()['balances']['solsMojos'] == warm.json()['balances']['sgtMojos'] == '0'
    assert warm.json()['holdings'] == []
    observe.assert_not_awaited()
    _, digest = p.runtime.verified_observations.pop(identity)
    other = path.replace(launcher, '0x'+'6b'*32)
    assert (await p.client.get(other)).status_code == 403
    observe.assert_not_awaited()
    first, second = await gather(p.client.get(path), p.client.get(path))
    for result in (first,second):
        assert result.status_code == 200, result.text
        assert result.json()['vault'] == warm.json()['vault']
        assert result.json()['balances'] == warm.json()['balances']
        assert not result.headers.get('set-cookie')
    observe.assert_awaited_once_with(identity)
    # A cold or expired observation is reconstructed from the real confirmed creation and custody.
    observe.reset_mock()
    p.runtime.verified_observations[identity] = (int(p.runtime.clock())-61,digest)
    assert (await p.client.get(path)).status_code == 200
    observe.assert_awaited_once_with(identity)
    p.runtime.verified_observations.clear()
    observe.reset_mock()
    with monkeypatch.context() as m:
        m.setattr(p.node,'get_coin_record_by_name_primary',AsyncMock(return_value=None))
        unavailable = await p.client.get(path)
        assert unavailable.status_code == 503
        assert unavailable.json()['detail']['code'] == 'CURRENT_PORTFOLIO_UNAVAILABLE'
        assert 'balances' not in unavailable.json()
        assert unavailable.headers['Retry-After'] == '30'
    assert identity not in p.runtime.verified_observations
    observe.assert_awaited_once_with(identity)
    assert (await p.client.post(p.customer_path+'/session/disconnect',json={'generationId':p.settings.deployment_generation_id})).status_code == 200
    observe.reset_mock()
    assert (await p.client.get(path)).status_code == 401
    observe.assert_not_awaited()
    assert (p.node.pushes,p.node.selections) == (pushes,selections)
