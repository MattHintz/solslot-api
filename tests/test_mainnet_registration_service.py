"""Exercise the isolated registration service through its existing public routes."""
import time

from chia_rs import AugSchemeMPL
import httpx
import pytest
from fastapi import FastAPI

from solslot_api import mainnet_registration_service as service
from solslot_api.config import get_settings
from tests.test_generation_customer_routes import customer
from tests.test_generation_customer_routes import (
    test_native_public_registration_and_restart_without_duplicate_transaction as exercise_registration,
)
from tests.test_generation_genesis_core import core


async def browser_bootstrap(client):
    from solslot_api.mainnet_registration_csrf import READABLE
    bootstrap = await client.get('/protocol-api/mainnet/customer/registration/profile')
    assert bootstrap.status_code == 200
    client.headers['X-XSRF-TOKEN'] = client.cookies[READABLE]


@pytest.mark.asyncio
@pytest.mark.parametrize('core', ['mainnet'], indirect=True)
async def test_dedicated_service_creates_and_reopens_the_same_vault(customer, tmp_path, monkeypatch):
    context = customer
    settings = context.settings
    settings.mainnet_customer_registration_only = True
    settings.generation_customer_public_origin = 'https://solslot.com'
    settings.chia_primary_url = 'https://127.0.0.1:18555'
    settings.chia_primary_required = True
    settings.chia_primary_ca_cert_path = '/unit/node-ca.crt'
    settings.chia_primary_client_cert_path = '/unit/client.crt'
    settings.chia_primary_client_key_path = '/unit/client.key'
    settings.minting_enabled = False
    settings.protocol_fee_funding_enabled = False
    settings.generation_customer_purchase_enabled = False
    settings.generation_execution_enabled = False
    settings.generation_launch_enabled = False
    settings.generation_index_db_path = str(tmp_path / 'isolated-index.db')
    settings.generation_chain_anchor_hash = context.index.store.anchor_hash
    settings.generation_operations_db_path = str(tmp_path / 'isolated-operations.db')

    credential = tmp_path / service.FUNDING_CREDENTIAL
    credential.write_text(bytes(context.c.faucet.master_sk).hex())
    credential.chmod(0o400)
    monkeypatch.setenv('CREDENTIALS_DIRECTORY', str(tmp_path))
    monkeypatch.setattr(service, 'get_settings', lambda: settings)
    monkeypatch.setattr(service, 'get_registry', lambda: context.registry)
    monkeypatch.setattr(service, 'load_generation_read_anchor',
                        lambda _settings, include_mainnet: context.index.anchor)
    monkeypatch.setattr(service, 'create_registration_provider', lambda _: context.node)

    async def close_simulation_client():
        pass

    monkeypatch.setattr(context.node, 'close', close_simulation_client, raising=False)
    app = service.create_app()
    app.dependency_overrides[get_settings] = lambda: settings
    root = FastAPI()
    root.mount('/protocol-api/mainnet', app)
    context.app = root

    async with app.router.lifespan_context(app):
        runtime = app.state.generation_customers
        await runtime.index.run_once()
        assert runtime.profile()['registrationEnabled'] is True
        context.index, context.runtime, context.store = runtime.index, runtime, runtime.store
        context.journal, context.funding = runtime.journal, runtime.submitter.funding_store
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=root),
                        base_url='https://solslot.com', headers={'Origin': 'https://solslot.com'}) as client:
            await browser_bootstrap(client)
            context.client = client
            assert (await client.get('/protocol-api/mainnet/admin/launch/workspace')).status_code == 404
            reviews = []
            for seed in (b'a'*32, b'b'*32):
                owner = '0x'+bytes(AugSchemeMPL.key_gen(seed).get_g1()).hex()
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=root),
                                base_url=client.base_url, headers=dict(client.headers)) as new_customer:
                    await browser_bootstrap(new_customer)
                    review = await new_customer.post('/protocol-api/mainnet/customer/registration/reviews',
                        json={'generationId': settings.deployment_generation_id,
                              'owner': owner, 'authType': 'chia_bls'})
                    assert review.status_code == 200, review.text
                    reviews.append(review.json())
            assert reviews[0]['review']['fundingCoinId'] != reviews[1]['review']['fundingCoinId']
            assert reviews[0]['vaultLauncherId'] != reviews[1]['vaultLauncherId']
            runtime.store.expire_unsigned(now=int(time.time()) + 301)
            await exercise_registration(context, 'chia_bls', True, monkeypatch)
    assert app.state.generation_customers is None


@pytest.mark.asyncio
@pytest.mark.parametrize('core', ['mainnet'], indirect=True)
async def test_customer_resumes_exact_transaction_after_provider_switch(customer, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from solslot_api import mainnet_registration_provider as chain
    from solslot_api.faucet import Faucet
    from solslot_api.generation_customer_store import read_consent
    from solslot_api.generation_operations import reconcile_saved_operation
    from tests.test_generation_customer_launch import sign

    settings = customer.settings
    settings.mainnet_customer_registration_only = True
    settings.generation_customer_public_origin = 'https://solslot.com'
    settings.chia_primary_url = 'https://127.0.0.1:18555'
    settings.chia_primary_required = True
    settings.chia_primary_ca_cert_path = '/unit/node-ca.crt'
    settings.chia_primary_client_cert_path = '/unit/client.crt'
    settings.chia_primary_client_key_path = '/unit/client.key'
    settings.minting_enabled = settings.protocol_fee_funding_enabled = False
    settings.generation_customer_purchase_enabled = settings.generation_execution_enabled = settings.generation_launch_enabled = False
    settings.generation_index_db_path = str(tmp_path / 'failover-index.db')
    settings.generation_chain_anchor_hash = customer.index.store.anchor_hash
    settings.generation_operations_db_path = str(tmp_path / 'failover-operations.db')

    class Endpoint:
        def __init__(self, name, synced):
            self.primary = SimpleNamespace(provider_label=name, synced=synced, close=self.close)
            self.dispatched = []

        async def close(self):
            pass

        async def _primary_available(self):
            return self.primary.synced

        async def push_tx_confirmed_in_primary_mempool(self, bundle, **kwargs):
            self.dispatched.append(kwargs['required_spend_bundle_id'])
            return await customer.node.push_tx_confirmed_in_primary_mempool(bundle, **kwargs)

        def __getattr__(self, method):
            return getattr(customer.node, method)

    azure, coinset = Endpoint('local-full-node', True), Endpoint('coinset-fallback', True)
    now = [0]
    provider = chain.RegistrationProvider(azure, coinset, monotonic=lambda: now[0])
    async def verify_simulator_node(node, *, require_routes):
        assert node.synced

    monkeypatch.setattr(chain, 'verify_node', verify_simulator_node)
    monkeypatch.setattr(service, 'get_settings', lambda: settings)
    monkeypatch.setattr(service, 'get_registry', lambda: customer.registry)
    monkeypatch.setattr(service, 'load_generation_read_anchor', lambda *args, **kwargs: customer.index.anchor)
    monkeypatch.setattr(service, 'create_registration_provider', lambda _: provider)
    monkeypatch.setattr(service, 'registration_signer', lambda: Faucet.from_master_private_key_hex(
        bytes(customer.c.faucet.master_sk).hex(), 'mainnet',
    ))

    app = service.create_app()
    app.dependency_overrides[get_settings] = lambda: settings
    root = FastAPI()
    root.mount('/protocol-api/mainnet', app)
    async with app.router.lifespan_context(app):
        runtime = app.state.generation_customers
        await runtime.index.run_once()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=root), base_url='https://solslot.com',
                                     headers={'Origin': 'https://solslot.com'}) as client:
            await browser_bootstrap(client)
            base = '/protocol-api/mainnet/customer/registration'
            sk = AugSchemeMPL.key_gen(b'c' * 32)
            body = {'generationId': settings.deployment_generation_id}
            review = await client.post(base + '/reviews', json={**body, 'owner': '0x' + bytes(sk.get_g1()).hex(),
                                                               'authType': 'chia_bls'})
            assert review.status_code == 200, review.text
            assert provider.selected is azure
            receipt = review.json()
            path = base + '/reviews/' + receipt['registrationId']
            signed = await client.post(path + '/authorize', json={
                **body, 'signature': sign(read_consent(receipt['review']), sk),
            })
            assert signed.status_code == 200, signed.text

            azure.primary.synced = False
            now[0] = 11
            customer.node.lose_response = True
            failed = await client.post(path + '/submit', json=body)
            assert failed.status_code == 503, failed.text
            saved = (await client.get(path)).json()
            txid = saved['transactionId']
            assert txid and coinset.dispatched == [txid] and not azure.dispatched
            assert customer.node.pushes == 1

            coinset.primary.synced = False
            now[0] = 22
            still_saved = (await client.get(path)).json()
            assert still_saved['transactionId'] == txid
            assert (await client.post(path + '/submit', json=body)).status_code == 503

            azure.primary.synced = True
            now[0] = 33
            retried = await client.post(path + '/submit', json=body)
            assert retried.status_code == 200, retried.text
            assert retried.json()['transactionId'] == txid
            assert not azure.dispatched and customer.node.pushes == 1

            await customer.c.sim.farm_block()
            async with provider.registration_scope():
                await reconcile_saved_operation(runtime.journal, saved['operationId'], provider, clock=time.time)
                assert await runtime.reconcile_once() == 1
            opened = await client.post(path + '/connect', json=body)
            assert opened.status_code == 200, opened.text
            assert (await client.get(path)).json()['stage'] == 'VAULT_READY'
