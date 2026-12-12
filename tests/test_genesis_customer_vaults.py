"""Original Mainnet custody vaults can reopen, without a second launch or administrator access."""
import pytest
from chia.types.blockchain_format.program import Program
from chia_rs import AugSchemeMPL
from eth_account import Account
from eth_account.messages import encode_typed_data

from tests.test_generation_customer_routes import customer
from tests.test_generation_genesis_core import core
from solslot_api.genesis_customer_vaults import GenesisCustomerVaults
from solslot_api.generation_genesis_core import MainnetGenerationLaunchArtifact


@pytest.fixture(autouse=True)
def genesis_with_enrolled_custody_keys(monkeypatch):
    from tests import test_generation_genesis_launch as fixture
    from solslot_api import mainnet_reserve_identity as cash
    original = fixture.launch_artifact
    def make(c, *, mainnet=False):
        if not mainnet: return original(c)
        return MainnetGenerationLaunchArtifact.model_validate({
            **original(c).model_dump(mode='json', by_alias=True),
            'network':'mainnet','defaultVotingSeconds':259200,
            'primaryPaymentProfile':cash.PROFILE,'reserveSettlementAsset':cash.CHIA_CAT,
            'dailyPublicKeys':[admin.custody_owner_public_key for admin in c.prep.administrators]})
    monkeypatch.setattr(fixture, 'launch_artifact', make)


@pytest.mark.parametrize('core',[('mainnet',(2,))],indirect=True)
@pytest.mark.asyncio
async def test_original_three_reopen_without_retail_creation_or_permissions(customer, monkeypatch):
    p=customer
    rt=p.runtime
    rt.genesis_vaults=GenesisCustomerVaults(p.c.prep)
    base=p.customer_path+'/registration'
    generation={'generationId':p.settings.deployment_generation_id}
    p.settings.eip712_chain_id=8453
    for admin in p.c.prep.administrators:
        auth='chia_bls' if admin.custody_auth_type==1 else 'evm'
        owner=admin.wallet.removeprefix('chia_bls:')
        lid=admin.custody.launcher_id
        session=base+'/session/'+lid
        body=dict(owner=owner,authType=auth)
        row=await p.client.get(base+'/lookup',params=body)
        assert row.status_code==200, row.text
        assert row.json()['vault']['vaultLauncherId']==lid
        assert row.json()['vault']['origin']=='GENESIS'
        assert row.json()['vault']['requiresOwnerSignIn'] is True
        vault=rt.genesis_launcher(lid)
        assert p.registry.get(vault.launcher) is None
        assert (await p.client.post(base+'/reviews',json={**body,**generation})).status_code==409
        assert not p.store.held_funding_ids() and not p.store.confirmed_registrations()
        assert (await p.client.get(session)).status_code==401
        assert (await p.client.get(base+'/session')).status_code==401
        challenge=await p.client.post(session+'/challenge',json=generation)
        assert challenge.status_code==200,challenge.text
        ch=challenge.json()
        if auth=='chia_bls':
            message=Program.to(('Chia Signed Message',bytes.fromhex(ch['messageHex'][2:]))).get_tree_hash()
            good='0x'+bytes(AugSchemeMPL.sign(p.c.native_keys[admin.slot],message)).hex()
            bad='0x'+bytes(AugSchemeMPL.sign(AugSchemeMPL.key_gen(b'q'*32),message)).hex()
        else:
            msg=encode_typed_data(full_message=ch['typedData'])
            good='0x'+Account.sign_message(msg,bytes([admin.slot])*32).signature.hex()
            bad='0x'+Account.sign_message(msg,b'q'*32).signature.hex()
        def signed(sig):
            return {**generation,'ownerAuth':{'challengeId':ch['challengeId'],'signature':sig}}
        assert (await p.client.post(session+'/connect',json=signed(bad))).status_code==403
        signed_in=await p.client.post(session+'/connect',json=signed(good))
        assert signed_in.status_code==200,signed_in.text
        assert signed_in.json()['scope']=='vault'
        assert (await p.client.post(session+'/connect',json=signed(good))).status_code==409
        state=await p.client.get(session)
        assert state.status_code==200,state.text
        state=state.json()
        assert state['origin']=='GENESIS' and len(state['registrationId']) == 66 and not p.store.has_registration(state['registrationId'])
        assert state['vault']['currentCoinId']=='0x'+vault.initial.name().hex()
        assert state['vault']['identityVerified'] is False
        assert state['owner'].lower()==owner.lower()
        resumed=await p.client.get(base+'/session')
        assert resumed.status_code==200 and resumed.json()['registrationId']==state['registrationId']
        assert resumed.json()['vault']['currentCoinId']==state['vault']['currentCoinId']
        assert 'no-store' in resumed.headers['Cache-Control'] and 'Cookie' in resumed.headers['Vary']
        from solslot_api.generation_customer_identity_runtime import CurrentCustomerIdentityRuntime
        identity=object.__new__(CurrentCustomerIdentityRuntime)
        identity.customers=rt;identity.settings=p.settings
        native,initial=await identity.observed_origin(lid)
        assert native.coin==vault.initial and initial==vault.initial and not native.identity_verified
        assert (await p.client.post(base+'/session/disconnect',json=generation)).status_code==200
        # Lose the optional projection, then reconstruct from the pinned manifest+chain.
        rt.genesis_vaults=GenesisCustomerVaults(p.c.prep)
        assert p.registry.remove(vault.launcher)
        assert (await p.client.post(session+'/challenge',json=generation)).status_code==200
        assert p.registry.get(vault.launcher).owner_pubkey==vault.public_key
        assert p.store.confirmed_owner(owner,auth) is None
    # Unrelated wallets follow normal registration. No synthetic creation receipts.
    lookup=await p.client.get(base+'/lookup',params={'owner':Account.from_key(b'u'*32).address,'authType':'evm'})
    assert lookup.json()['vault'] is None
    assert p.node.pushes==0 and not p.store.held_funding_ids()
    # If any origin evidence disappears, never offer a second vault or sign anyone in.
    rt.genesis_vaults=GenesisCustomerVaults(p.c.prep)
    member=p.c.prep.administrators[1]
    async def missing(*args):
        return {'success':True,'coin_record':None}
    monkeypatch.setattr(p.node,'get_coin_record_by_name_primary',missing)
    req={'owner':member.custody_owner_public_key,'authType':'chia_bls'}
    failed=await p.client.get(base+'/lookup',params=req)
    assert failed.status_code==503 and failed.json()['detail']['code']=='CUSTOMER_REGISTRATION_TEMPORARILY_UNAVAILABLE'
    assert (await p.client.post(base+'/reviews',json={**generation,**req})).status_code==409
    assert (await p.client.post(base+'/session/'+member.custody.launcher_id+'/challenge',json=generation)).status_code==503
    assert p.node.pushes==0
    # A wrong-shaped chain response is also temporary and may never mean “new wallet”.
    async def malformed(*args):
        raise KeyError('coin')
    monkeypatch.setattr(p.node,'get_coin_record_by_name_primary',malformed)
    again=await p.client.get(base+'/lookup',params=req)
    assert again.status_code==503 and again.json()['detail']['code']=='CUSTOMER_REGISTRATION_TEMPORARILY_UNAVAILABLE'


@pytest.mark.parametrize('network', [None, 'testnet11'])
def test_genesis_index_is_never_consulted_outside_mainnet(network):
    from types import SimpleNamespace
    from solslot_api.generation_customer_runtime import GenerationCustomerRuntime
    runtime=GenerationCustomerRuntime.__new__(GenerationCustomerRuntime)
    runtime.settings=SimpleNamespace(**({'network':network} if network else {}))
    # Neither lookup may access a production manifest from an unbound or staging runtime.
    runtime.genesis_vaults=object()
    assert runtime.genesis_launcher('0x'+'03'*32) is None
    assert runtime.genesis_owner('0x'+'01'*20,'evm') is None
