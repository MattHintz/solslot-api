"""A second deployment of the real app after a separately verified simulator genesis."""
import importlib.util
import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32

from solslot_api import config,mainnet_card_reconciliation as service,mainnet_card_buyer_request as intake
from solslot_api.credential_auth import issue_vault_session
from solslot_api.generation_storage import GenerationStorageError,connect_generation_sqlite
from solslot_api.payment_purchase_store import get_payment_purchase_store
from solslot_api.vault_card_store import VaultCardStore
from .test_vault_card_mainnet_consensus import digest,hex_id,WHEN


async def buyer_intake_after_genesis(settings,primary,prior,tip,user,monkeypatch,tmp_path):
    scope=dict(schemaVersion='solslot.vault-card-release.v2',network='mainnet',mode='live',accountId=prior.account_id,
               generationId=prior.generation_id,generationAnchorHash=prior.generation_anchor_hash,
               technologyFeePuzzleHash=prior.technology_fee_puzzle_hash,primaryProceedsPuzzleHash=prior.primary_proceeds_puzzle_hash,
               collectionId=prior.collection_id,editionId=hex_id(digest('edition')),metadataRoot=hex_id(digest('metadata')),
               vaultLauncherId=prior.vault_launcher_id,deedLauncherIds=prior.deed_launcher_ids,originalCoinIds=prior.original_coin_ids,
               authorizationNonce=hex_id(digest('authorization')),batchNonce=hex_id(digest('reader nonce')),signerIndices=[0,1],
               validFrom=WHEN-2,expiresAt=prior.expires_at,credentialPolicyVersion=prior.policy_version,
               maximumFeePerStageMojos=prior.maximum_fee_per_stage_mojos,maximumTotalFeeMojos=prior.maximum_total_fee_mojos)
    path=tmp_path/'buyer-approved-scope'
    path.write_text(json.dumps(scope));path.chmod(0o600)
    frame=dict(mainnet_card_buyer_intake_only=True,vault_card_webhook_key_file=None,stripe_restricted_key_file=None,
               vault_card_release_file=str(path),vault_card_release_sha256='0x'+sha256(path.read_bytes()).hexdigest())
    # The two services share only the original generation-bound order journal in deployment.
    journal=tmp_path/'buyer'/'stripe-card-mainnet'
    frame.update(payment_purchase_db_path=str(journal/'orders.sqlite3'),stripe_delivery_db_path=str(journal/'delivery.sqlite3'))
    s=config.Settings.model_validate({**settings.model_dump(),**frame})
    for invalid in ({'stripe_restricted_key_file':str(tmp_path/'key')},{'vault_card_webhook_key_file':str(tmp_path/'wh')},
                    {'mainnet_card_owner_receipts_enabled':False},{'vault_card_release_sha256':None}):
        with pytest.raises(ValueError):
            config.Settings.model_validate({**s.model_dump(),**invalid})
    o=replace(prior,release_id=s.vault_card_release_sha256,session_id=None,payment_intent_id=None,session_expires_at=None)
    monkeypatch.setattr(config,'get_settings',lambda:s)
    spec=importlib.util.spec_from_file_location('solslot_api._isolated_buyer_intake',Path(service.__file__).with_name('app.py'))
    http=importlib.util.module_from_spec(spec);spec.loader.exec_module(http)
    monkeypatch.setattr(http,'create_chia_provider',lambda _:primary)
    monkeypatch.setattr(intake,'time',SimpleNamespace(time=lambda:WHEN+3))
    async with http.lifespan(http.app):
        app=http.app
        native=app.state.mainnet_card_intake
        # No simulated identity/basket is published by this synthetic test's confirmed generation.
        # Restrict doubles to chain reads; run real scope, HMAC session, original offer and both durable stores.
        tip.coin=Coin(digest('custody parent'),digest('custody puzzle'),1)
        o=replace(o,vault_coin_id=hex_id(tip.coin.name()))
        tip.stamp_coin_id=digest('stamp');tip.bridge_coin_id=digest('bridge');tip.stamp_height=12
        custody=app.state.mainnet_receipt_custody
        monkeypatch.setattr(custody,'current',AsyncMock(return_value=tip))
        inventory=SimpleNamespace(registry=SimpleNamespace(state=SimpleNamespace(pause_mask=0)))
        evidence=SimpleNamespace(order=o,vault=tip,inventory=SimpleNamespace(evidence=inventory))
        monkeypatch.setattr(native,'from_primary',AsyncMock(return_value=evidence))
        stage=AsyncMock(return_value=('AVAILABLE',None))
        monkeypatch.setattr(native,'stage',stage)
        monkeypatch.setattr(intake,'current_evidence_unchanged',AsyncMock(return_value=True))
        def credential(who):
            return {'Authorization':'Bearer '+issue_vault_session(s,who,scope='vault')[0],'Origin':'https://solslot.com'}
        auth=credential(user)
        url=f'/customer/purchases/{o.vault_launcher_id}/card/{o.collection_id}/request'
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://solslot.com') as api:
            await verify_customer_login(api,app,s,tip,o.vault_launcher_id)
            assert (await api.get(url)).status_code==401
            assert (await api.get(url,headers=credential(replace(user,owner_key=hex_id(digest('wrong')))))).status_code==403
            assert (await api.get(url.replace(o.collection_id,hex_id(digest('wrong'))),headers=auth)).status_code==404
            assert (await api.post('/stripe/vault-card/webhook')).status_code==404
            review=await api.get(url,headers=auth)
            assert review.status_code==200,review.text
            x=review.json()
            assert (x['state'],x['amountMinor'],x['deedLauncherIds'],x['paymentAvailable'],x['reservationConfirmed'],x['reservationRequested'])==('REVIEW',606000,list(o.deed_launcher_ids),False,False,False)
            cmd=dict(purchaseId=x['purchaseId'],batchHash=x['batchHash'],intent='prepare')
            async def send(body,headers=auth):
                return await api.post(url,json=body,headers=headers)
            assert (await send(cmd,{**auth,'Origin':'https://other.invalid'})).status_code==403
            assert (await send({**cmd,'amountMinor':1})).status_code==400
            assert (await send({**cmd,'batchHash':hex_id(digest('wrong'))})).status_code==409
            assert (await send({**cmd,'intent':'checkout'})).status_code==409
            inventory.registry.state.pause_mask=8
            assert (await send(cmd)).status_code==409
            inventory.registry.state.pause_mask=0
            stage.return_value=('PENDING',None)
            assert (await send(cmd)).status_code==409
            stage.return_value=('AVAILABLE',None)
            with service.journals(s,app.state.generation_admission):
                assert VaultCardStore(s.payment_purchase_db_path).get(o.purchase_id) is None
                with pytest.raises(GenerationStorageError): connect_generation_sqlite(s.stripe_delivery_db_path)
            saved=await send(cmd)
            assert saved.status_code==200,saved.text
            assert saved.json()['reservationRequested'] and not saved.json()['reservationConfirmed'] and not saved.json()['paymentAvailable']
            again=await send(cmd)
            assert again.status_code==200 and again.json()==saved.json()
            with service.journals(s,app.state.generation_admission):
                assert VaultCardStore(s.payment_purchase_db_path).get(o.purchase_id)==o
                retained=get_payment_purchase_store(s.payment_purchase_db_path).get(o.purchase_id)
                assert retained.purchase_artifact==o.batch and retained.deed_launcher_ids==o.deed_launcher_ids
                assert retained.inventory_state=='UNRESERVED'
            from .mainnet_card_hosted_rehearsal import rehearse
            await rehearse(settings,s,primary,o,tip,evidence,auth,monkeypatch,tmp_path)
            app.state.generation_admission.snapshot=None
            assert (await send(cmd)).status_code==503


async def verify_customer_login(api,app,s,tip,vault):
    from chia_rs import AugSchemeMPL
    from eth_account import Account
    from eth_account.messages import encode_typed_data
    from eth_keys import keys
    from secrets import token_bytes
    from solslot_api.credential_auth import MAINNET_BUYER_COOKIE,credential_bls_signing_digest
    from solslot_puzzles.generation_vault import vault_inner
    from solslot_puzzles.vault_driver import AUTH_TYPE_BLS, AUTH_TYPE_SECP256K1,one_leaf_merkle_root
    from solslot_api.mainnet_card_receipts import full_session
    generation={'generationId':s.deployment_generation_id}
    assert (await api.get('/customer/session/profile')).json()=={
        'schema':'solslot.mainnet-buyer-session.v1','network':'mainnet','generationId':s.deployment_generation_id,
        'evmChainId':8453,'walletTypes':['chia_bls','evm']}
    path=f'/customer/session/{vault}/'
    h={'Origin':'https://solslot.com'}
    assert (await api.post(path+'challenge',json=generation)).status_code==403
    assert (await api.post(path+'challenge',headers=h,json={'generationId':hex_id(digest('wrong'))})).status_code==409
    assert (await api.post(path+'challenge?returnTo=https://example.invalid',headers=h,json=generation)).status_code==400
    assert (await api.post(path.replace(vault,hex_id(digest('unrelated vault')))+'challenge',headers=h,json=generation)).status_code==404
    prior=tip.inner
    for scheme in ('chia_bls','evm'):
        if scheme=='chia_bls':
            secret=AugSchemeMPL.key_gen(token_bytes(32));key=bytes(secret.get_g1());auth=AUTH_TYPE_BLS
        else:
            secret=Account.create();key=keys.PrivateKey(secret.key).public_key.to_compressed_bytes();auth=AUTH_TYPE_SECP256K1
        tip.inner=vault_inner(network='mainnet',vault_launcher_id=tip.launcher,owner_pubkey=key,auth_type=auth,
                              members_merkle_root=one_leaf_merkle_root(key),pool_launcher_id=digest('pool'),
                              identity_attest_root=digest('root'),zkpassport_bridge_policy_hash=digest('bridge'))
        ch=await api.post(path+'challenge',json=generation,headers=h)
        assert ch.status_code==200,ch.text
        got=ch.json()
        assert got['action']=='session_login' and got['authType']==scheme and got['vaultLauncherId']==vault
        def sign(secret):
            if scheme=='chia_bls':
                live=app.state.mainnet_buyer_sessions.get_owner_challenge(got['challengeId'])
                sig=bytes(AugSchemeMPL.sign(secret,credential_bls_signing_digest(s,live)))
            else:
                assert got['typedData']['domain']['chainId']==8453
                sig=bytes(Account.sign_message(encode_typed_data(full_message=got['typedData']),secret.key).signature)
            return {**generation,'ownerAuth':{'challengeId':got['challengeId'],'signature':'0x'+sig.hex()}}
        other=AugSchemeMPL.key_gen(token_bytes(32)) if scheme=='chia_bls' else Account.create()
        assert (await api.post(path+'connect',json=sign(other),headers=h)).status_code==403
        command=sign(secret)
        result=await api.post(path+'connect',json=command,headers=h)
        assert result.status_code==200,result.text
        a=result.json()
        assert (a['scope'],a['network'],a['vaultLauncherId'],a['generationId'],a['authType'])==('vault','mainnet',vault,s.deployment_generation_id,scheme)
        signed=result.headers['set-cookie']
        assert all(v in signed for v in (MAINNET_BUYER_COOKIE,'HttpOnly','Secure','SameSite=strict','Path=/protocol-api/mainnet'))
        from starlette.requests import Request
        session=full_session(s,Request({'type':'http','headers':[(b'cookie',signed.split(';')[0].encode())]}),vault)
        assert session['authType']==scheme
        assert (await api.post(path+'connect',json=command,headers=h)).status_code==409
        assert 'Max-Age=0' in (await api.post(path+'disconnect',headers=h,json=generation)).headers['set-cookie']
    tip.inner=prior
