"""Mainnet gift HTTP, native stamped custody, exact BLS signatures and durable recovery.

The native transfer fixture supplies a synthetic issuance projection and enrolled
records. Singleton launches, identity bridges, deed lineage, wallet signatures,
mempool admission and confirmed outputs execute on real Mainnet-domain SpendSim.
The separate service test exercises the real generation-index startup.
"""
import asyncio
from copy import deepcopy
import json
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace as NS
import time

import httpx
import pytest
from fastapi import FastAPI
from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.types.coin_spend import CoinSpend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import AugSchemeMPL, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint32, uint64
from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE, genesis_challenge_for_network
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_vault import vault_module
from solslot_puzzles.testing import holder_resale_fixture as native
from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault

from solslot_api import credential_auth
from solslot_api import protocol_admission
from solslot_api import mainnet_customer_gift_service as service
from solslot_api import mainnet_customer_token_service as token_service
from solslot_api.config import Settings, get_settings
from solslot_api.generation_customer_launch import CustomerLaunchBindings
from solslot_api.generation_customer_runtime import GenerationCustomerRuntime
from solslot_api.generation_customer_vault import resolve_native_identity_vault
from solslot_api.generation_storage import connect_generation_sqlite
from solslot_api.mainnet_registration_csrf import MainnetRegistrationCsrf, READABLE, HTTP_ONLY
from solslot_api.vault_token_support import hx
from solslot_api.verified_holder_gift import GiftDesk
from solslot_api.verified_holder_gift_chain import GiftChain
from solslot_api.verified_holder_gift_evidence import configured_journals, require_native_deed, PurchaseEvidenceUnavailable, FiatDeedRestricted
from solslot_api.verified_holder_gift_journal import GiftJournal
from tests.test_generation_customer_routes import customer
from tests.test_generation_genesis_core import core
from tests.test_genesis_customer_vaults import genesis_with_enrolled_custody_keys


def settings(**updates):
    values = dict(network='mainnet', runtime_environment='test', mainnet_customer_gifts_only=True,
        generation_customer_enabled=True, deployment_generation_id='0x'+'17'*32,
        alpha_writes_enabled=False, minting_enabled=False, protocol_fee_funding_enabled=False,
        vault_session_cookie_path='/protocol-api/mainnet/customer',
        vault_session_jwt_secret='synthetic-mainnet-gift-owner-cookie-signing-key',
        generation_customer_public_origin='https://solslot.com', verified_holder_gifts_enabled=True)
    return Settings(_env_file=None, **(values | updates))


def purchase_journal(path, generation, network='mainnet'):
    path.parent.mkdir(parents=True, exist_ok=True)
    with connect_generation_sqlite(path, generation_id=generation, generation_network=network,
            allow_mainnet=network=='mainnet') as db:
        db.execute('CREATE TABLE vault_card_orders(purchase_id TEXT PRIMARY KEY,release_id TEXT NOT NULL UNIQUE,document TEXT NOT NULL)')
    return path


@pytest.mark.parametrize('flag', ['mainnet_customer_registration_only', 'mainnet_customer_identity_only',
    'mainnet_customer_tokens_only', 'mainnet_founder_enrollment_only', 'mainnet_confirmed_admin_only',
    'alpha_writes_enabled', 'generation_customer_identity_enabled', 'generation_customer_purchase_enabled',
    'generation_execution_enabled', 'generation_launch_enabled', 'minting_enabled', 'protocol_fee_funding_enabled',
    'vault_token_sends_enabled'])
def test_gift_profile_rejects_other_process_authorities(flag):
    with pytest.raises(ValueError):
        settings(**{flag:True})


def test_exact_gift_routes_and_private_journal_scope(monkeypatch, tmp_path):
    configured = settings()
    monkeypatch.setattr(service, 'get_settings', lambda:configured)
    app = service.create_app()
    base = '/customer/vaults/{launcher}/deed-gifts'
    assert {path:set(methods) for path,methods in app.openapi()['paths'].items()} == {
        base:{'get','post'}, base+'/{operation}':{'get'}, base+'/{operation}/export':{'get'},
        base+'/{operation}/signatures':{'post'}, base+'/{operation}/decline':{'post'}, base+'/{operation}/submit':{'post'}}
    for field,value in [('vault_session_cookie_secure',False),('vault_session_jwt_secret','short'),
            ('vault_session_cookie_path','/protocol-api'),('generation_customer_public_origin','https://else.invalid')]:
        with pytest.raises(ValueError):
            service.validate_profile(configured.model_copy(update={field:value}))
    path = tmp_path/'gifts.sqlite'
    GiftJournal(path, generation=configured.deployment_generation_id)
    assert path.stat().st_mode & 0o777 == 0o600
    for scope in [dict(network='testnet11',generation=configured.deployment_generation_id),
            dict(network='mainnet',generation='0x'+'18'*32)]:
        with pytest.raises(ValueError):
            GiftJournal(path, **scope)
    legacy = tmp_path/'legacy.sqlite'
    with sqlite3.connect(legacy) as db:db.execute('CREATE TABLE holder_gift(id TEXT)')
    legacy.chmod(0o600)
    with pytest.raises(ValueError, match='unbound'):
        GiftJournal(legacy, generation=configured.deployment_generation_id)


def test_purchase_coverage_never_treats_missing_wrong_scope_or_fiat_receipts_as_clear(tmp_path):
    generation='0x'+'17'*32; deed='0x'+'23'*32
    primary=purchase_journal(tmp_path/'primary.sqlite',generation)
    recovery=purchase_journal(tmp_path/'recovery.sqlite',generation)
    paths=(primary,recovery)
    cfg=NS(payment_purchase_db_path=str(primary),verified_holder_gift_purchase_journals=[str(p) for p in paths])
    assert configured_journals(cfg)==paths
    require_native_deed(paths,deed,generation)
    cfg.verified_holder_gift_purchase_journals=[str(recovery)]
    with pytest.raises(PurchaseEvidenceUnavailable):configured_journals(cfg)
    with pytest.raises(PurchaseEvidenceUnavailable):require_native_deed((primary,tmp_path/'missing.sqlite'),deed,generation)
    assert not (tmp_path/'missing.sqlite').exists()
    with pytest.raises(PurchaseEvidenceUnavailable):require_native_deed(paths,deed,'0x'+'19'*32)
    alias=tmp_path/'alias.sqlite'; os.link(primary,alias)
    with pytest.raises(PurchaseEvidenceUnavailable):require_native_deed((primary,alias),deed,generation)
    with sqlite3.connect(recovery) as db:
        db.execute('INSERT INTO vault_card_orders VALUES(?,?,?)',('expired-card','kept-recovery',json.dumps({
            'network':'mainnet','generation_id':generation,'deed_launcher_ids':[deed],'state':'refunded'})))
    with pytest.raises(FiatDeedRestricted):require_native_deed(paths,deed,generation)
    with sqlite3.connect(recovery) as db:
        db.execute('UPDATE vault_card_orders SET document=?',(json.dumps({'deed_launcher_ids':['not-a-deed']}),))
    with pytest.raises(PurchaseEvidenceUnavailable):require_native_deed(paths,None,generation)


@pytest.mark.parametrize('profile', ['gift', 'token'])
def test_customer_process_refuses_hardlinked_owned_and_shared_stores(tmp_path, profile):
    generation = '0x'+'17'*32
    shared = [tmp_path/name for name in ('customers.sqlite', 'operations.sqlite', 'registry.sqlite')]
    for path in shared:
        path.touch()
    journal = purchase_journal(tmp_path/'purchases.sqlite', generation)
    index = tmp_path/'index.sqlite'
    owned = tmp_path/'owned.sqlite'
    cfg = NS(deployment_generation_id=generation,
        generation_customer_db_path=str(shared[0]), generation_operations_db_path=str(shared[1]),
        vault_registry_path=str(shared[2]), generation_index_db_path=str(index),
        payment_purchase_db_path=str(journal), verified_holder_gift_purchase_journals=[str(journal)],
        verified_holder_gift_db_path=str(owned), vault_token_db_path=str(owned))
    admit = service.admitted_paths if profile == 'gift' else token_service.admitted_paths
    admit(cfg)
    os.link(shared[0], owned)
    with pytest.raises(ValueError, match='SEPARATE_JOURNALS_REQUIRED'):
        admit(cfg)
    owned.unlink()
    os.link(journal if profile == 'gift' else shared[2], index)
    with pytest.raises(ValueError, match='SEPARATE_JOURNALS_REQUIRED'):
        admit(cfg)


class NativeNode:
    def __init__(self, sim, client):
        self.sim,self.client=sim,client
        self.config=NS(network='mainnet',primary_required=True)
        self.seen=set();self.pushes=0;self.lose_ack=False;self.hide=None

    async def get_network_info_primary(self):
        return dict(network_name=self.config.network,genesis_challenge=hx(MAINNET_GENESIS_CHALLENGE),network_prefix='xch')

    async def get_blockchain_state_primary(self):
        record=await self.client.get_block_record_by_height(self.sim.block_height)
        return {'success':True,'blockchain_state':{'sync':{'synced':True,'sync_mode':False},
            'peak':{'height':int(self.sim.block_height),'header_hash':hx(record.header_hash)}}}

    async def get_fee_estimate(self, *, target_times, cost=None, spend_bundle=None, require_primary=False):
        assert require_primary and target_times==[300] and (cost is None)!=(spend_bundle is None)
        return dict(target_times=[300],estimates=[0],full_node_synced=True,peak_height=int(self.sim.block_height),
            mempool_size=int(self.sim.mempool_manager.mempool.total_mempool_cost()),
            mempool_max_size=int(self.sim.mempool_manager.mempool.mempool_info.max_size_in_cost),
            last_peak_timestamp=int(self.sim.timestamp),node_time_utc=int(self.sim.timestamp))

    async def get_coin_record_by_name_primary(self, identity):
        if identity==self.hide:return None
        record=await self.client.get_coin_record_by_name(bytes32.from_hexstr(identity))
        return record.to_json_dict() if record else None

    async def get_coin_records_by_parent_ids_primary(self, identities, include_spent=False):
        return [row.to_json_dict() for row in await self.client.get_coin_records_by_parent_ids(
            [bytes32.from_hexstr(i) for i in identities],include_spent_coins=include_spent)]

    async def get_puzzle_and_solution_primary(self, identity, height):
        result=await self.client.get_puzzle_and_solution(bytes32.from_hexstr(identity),uint32(height))
        return result.to_json_dict() if result else None

    async def get_pending_spends_primary(self, identity):
        return any(hx(coin.name())==identity for tx in self.seen
            if (bundle:=self.sim.mempool_manager.get_spendbundle(tx)) is not None for coin in bundle.removals())

    async def observe_exact_protocol_bundle(self, raw):
        bundle=WalletSpendBundle.from_json_dict(raw)
        exact=self.sim.mempool_manager.get_spendbundle(bundle.name())
        if exact is not None:
            assert bytes(exact)==bytes(bundle)
            return {'status':'MEMPOOL'}
        return None

    async def push_tx_confirmed_in_primary_mempool(self, raw, *, required_coin_id, required_spend_bundle_id, **kwargs):
        bundle=WalletSpendBundle.from_json_dict(raw)
        assert hx(bundle.name())==required_spend_bundle_id and required_coin_id in {hx(c.name()) for c in bundle.removals()}
        assert await self.client.push_tx(bundle)==(MempoolInclusionStatus.SUCCESS,None)
        self.seen.add(bundle.name());self.pushes+=1
        if self.lose_ack:raise RuntimeError('Synthetic acknowledgement lost after native acceptance')
        return {'status':'MEMPOOL'}


def wallet_signature(review, key, network='mainnet'):
    signatures=[]
    for wire in review['wallet_request']['coin_spends']:
        coin=wire['coin']
        spend=CoinSpend.from_json_dict(dict(coin=dict(parent_coin_info=coin['parentCoinInfo'],
            puzzle_hash=coin['puzzleHash'],amount=int(coin['amount'])),puzzle_reveal=wire['puzzleReveal'],solution=wire['solution']))
        for public,message in pkm_pairs_for_conditions_dict(conditions_dict_for_solution(spend.puzzle_reveal,spend.solution,1_500_000_000),
                spend.coin,genesis_challenge_for_network(network)):
            signatures.append(AugSchemeMPL.sign(key,message))
    return hx(bytes(AugSchemeMPL.aggregate(signatures)))


@pytest.mark.asyncio
@pytest.mark.parametrize('outcome',['confirmed','lost_ack','expired'])
async def test_native_two_owner_gift_http_signatures_restart_and_exact_recovery(tmp_path,monkeypatch,outcome):
    async with native.verified_sale_fixture(network='mainnet') as (sim,client,vaults,deed,keys,_):
        sim.pass_time(uint64(int(time.time())-int(sim.timestamp)));await sim.farm_block()
        monkeypatch.setattr(protocol_admission, 'time', NS(time=lambda:sim.timestamp))
        generation=hx(native.b32(17));launchers=[hx(v.launcher_id) for v in vaults];owners=[hx(bytes(k.get_g1())) for k in keys]
        node=NativeNode(sim,client)
        binding=CustomerLaunchBindings(native.b32(17),native.b32(2),native.b32(15),
            bytes32(list(vaults[0].inner.uncurry()[1].as_iter())[5].as_atom()),vault_module('mainnet').get_tree_hash(),network='mainnet')
        mint=object.__new__(GenerationMint);object.__setattr__(mint,'launcher_id',deed.mint_launcher_id)
        issued=NS(coin=deed.coin,terms=NS(deed_launcher_id=deed.launcher_id))
        history=NS(state=mint,transitions=[NS(edition=1,before=NS(inventories=lambda _:[issued]))])
        index=NS(evidence=NS(economic_components={'mint':history}))
        s=settings(deployment_generation_id=generation)
        scoped=NS(network='mainnet',generation_id=generation)
        runtime=GenerationCustomerRuntime(settings=s,index=index,provider=node,store=scoped,journal=scoped,registry=None,clock=lambda:sim.timestamp)
        snapshots={}
        async def observed(launcher):
            current=await resolve_native_identity_vault(bindings=binding,launcher=bytes32.from_hexstr(launcher),provider=node)
            public=list(current.inner.uncurry()[1].as_iter())[1].as_atom()
            snapshot=dict(schema='solslot.current-customer-session.v1',network='mainnet',generationId=generation,
                vaultLauncherId=launcher,owner=hx(public),ownerPublicKey=hx(public),authType='chia_bls',
                p2VaultPuzzleHash=hx(puzzle_hash_for_p2_vault(current.launcher)),vault=current.public())
            snapshots[launcher]=snapshot
            return snapshot
        monkeypatch.setattr(runtime,'observed_registered_snapshot',observed)
        monkeypatch.setattr(runtime,'current_vault_snapshot',lambda launcher:snapshots[launcher])
        class Chain(GiftChain):
            def bindings(self):return binding.validate()
            async def ready(self):
                await self.native.require_network()
                await self.native.timing()
                return binding.generation
        journals=tuple(purchase_journal(tmp_path/name,generation) for name in ('primary.sqlite','recovery.sqlite'))
        chain=Chain(runtime,journals,clock=lambda:sim.timestamp)
        path=tmp_path/'gifts.sqlite'
        records=[NS(launcher_id=v.launcher_id,owner_pubkey=bytes(k.get_g1()),auth_type=1,owner_evm_address=None)
                 for v,k in zip(vaults,keys)]
        monkeypatch.setattr(credential_auth,'require_vault_record',lambda launcher:records[launchers.index(launcher)])
        tokens=[credential_auth.issue_vault_session(s,credential_auth.VerifiedOwner(owner,'chia_bls',record))[0]
                for owner,record in zip(owners,records)]
        monkeypatch.setattr(service,'get_settings',lambda:s)
        app=service.create_app();app.dependency_overrides[get_settings]=lambda:s
        app.state.generation_customers=runtime
        def reopen():app.state.verified_holder_gifts=GiftDesk(GiftJournal(path,generation=generation),chain)
        reopen()
        root=FastAPI();root.mount('/protocol-api/mainnet',app)
        bases=['/protocol-api/mainnet/customer/vaults/'+launcher+'/deed-gifts' for launcher in launchers]
        csrf=MainnetRegistrationCsrf(app,secret=s.vault_session_jwt_secret).boundary
        binding_cookie='73'*32;token=csrf.issue(binding_cookie)
        def headers(i):
            return {'Origin':'https://solslot.com','X-XSRF-TOKEN':token,
                'Cookie':f'{credential_auth.VAULT_SESSION_COOKIE}={tokens[i]}; {HTTP_ONLY}={binding_cookie}; {READABLE}={token}'}
        body=dict(recipientVaultId=launchers[1],deedId=hx(deed.launcher_id),requestKey='mainnet-gift-request-001')
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=root),base_url='https://solslot.com') as web:
            book=await web.get(bases[0],headers=headers(0))
            assert book.status_code==200 and book.json()['available'] and book.json()['supportedAuthTypes']==['chia_bls'],book.text
            assert (await web.get(bases[0],headers={'Authorization':'Bearer '+tokens[0]})).status_code==401
            assert (await web.get(bases[0],headers=headers(1))).status_code==403
            for changes,head in [({},headers(0)|{'Origin':'https://wrong.invalid'}),({},headers(0)|{'X-XSRF-TOKEN':'wrong'}),
                    ({'priceMojos':'1'},headers(0)),({'networkFeeMojos':'1'},headers(0))]:
                bad=await web.post(bases[0],json=body|changes,headers=head)
                assert bad.status_code in (403,422),bad.text
            same=await web.post(bases[0],json=body|{'recipientVaultId':launchers[0]},headers=headers(0))
            assert same.status_code==409,same.text
            with sqlite3.connect(journals[1]) as db:
                db.execute('INSERT INTO vault_card_orders VALUES(?,?,?)',('refunded','retained',json.dumps({
                    'generation_id':generation,'network':'mainnet','deed_launcher_ids':[body['deedId']]})))
            restricted=await web.post(bases[0],json=body,headers=headers(0))
            assert restricted.status_code==409 and restricted.json()['detail']['code']=='GIFT_DEED_IN_FIAT_RECOVERY'
            with sqlite3.connect(journals[1]) as db:db.execute('DELETE FROM vault_card_orders')
            created=await web.post(bases[0],json=body,headers=headers(0))
            assert created.status_code==200,created.text
            sender=created.json();identity=sender['id'];q=sender['summary']
            assert q['network']=='mainnet' and q['priceMojos']==q['networkFeeMojos']=='0'
            assert q['expiresAt']==q['timestamp']+120
            assert (await web.post(bases[0],json=body,headers=headers(0))).json()['id']==identity
            changed=await web.post(bases[0],json=body|{'deedId':hx(native.b32(99))},headers=headers(0))
            assert changed.status_code==409
            assert app.state.verified_holder_gifts.j.held(identity)=={q['senderVaultCoinId'],q['deedCoinId']}
            recipient=(await web.get(bases[1]+'/'+identity,headers=headers(1))).json()
            good=[wallet_signature(v,k) for v,k in zip((sender,recipient),keys)]
            wrong=wallet_signature(sender,keys[0],'testnet11')
            denied=await web.post(bases[0]+'/'+identity+'/signatures',json={'aggregateSignature':wrong},headers=headers(0))
            assert denied.status_code==409,denied.text
            assert app.state.verified_holder_gifts.j.read(identity)['sender_sig'] is None and node.pushes==0
            # The recipient signs first: their own input becomes reserved only after their approval.
            accepted=await web.post(bases[1]+'/'+identity+'/signatures',json={'aggregateSignature':good[1]},headers=headers(1))
            assert accepted.status_code==200,accepted.text
            assert app.state.verified_holder_gifts.j.held(identity)=={q['senderVaultCoinId'],q['recipientVaultCoinId'],q['deedCoinId']}
            reopen()
            accepted=await web.post(bases[0]+'/'+identity+'/signatures',json={'aggregateSignature':good[0]},headers=headers(0))
            assert accepted.status_code==200 and accepted.json()['state']=='ready_to_submit',accepted.text
            # A second worker that saw an unsigned row cannot expire the now-sealed bundle.
            stale_reader=GiftJournal(path,generation=generation)
            stale_reader.observe(identity,'expired')
            assert stale_reader.read(identity)['state']=='ready_to_submit' and len(stale_reader.held(identity))==3
            assert (await web.post(bases[0]+'/'+identity+'/signatures',json={'aggregateSignature':good[0]},headers=headers(0))).status_code==200
            assert (await web.post(bases[0]+'/'+identity+'/decline',json={},headers=headers(0))).status_code==409
            assert node.pushes==0
            retained=app.state.verified_holder_gifts.j.read(identity)['signed'];reopen()
            s.verified_holder_gifts_enabled=False
            exported=await web.get(bases[0]+'/'+identity+'/export',headers=headers(0))
            assert exported.status_code==200 and exported.json()['signedOffer'],exported.text
            assert (await web.post(bases[0]+'/'+identity+'/submit',json={},headers=headers(0))).status_code==503
            assert app.state.verified_holder_gifts.j.read(identity)['signed']==retained and node.pushes==0
            if target:=os.environ.get('SOLSLOT_GIFT_BROWSER_FIXTURE'):
                from solslot_puzzles.verified_gift_file import inspect_verified_gift
                assert inspect_verified_gift(exported.json()['signedOffer'],sender,exported.json()['spendBundleId'],network='mainnet')
                sessions=[dict(await observed(launcher),walletSource='sage',sessionExpiresAt=int(time.time())+900) for launcher in launchers]
                Path(target).write_text(json.dumps(dict(sessions=sessions,reviews=[sender,recipient],
                    signatures=good,wrongNetworkSignature=wrong,export=exported.json()),sort_keys=True,indent=2)+'\n')
            s.verified_holder_gifts_enabled=True
            if outcome=='expired':
                sim.pass_time(uint64(121));await sim.farm_block()
                expired=await web.get(bases[0]+'/'+identity,headers=headers(0))
                assert expired.status_code==200 and expired.json()['state']=='expired',expired.text
                assert not app.state.verified_holder_gifts.j.held(identity)
                assert (await web.post(bases[0]+'/'+identity+'/submit',json={},headers=headers(0))).status_code==409
                assert app.state.verified_holder_gifts.j.read(identity)['signed']==retained and node.pushes==0
                return
            node.lose_ack=outcome=='lost_ack'
            result=await web.post(bases[0]+'/'+identity+'/submit',json={},headers=headers(0))
            assert result.status_code==(503 if node.lose_ack else 200),result.text
            assert node.pushes==1 and len(app.state.verified_holder_gifts.j.held(identity))==3
            reopen();node.lose_ack=False
            recovered=await web.get(bases[1]+'/'+identity,headers=headers(1))
            assert recovered.status_code==200 and recovered.json()['state']=='submitted' and recovered.json()['submissionVerified'],recovered.text
            assert (await web.post(bases[0]+'/'+identity+'/submit',json={},headers=headers(0))).status_code==200
            assert node.pushes==1 and app.state.verified_holder_gifts.j.read(identity)['signed']==retained
            await sim.farm_block()
            confirmed=await web.get(bases[0]+'/'+identity,headers=headers(0))
            assert confirmed.status_code==200 and confirmed.json()['state']=='confirmed',confirmed.text
            assert confirmed.json()['confirmationHeight']>0 and node.pushes==1
            node.hide=q['destinationDeedCoinId']
            missing=await web.get(bases[0]+'/'+identity,headers=headers(0))
            assert missing.status_code==200 and missing.json()['state']=='conflict',missing.text
            node.hide=None
            assert (await web.get(bases[1]+'/'+identity,headers=headers(1))).json()['state']=='confirmed'
            node.config.network='testnet11'
            assert (await web.get(bases[0]+'/'+identity,headers=headers(0))).status_code in (409,503)
            assert node.pushes==1


@pytest.mark.asyncio
@pytest.mark.parametrize('core',[('mainnet',(2,))],indirect=True)
async def test_actual_gift_factory_restores_owner_cookie_and_reconstructs_native_generation(customer,tmp_path,monkeypatch):
    from chia.types.blockchain_format.program import Program
    from solslot_api.genesis_customer_vaults import GenesisCustomerVaults
    p=customer
    p.runtime.genesis_vaults=GenesisCustomerVaults(p.c.prep)
    p.settings.eip712_chain_id=8453
    p.settings.generation_customer_public_origin='https://solslot.com'
    p.client.base_url='https://solslot.com';p.client.headers['Origin']='https://solslot.com'
    p.app.routes[-1].app.add_middleware(MainnetRegistrationCsrf,secret=p.settings.vault_session_jwt_secret)
    assert (await p.client.get(p.customer_path+'/registration/profile')).status_code==200
    p.client.headers['X-XSRF-TOKEN']=p.client.cookies[READABLE]
    holder=p.c.prep.administrators[1];launcher=holder.custody.launcher_id
    login=p.customer_path+'/registration/session/'+launcher
    body={'generationId':p.settings.deployment_generation_id}
    challenge=(await p.client.post(login+'/challenge',json=body)).json()
    digest=Program.to(('Chia Signed Message',bytes.fromhex(challenge['messageHex'][2:]))).get_tree_hash()
    reply=await p.client.post(login+'/connect',json=body|{'ownerAuth':{'challengeId':challenge['challengeId'],
        'signature':hx(bytes(AugSchemeMPL.sign(p.c.native_keys[holder.slot],digest)))}})
    assert reply.status_code==200,reply.text
    s=settings(deployment_generation_id=body['generationId'],verified_holder_gifts_enabled=False,
        generation_preparation_path=p.settings.generation_preparation_path,
        generation_preparation_hash=p.settings.generation_preparation_hash,
        generation_chain_anchor_hash=p.index.store.anchor_hash,
        generation_customer_db_path=str(p.store.path),generation_operations_db_path=str(p.journal.path),
        vault_registry_path=str(p.registry._store.path),generation_index_db_path=str(tmp_path/'gift-index.sqlite'),
        verified_holder_gift_db_path=str(tmp_path/'gift-history.sqlite'),payment_purchase_db_path=str(tmp_path/'purchase.sqlite'),
        vault_session_jwt_secret=p.settings.vault_session_jwt_secret)
    purchase_journal(Path(s.payment_purchase_db_path),body['generationId'])
    s.verified_holder_gift_purchase_journals=[s.payment_purchase_db_path]
    anchor=p.index.anchor
    async def state():
        block=await p.c.client.get_block_record_by_height(p.c.sim.block_height)
        return {'success':True,'blockchain_state':{'sync':{'synced':True,'sync_mode':False},
            'peak':{'height':int(p.c.sim.block_height),'header_hash':hx(block.header_hash)}}}
    async def verify(node,*,require_routes):assert node is p.node and require_routes
    async def noop():pass
    p.node.config=NS(network='mainnet',primary_required=True)
    monkeypatch.setattr(p.node,'get_blockchain_state_primary',state)
    monkeypatch.setattr(p.node,'primary',p.node,raising=False)
    monkeypatch.setattr(p.node,'start',noop,raising=False);monkeypatch.setattr(p.node,'close',noop,raising=False)
    monkeypatch.setattr(service,'get_settings',lambda:s)
    monkeypatch.setattr(service,'identity_node',lambda _:p.node)
    monkeypatch.setattr(service,'get_registry',lambda:p.registry)
    monkeypatch.setattr(service,'verify_node',verify)
    monkeypatch.setattr(service,'load_generation_read_anchor',lambda *args,**kwargs:anchor)
    app=service.create_app();app.dependency_overrides[get_settings]=lambda:s
    pushes=p.node.pushes
    async with app.router.lifespan_context(app):
        rt=app.state.generation_customers
        assert rt is not p.runtime and rt.faucet is rt.submitter is None
        assert await app.state.verified_holder_gifts.chain.ready()==bytes32.from_hexstr(body['generationId'])
        p.app.routes[-1].app=app
        base=p.customer_path+'/vaults/'+launcher+'/deed-gifts'
        response=await p.client.get(base)
        assert response.status_code==200 and response.json()['availability']=='closed',response.text
        s.verified_holder_gifts_enabled=True
        response=await p.client.get(base)
        assert response.status_code==200 and response.json()['availability']=='verification_required',response.text
        assert not response.json()['available'] and response.headers['cache-control']=='private, no-store'
        assert p.node.pushes==pushes
    assert app.state.generation_customers is app.state.verified_holder_gifts is None


@pytest.mark.asyncio
async def test_whole_gift_deadline_covers_owner_and_retained_action_without_retry(monkeypatch):
    owner=asyncio.Event();release=asyncio.Event();action=asyncio.Event()
    contexts=[];budgets=[];saved=[];messages=[]
    original=asyncio.timeout
    def controlled(seconds):
        budgets.append(seconds);context=original(None);contexts.append(context);return context
    monkeypatch.setattr(service.asyncio,'timeout',controlled)
    async def app(scope,receive,send):
        owner.set();await release.wait();saved.append('retained exact gift');action.set();await asyncio.Event().wait()
    async def receive():return {'type':'http.disconnect'}
    async def send(message):messages.append(message)
    task=asyncio.create_task(service.GiftRequestDeadline(app)({'type':'http','method':'POST'},receive,send))
    await owner.wait();assert budgets==[105] and len(contexts)==1
    release.set();await action.wait();contexts[0].reschedule(asyncio.get_running_loop().time()-1)
    await task
    assert saved==['retained exact gift'] and messages[0]['status']==503
    assert b'GIFT_REQUEST_DEADLINE' in messages[1]['body']
