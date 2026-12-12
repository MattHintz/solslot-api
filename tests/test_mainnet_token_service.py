"""Real Mainnet-domain consensus, owner cookies and synthetic deposits only."""
from copy import deepcopy
import asyncio
import json
import os
from pathlib import Path
from functools import partial
import time
from types import SimpleNamespace as NS

import httpx
import pytest
from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.util.bech32m import encode_puzzle_hash
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, construct_cat_puzzle, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.puzzles.tails import GENESIS_BY_ID_MOD
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from fastapi.testclient import TestClient
from eth_account import Account
from eth_account.messages import encode_typed_data

from solslot_api.config import Settings, get_settings
from solslot_api import mainnet_customer_token_service as service
from solslot_api.credential_auth import VAULT_SESSION_COOKIE
from solslot_api.generation_customer_runtime import GenerationCustomerRuntime
from solslot_api.genesis_customer_vaults import GenesisCustomerVaults
from solslot_api.mainnet_registration_csrf import MainnetRegistrationCsrf, READABLE
from solslot_api.vault_token_chain import TokenChain, assets_for, receive_address
from solslot_api.vault_token_journal import TokensJournal
from solslot_api.vault_token_support import hx
from solslot_api.vault_tokens import TokenDesk
from tests.test_generation_customer_routes import customer
from tests.test_generation_genesis_core import core
from tests.test_genesis_customer_vaults import genesis_with_enrolled_custody_keys

OK = (MempoolInclusionStatus.SUCCESS, None)
ACS = Program.to(1)
TESTNET = bytes32.from_hexstr('37a90eb5185a9c4439a91ddc98bbadce7b4feba060d50116a067de66bf236615')


def settings(**updates):
    values = dict(network='mainnet', runtime_environment='test', mainnet_customer_tokens_only=True,
        generation_customer_enabled=True, deployment_generation_id='0x'+'11'*32,
        alpha_writes_enabled=False, minting_enabled=False, protocol_fee_funding_enabled=False,
        vault_session_cookie_path='/protocol-api/mainnet/customer',
        vault_session_jwt_secret='synthetic-token-service-cookie-signing-key',
        generation_customer_public_origin='https://solslot.com')
    return Settings(_env_file=None, **(values | updates))


@pytest.mark.parametrize('flag', ['mainnet_customer_registration_only', 'mainnet_customer_identity_only',
    'mainnet_founder_enrollment_only', 'mainnet_confirmed_admin_only', 'alpha_writes_enabled',
    'generation_customer_identity_enabled', 'generation_customer_purchase_enabled',
    'generation_execution_enabled', 'generation_launch_enabled', 'minting_enabled', 'protocol_fee_funding_enabled'])
def test_token_profile_does_not_inherit_another_process_authority(flag):
    with pytest.raises(ValueError):
        settings(**{flag:True})


def test_scope_and_host_boundaries_before_loading_runtime(monkeypatch, tmp_path):
    s = settings()
    monkeypatch.setattr(service, 'get_settings', lambda:s)
    app = service.create_app()
    paths = app.openapi()['paths']
    assert set(paths) == {
        '/customer/vaults/{launcher}/tokens', '/customer/vaults/{launcher}/tokens/transfers',
        '/customer/vaults/{launcher}/tokens/transfers/{transfer}',
        '/customer/vaults/{launcher}/tokens/transfers/{transfer}/signatures',
        '/customer/vaults/{launcher}/tokens/transfers/{transfer}/submit',
        '/customer/vaults/{launcher}/tokens/transfers/{transfer}/portable',
    }
    for key,value in [('vault_session_cookie_secure',False),('vault_session_cookie_path','/protocol-api'),
                      ('vault_session_jwt_secret','short'),('generation_customer_public_origin','https://else.invalid')]:
        other = s.model_copy(update={key:value})
        with pytest.raises(ValueError):service.validate_profile(other)
    shared = tmp_path/'shared.sqlite'; shared.touch()
    s.generation_customer_db_path=s.generation_operations_db_path=s.vault_registry_path=str(shared)
    s.generation_index_db_path=str(tmp_path/'index.sqlite');s.vault_token_db_path=str(tmp_path/'tokens.sqlite')
    with pytest.raises(ValueError):service.admitted_paths(s)


def test_address_asset_and_journal_scope_cannot_be_retagged(tmp_path):
    generation='0x'+'12'*32
    path=tmp_path/'tokens.sqlite'
    TokensJournal(path, network='mainnet', generation=generation)
    TokensJournal(path, network='mainnet', generation=generation)
    for network,gen in [('testnet11',generation),('mainnet','0x'+'13'*32)]:
        with pytest.raises(ValueError,match='another network or generation'):
            TokensJournal(path, network=network, generation=gen)
    legacy=tmp_path/'legacy.sqlite'
    import sqlite3
    with sqlite3.connect(legacy) as db:db.execute('CREATE TABLE transfers(id TEXT)')
    legacy.chmod(0o600)
    with pytest.raises(ValueError,match='unbound'):
        TokensJournal(legacy,network='mainnet',generation=generation)
    puzzle=bytes32(b'd'*32)
    assert receive_address(encode_puzzle_hash(puzzle,'xch'),'mainnet')==puzzle
    with pytest.raises(ValueError):receive_address(encode_puzzle_hash(puzzle,'txch'),'mainnet')
    rules=NS(sols_tail_hash=bytes32(b's'*32),sgt_tail_hash=bytes32(b'g'*32))
    assert [r.symbol for r in assets_for(rules,{},'mainnet')]==['XCH','SOLS']
    for tail,symbol in [(hx(rules.sgt_tail_hash),'CAT'),(hx(puzzle),'TXCH'),(hx(puzzle),'SGT')]:
        with pytest.raises(ValueError):assets_for(rules,{tail:symbol},'mainnet')


def sign(bundle,key,domain):
    signatures=[]
    for spend in bundle.coin_spends:
        conditions=conditions_dict_for_solution(spend.puzzle_reveal,spend.solution,11_000_000_000)
        for public,message in pkm_pairs_for_conditions_dict(conditions,spend.coin,domain):
            assert public==key.get_g1()
            signatures.append(AugSchemeMPL.sign(key,message))
    return AugSchemeMPL.aggregate(signatures)


@pytest.mark.asyncio
@pytest.mark.parametrize('core',[('mainnet',(2,))],indirect=True)
@pytest.mark.parametrize('asset_kind',['xch','cat'])
async def test_mainnet_native_owner_deposit_send_restore_and_exact_receipt(customer,tmp_path,monkeypatch,asset_kind):
    p=customer; sim=p.c.sim; client=p.c.client
    p.settings.mainnet_customer_tokens_only=True
    p.settings.mainnet_customer_registration_only=p.settings.mainnet_customer_identity_only=False
    p.settings.mainnet_confirmed_admin_only=p.settings.mainnet_founder_enrollment_only=False
    p.settings.generation_customer_purchase_enabled=p.settings.generation_execution_enabled=False
    p.settings.generation_launch_enabled=p.settings.minting_enabled=p.settings.protocol_fee_funding_enabled=False
    p.settings.vault_session_cookie_secure=True
    p.settings.vault_token_sends_enabled=True
    p.settings.vault_token_cats={}
    p.settings.generation_customer_public_origin='https://solslot.com'
    p.client.base_url='https://solslot.com'
    p.client.headers['Origin']='https://solslot.com'
    registration=p.app.routes[-1].app
    registration.add_middleware(MainnetRegistrationCsrf,secret=p.settings.vault_session_jwt_secret)
    p.runtime.genesis_vaults=GenesisCustomerVaults(p.c.prep)
    p.settings.eip712_chain_id=8453
    assert (await p.client.get(p.customer_path+'/registration/profile')).status_code==200
    p.client.headers['X-XSRF-TOKEN']=p.client.cookies[READABLE]
    holder=p.c.prep.administrators[1]
    launcher=holder.custody.launcher_id
    login=p.customer_path+'/registration/session/'+launcher
    generation={'generationId':p.settings.deployment_generation_id}
    response=await p.client.post(login+'/challenge',json=generation)
    assert response.status_code==200,response.text
    challenge=response.json()
    digest=Program.to(('Chia Signed Message',bytes.fromhex(challenge['messageHex'][2:]))).get_tree_hash()
    key=p.c.native_keys[holder.slot]
    signature=hx(bytes(AugSchemeMPL.sign(key,digest)))
    result=await p.client.post(login+'/connect',json={**generation,'ownerAuth':{
        'challengeId':challenge['challengeId'],'signature':signature}})
    assert result.status_code==200,result.text
    owner_session=deepcopy(result.json())
    sim.pass_time(uint64(int(time.time())-int(sim.timestamp)))
    await sim.farm_block()

    async def state():
        record=await client.get_block_record_by_height(sim.block_height)
        return {'success':True,'blockchain_state':{'sync':{'synced':True,'sync_mode':False},
            'peak':{'height':int(sim.block_height),'header_hash':hx(record.header_hash)}}}
    async def unspent(puzzle,*,include_spent=False,require_complete=False):
        assert require_complete
        return [r.to_json_dict() for r in await client.get_coin_records_by_puzzle_hash(
            bytes32.from_hexstr(puzzle),include_spent_coins=include_spent)]
    async def recent(puzzle,*,start,end):
        return [r.to_json_dict() for r in await client.get_coin_records_by_puzzle_hash(
            bytes32.from_hexstr(puzzle),include_spent_coins=True) if start<=r.confirmed_block_index<end]
    async def pending(ident):
        return bool(await p.node.get_mempool_items_by_coin_name(ident))
    async def fees(**kwargs):
        assert kwargs['require_primary'] and kwargs['target_times']==[300]
        return dict(target_times=[300],estimates=[0],full_node_synced=True,peak_height=int(sim.block_height),
            mempool_size=0,mempool_max_size=10**10,last_peak_timestamp=int(sim.timestamp),node_time_utc=int(time.time()))
    p.node.config=NS(network='mainnet',primary_required=True)
    monkeypatch.setattr(p.node,'get_blockchain_state_primary',state)
    monkeypatch.setattr(p.node,'get_coin_records_by_puzzle_hash_primary',unspent,raising=False)
    monkeypatch.setattr(p.node,'get_recent_coin_records_primary',recent,raising=False)
    monkeypatch.setattr(p.node,'get_pending_spends_primary',pending,raising=False)
    monkeypatch.setattr(p.node,'get_fee_estimate',fees)
    p.settings.generation_customer_db_path=str(p.store.path)
    p.settings.generation_operations_db_path=str(p.journal.path)
    p.settings.vault_registry_path=str(p.registry._store.path)
    p.settings.generation_index_db_path=str(tmp_path/'token-index.sqlite')
    p.settings.vault_token_db_path=str(tmp_path/'owner-tokens.sqlite')
    p.settings.generation_chain_anchor_hash=p.index.store.anchor_hash
    native_anchor=p.index.anchor
    async def verify(node,*,require_routes):
        assert node is p.node and require_routes is True
    async def noop():pass
    monkeypatch.setattr(service,'get_settings',lambda:p.settings)
    monkeypatch.setattr(service,'identity_node',lambda _:p.node)
    monkeypatch.setattr(service,'get_registry',lambda:p.registry)
    monkeypatch.setattr(service,'verify_node',verify)
    monkeypatch.setattr(service,'load_generation_read_anchor',lambda *args,**kwargs:native_anchor)
    monkeypatch.setattr(p.node,'primary',p.node,raising=False)
    monkeypatch.setattr(p.node,'start',noop,raising=False)
    monkeypatch.setattr(p.node,'close',noop,raising=False)
    from solslot_api import token_journals as j
    import stat
    s1,s2=map(Path,(p.settings.generation_customer_db_path,p.settings.generation_operations_db_path))
    assert s1.is_relative_to(tmp_path) and s2.is_relative_to(tmp_path) and s1.parent==s2.parent
    assert s1.parent.name==generation['generationId'][2:] and s1.parent.parent.name=='generations'
    monkeypatch.setattr(j,'GEN',generation['generationId'])
    monkeypatch.setattr(j,'BASE',s1.parent.parent.parent)
    monkeypatch.setattr(j.Registration,'leaf',s1.name)
    monkeypatch.setattr(j.Operations,'leaf',s2.name)
    monkeypatch.setattr(j,'identities',lambda:(os.geteuid(),os.getegid()))
    s1.parent.chmod(0o2710)
    s1.chmod(0o640)
    s2.chmod(0o640)
    app=service.create_app()
    app.dependency_overrides[get_settings]=lambda:p.settings
    async with app.router.lifespan_context(app):
        runtime=app.state.generation_customers
        p.index=runtime.index
        assert runtime.faucet is runtime.submitter is None
        assert runtime is not p.runtime
        path=p.settings.vault_token_db_path
        def reopen():
            app.state.vault_token_desk=TokenDesk(TokensJournal(path,network='mainnet',generation=generation['generationId']))
        p.app.routes[-1].app=app
        route=p.customer_path+'/vaults/'+launcher+'/tokens'
        assert isinstance(runtime.store,j.Registration) and isinstance(runtime.journal,j.Operations)
        pushes=p.node.pushes
        p.settings.vault_token_sends_enabled=False
        read_only=await p.client.get(route)
        assert read_only.status_code==200
        assets=read_only.json()['assets']
        assert assets and all(not a['canSend'] and not a['canReceive'] and not a['receiveAddress'] for a in assets)
        assert p.node.pushes==pushes
        p.settings.vault_token_sends_enabled=True
        out=await p.client.get(route)
        assert out.status_code==200,out.text
        book=out.json()
        assert book['network']=='mainnet' and out.headers['cache-control']=='private, no-store'
        assert [a['symbol'] for a in book['assets']]==['XCH','SOLS']
        assert book['assets'][0]['canReceive'] is True
        receiver=receive_address(book['assets'][0]['receiveAddress'],'mainnet')
        from solslot_puzzles.vault_token_transfers import token_output_hash
        p.settings.vault_token_cats=CATS
        response=await p.client.get(route)
        assert response.status_code==200
        balances=response.json()
        assert balances['generationId']==generation['generationId'] and balances['vaultLauncherId']==launcher
        by_symbol={a['symbol']:a for a in balances['assets']}
        assert set(by_symbol)=={'XCH','SOLS','wUSDC','wUSDT','wUSDC.b'}
        assert len({a['receivePuzzleHash'] for a in balances['assets'] if a['canReceive']})==4
        for aid,sym in CATS.items():
            a=by_symbol[sym]
            assert a['assetId']==aid and a['decimals']==3 and a['canReceive'] and not a['canSend']
            assert a['balanceMojos']==a['pendingMojos']==a['spendableMojos']=='0'
            assert a['receivePuzzleHash']==hx(token_output_hash(receiver,bytes32.from_hexstr(aid)))
            assert a['receiveAddress']==by_symbol['XCH']['receiveAddress']
            assert receive_address(a['receiveAddress'],'mainnet')==receiver
        row=by_symbol['SOLS']
        assert balances['receiveInnerPuzzleHash']==hx(receiver)
        assert not row['canReceive'] and not row['canSend']
        assert row['receiveAddress'] is row['receiveInnerPuzzleHash'] is row['receivePuzzleHash'] is None
        assert row['restrictedInnerPuzzleHash']!=hx(receiver)
        # A pending or closed customer route cannot issue a deposit instruction.
        p.settings.vault_token_sends_enabled=False
        locked=(await p.client.get(route)).json()
        assert locked['receiveInnerPuzzleHash'] is None and not any(a['canReceive'] or a['receiveAddress'] or a['receiveInnerPuzzleHash'] or a['canSend'] for a in locked['assets'])
        assert p.node.pushes==pushes
        p.settings.vault_token_sends_enabled=True
        p.settings.vault_token_cats={}
        assert receiver not in {bytes32.from_hexstr(launcher), bytes32.from_hexstr(book['currentVaultCoinId'])}
        origin=next(r.coin for r in await client.get_coin_records_by_puzzle_hash(ACS.get_tree_hash(),include_spent_coins=False) if r.coin.amount>10000)
        asset='xch'
        if asset_kind=='cat':
            tail=GENESIS_BY_ID_MOD.curry(origin.name());tail_id=tail.get_tree_hash();asset=hx(tail_id)
            p.settings.vault_token_cats={asset:'TESTCAT'}
            eve=Coin(origin.name(),construct_cat_puzzle(CAT_MOD,tail_id,ACS).get_tree_hash(),uint64(5000))
            funding=make_spend(origin,ACS,Program.to([[51,eve.puzzle_hash,5000],[51,receiver,80],
                [51,ACS.get_tree_hash(),int(origin.amount)-5080]]))
            issued=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(eve,tail_id,ACS,
                Program.to([[51,receiver,5000],[51,[],-113,tail,[]]]),limitations_program_reveal=tail)])
            deposit=SpendBundle([funding,*issued.coin_spends],G2Element())
        else:
            funding=make_spend(origin,ACS,Program.to([[51,receiver,5000],[51,ACS.get_tree_hash(),int(origin.amount)-5000]]))
            deposit=SpendBundle([funding],G2Element())
        assert await client.push_tx(deposit)==OK
        await sim.farm_block()
        await p.index.run_once()
        available=await p.client.get(route)
        assert available.status_code==200,available.text
        assert next(x for x in available.json()['assets'] if x['assetId']==asset)['spendableMojos']=='5000'
        destination=encode_puzzle_hash(ACS.get_tree_hash(),'xch')
        body=dict(assetId=asset,toAddress=destination,amountMojos='4000',feeMojos='7',requestId='mainnet-synthetic-send')
        for changes,headers in [({'toAddress':encode_puzzle_hash(ACS.get_tree_hash(),'txch')},{}),({}, {'Origin':'https://evil.invalid'}),({}, {'X-XSRF-TOKEN':'wrong'})]:
            bad=await p.client.post(route+'/transfers',json=body|changes,headers=headers)
            assert bad.status_code in (403,409),bad.text
        review=await p.client.post(route+'/transfers',json=body)
        assert review.status_code==200,review.text
        review=review.json();ident=review['transferId']
        assert review['network']=='mainnet' and review['state']=='prepared' and review['toAddress']==destination
        saved=app.state.vault_token_desk.j.get((launcher,generation['generationId'],hx(bytes(key.get_g1()))),ident)
        unsigned=SpendBundle.from_bytes(saved['unsigned'])
        assert (await p.client.post(route+'/transfers',json=body)).json()['transferId']==ident
        bad=await p.client.post(route+'/transfers/'+ident+'/signatures',json={'aggregatedSignature':hx(bytes(sign(unsigned,key,TESTNET)))})
        assert bad.status_code==409,bad.text
        assert p.node.pushes==pushes
        good=await p.client.post(route+'/transfers/'+ident+'/signatures',json={'aggregatedSignature':hx(bytes(sign(unsigned,key,sim.defaults.AGG_SIG_ME_ADDITIONAL_DATA)))})
        assert good.status_code==200,good.text
        if target := os.environ.get('SOLSLOT_TOKEN_BROWSER_FIXTURE'):
            # Public deterministic test evidence only; no signing keys, cookies or host configuration.
            from solslot_puzzles.generation_pool import GenerationPool
            pool=next(h.state for h in p.index.evidence.economic_components.values() if isinstance(h.state,GenerationPool))
            target=Path(target)
            document=json.loads(target.read_text()) if target.exists() else {}
            document['TESTCAT' if asset_kind=='cat' else 'XCH']={
                'session':{**runtime.current_vault_snapshot(launcher),**owner_session,
                    'walletSource':'sage','sessionExpiresAt':owner_session['expiresAt']},
                'catalog':available.json(),'review':review,
                'signature':hx(bytes(sign(unsigned,key,sim.defaults.AGG_SIG_ME_ADDITIONAL_DATA))),
                'wrongNetworkSignature':hx(bytes(sign(unsigned,key,TESTNET))),
                'signedBundleId':good.json()['spendBundleId'],'pool':hx(pool.launcher_id),
            }
            target.write_text(json.dumps(document,sort_keys=True,indent=2)+'\n')
        reopen()
        # Disabling new sends retains the exact signed receipt across a worker restart.
        p.settings.vault_token_sends_enabled=False
        portable=await p.client.get(route+'/transfers/'+ident+'/portable')
        assert portable.status_code==200 and portable.json()['network']=='mainnet' and portable.json()['signed'] is True
        assert p.node.pushes==pushes
        assert (await p.client.post(route+'/transfers/'+ident+'/submit',json={})).status_code==503
        p.settings.vault_token_sends_enabled=True
        submitted=await p.client.post(route+'/transfers/'+ident+'/submit',json={})
        assert submitted.status_code==200,submitted.text
        assert submitted.json()['state']=='submitted' and p.node.pushes==pushes+1
        assert (await p.client.post(route+'/transfers/'+ident+'/submit',json={})).status_code==200
        assert p.node.pushes==pushes+1
        await sim.farm_block()
        await p.index.run_once()
        receipt=await p.client.get(route+'/transfers/'+ident)
        assert receipt.status_code==200,receipt.text
        assert receipt.json()['state']=='confirmed' and receipt.json()['confirmedHeight']>0
        assert (await p.client.get(route+'/transfers')).json()['transfers'][0]['state']=='confirmed'
        assert p.node.pushes==pushes+1
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=p.app),base_url='https://solslot.com') as stranger:
            assert (await stranger.get(route,headers={'Authorization':'Bearer '+p.client.cookies[VAULT_SESSION_COOKIE]})).status_code==401
        other=p.c.prep.administrators[0].custody.launcher_id
        assert (await p.client.get(route.replace(launcher,other))).status_code==403
        p.settings.network='testnet11'
        assert (await p.client.get(route)).status_code==503
    assert app.state.generation_customers is None and app.state.vault_token_desk is None
    assert stat.S_IMODE(s1.stat().st_mode)==stat.S_IMODE(s2.stat().st_mode)==0o640


@pytest.mark.asyncio
async def test_whole_request_deadline_covers_deferred_owner_and_action_without_retry(monkeypatch):
    owner_entered=asyncio.Event(); release_owner=asyncio.Event(); action_entered=asyncio.Event()
    contexts=[]; budgets=[]; completed=[]; saved=[]
    original=asyncio.timeout
    def controlled(seconds):
        budgets.append(seconds)
        context=original(None)
        contexts.append(context)
        return context
    monkeypatch.setattr(service.asyncio,'timeout',controlled)
    async def app(scope,receive,send):
        owner_entered.set()
        await release_owner.wait()
        saved.append('exact signed bytes retained')
        action_entered.set()
        await asyncio.Event().wait()
    async def receive():return {'type':'http.disconnect'}
    async def send(message):completed.append(message)
    task=asyncio.create_task(service.TokenRequestDeadline(app)(
        {'type':'http','method':'POST'},receive,send))
    await owner_entered.wait()
    assert budgets==[105] and len(contexts)==1
    release_owner.set()
    await action_entered.wait()
    assert budgets==[105] and saved==['exact signed bytes retained']
    # Force expiry deterministically after authentication and retention, without a sleep.
    contexts[0].reschedule(asyncio.get_running_loop().time())
    await task
    assert saved==['exact signed bytes retained']
    assert completed[0]['status']==503
    headers=dict(completed[0]['headers'])
    assert headers[b'cache-control']==b'private, no-store'
    assert b'TOKEN_REQUEST_DEADLINE' in completed[1]['body']

CATS={'0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e': 'wUSDC', '0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d': 'wUSDC.b', '0x634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c': 'wUSDT'}

@pytest.mark.asyncio
async def test_evm_token_account_never_advertises_an_unspendable_receiver(monkeypatch):
    from solslot_api import vault_token_chain as module
    from solslot_api.vault_token_custody import native_token_vault
    from tests.test_vault_token_account import bh
    snapshot={'network':'mainnet','authType':'evm','generationId':hx(bh(31)),
        'vault':{'vaultLauncherId':hx(bh(32))}}
    assert await native_token_vault(snapshot,bh(32),None,None,None,None,
        pinned_module=bh(33),network='mainnet') is None
    runtime=NS(settings=NS(network='mainnet',vault_token_cats=CATS),provider=object())
    chain=module.TokenChain(runtime)
    config=NS(permanent_rules=NS(sols_tail_hash=bh(34),sgt_tail_hash=bh(35)))
    current=NS(coin=Coin(bh(36),bh(37),1))
    async def bindings(snap):assert snap==snapshot;return config,bh(32),current,None
    async def peak(node):return 20,bh(38)
    async def sols(node,conf,launcher,observed,*,network):assert network=='mainnet';return 0,0
    monkeypatch.setattr(chain,'bindings',bindings)
    monkeypatch.setattr(module,'_primary_peak',peak)
    monkeypatch.setattr(module,'_sols_balance',sols)
    monkeypatch.setattr(module,'puzzle_for_vault_sols_inner',lambda **kwargs:Program.to(1))
    result=await chain.catalog(snapshot,sends=True)
    assert result.vault is None and result.catalog['receiveInnerPuzzleHash'] is None
    assert all(row['canReceive'] is False and row['canSend'] is False and row['receiveAddress'] is None
        and row['receivePuzzleHash'] is None for row in result.catalog['assets'])

    assert {r["symbol"] for r in result.catalog["assets"]}=={"XCH","SOLS","wUSDC","wUSDT","wUSDC.b"}


def test_only_reviewed_wrapped_mainnet_assets_are_accepted():
    profile = settings()
    for cats in [{}, CATS, *({k:v} for k,v in CATS.items())]:
        service.validate_profile(profile.model_copy(update={'vault_token_cats':cats}))
    byc='0xae1536f56760e471ad85ead45f00d680ff9cca73b8cc3407be778f1c0c606eac'
    base=next(k for k,v in CATS.items() if v=='wUSDC.b')
    for bad in [None, [], {byc:'Bytecash'}, {byc:'wUSDC.b'}, {base:'BYC'}, {base:'wUSDC'},
                {base:'XCH'}, {base:None}, {**CATS, '0x'+'42'*32:'wUSDT'}, {base.upper():'wUSDC.b'}]:
        with pytest.raises(ValueError, match='TOKEN_UNKNOWN_MAINNET_WARP_ASSET'):
            service.validate_profile(profile.model_copy(update={'vault_token_cats':bad}))
