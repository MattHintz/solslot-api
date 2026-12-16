import os
import sqlite3
from types import SimpleNamespace as NS
from concurrent.futures import ThreadPoolExecutor

from chia_rs import SpendBundle, G2Element
import pytest
from solslot_api.config import Settings
from solslot_api.customer_committee import HolderJournal, router, view
from solslot_api import mainnet_customer_committee_service as service
from solslot_api.generation_customer_store import GenerationCustomerStore
from solslot_api.generation_operations import GenerationOperationJournal
from solslot_puzzles.holdings import HoldingKind
from chia_rs.sized_bytes import bytes32


def configured(**changes):
    args = dict(network='mainnet', eip712_chain_id=1, runtime_environment='test', mainnet_committee_only=True,
        vault_session_cookie_secure=True, alpha_writes_enabled=False, minting_enabled=False,
        protocol_fee_funding_enabled=False, generation_customer_enabled=True, deployment_generation_id='0x'+'15'*32,
        vault_session_cookie_path='/protocol-api/mainnet/customer', generation_customer_public_origin='https://solslot.com',
        vault_session_jwt_secret=os.urandom(32).hex())
    return Settings(_env_file=None, **(args|changes))


@pytest.mark.parametrize('field', ['alpha_writes_enabled','generation_execution_enabled','mainnet_confirmed_admin_only',
    'mainnet_customer_registration_only','mainnet_customer_identity_only','generation_launch_enabled',
    'generation_customer_identity_enabled','generation_customer_purchase_enabled','protocol_fee_funding_enabled',
    'minting_enabled'])
def test_isolation(field):
    with pytest.raises(ValueError):
        configured(**{field:True})


def test_service_scope(monkeypatch):
    s=configured()
    assert not s.committee_votes_enabled
    monkeypatch.setattr(service, 'get_settings',lambda:s)
    app=service.create_app()
    assert {(r.path,tuple(r.methods)) for r in router.routes}=={
        ('/customer/vaults/{launcher}/committee'+path,(method,)) for path,method in
        [('', 'GET'),('/review','POST'),('/reviews/{package}','GET'),('/support','POST'),('/receipts/{package}','GET')]}
    with pytest.raises(ValueError):
        configured(mainnet_committee_only=False,committee_votes_enabled=True)


@pytest.mark.parametrize('writer,reader',[(GenerationCustomerStore,service.Registration),(GenerationOperationJournal,service.Operations)])
def test_registration_remains_read_only(tmp_path,writer,reader):
    generation=configured().deployment_generation_id
    original=writer(str(tmp_path/'existing.db'),generation,network='mainnet')
    proxy=reader(original.path,generation)
    with proxy._db() as db:
        assert db.execute('PRAGMA query_only').fetchone()[0]==1
        with pytest.raises(sqlite3.OperationalError):
            db.execute('CREATE TABLE forbidden(value INT)')
    with pytest.raises(ValueError):
        with proxy._db(write=True):pass


def test_committee_operation_reader_never_adopts_batch_authority(tmp_path):
    generation = configured().deployment_generation_id
    customer = GenerationOperationJournal(str(tmp_path/'registration.db'), generation, network='mainnet')
    reader = service.Operations(customer.path, generation)
    reader._check_mainnet_kind('CREATE_CUSTOMER_VAULT')
    with pytest.raises(ValueError, match='only a vault registration'):
        reader._check_mainnet_kind('PRIMARY_SOLS_BATCH')
    batch = GenerationOperationJournal(str(tmp_path/'batch.db'), generation, network='mainnet', sols_batch=True)
    with pytest.raises(ValueError):
        with service.Operations(batch.path, generation)._db():
            pytest.fail('committee reader accepted the payment journal')


def test_registry_has_no_migration_or_write_access(tmp_path):
    from solslot_api.generation_storage import generation_path
    from solslot_api.state import VaultRegistry, VaultRecord
    generation = configured().deployment_generation_id
    path = generation_path(str(tmp_path/'ro-registry.db'), generation)
    writer = VaultRegistry.open(path, generation_id=generation, network='mainnet')
    def key(k):
        return bytes32(bytes([k]) * 32)
    bls = VaultRecord(key(1), key(2), key(3), 1, b'a'*48, None, 'test', 12.0)
    evm = VaultRecord(key(4), key(5), key(6), 3, b'b'*33, '0x'+'ab'*20, 'test', 13.0)
    try:
        writer.record(bls)
        writer.record(evm)
        view = service.ReadRegistry(path, generation)
        assert view.get(bls.launcher_id) == view.get_by_bls(bls.owner_pubkey) == bls
        assert view.get(evm.launcher_id) == view.get_by_evm(evm.owner_evm_address.upper()) == evm
        assert view.get(key(7)) is None and not hasattr(view, 'record') and not hasattr(view, 'remove')
        with view._db() as db:
            with pytest.raises(sqlite3.OperationalError):
                db.execute('UPDATE vaults SET pushed_at=42')
        assert writer.get(bls.launcher_id) == bls
    finally:
        writer.close()
    with sqlite3.connect(path) as db:
        db.execute('PRAGMA user_version=1')
    with pytest.raises(ValueError, match='schema'):
        service.ReadRegistry(path, generation)
    with sqlite3.connect(path) as db:
        assert db.execute('PRAGMA user_version').fetchone()[0] == 1


def test_concurrent_sends_and_restart(tmp_path):
    path=str(tmp_path/'holder.db')
    generation=configured().deployment_generation_id
    store=HolderJournal(path,generation)
    bundle=SpendBundle([],G2Element())
    def submit(i):
        try:
            store.reserve(str(i),'shared-governance',bundle,101,100)
            return i
        except sqlite3.IntegrityError:
            return None
    with ThreadPoolExecutor(8) as workers:
        winners=[v for v in workers.map(submit,range(32)) if v is not None]
    assert len(winners)==1
    reopened=HolderJournal(path,generation)
    package=str(winners[0])
    assert reopened.saved(package)==bundle
    reopened.release_expired('shared-governance',package,100)
    assert reopened.pending_for('shared-governance')
    reopened.release_expired('shared-governance',package,101)
    assert not reopened.pending_for('shared-governance') and reopened.saved(package)==bundle


def test_filter_by_vault_before_selection_and_allow_closed_prior_lock(monkeypatch):
    from solslot_api import customer_committee
    monkeypatch.setattr(customer_committee,'public_bill',lambda bill:{'kind':'FIXTURE'})
    def key(i):return bytes32(i.to_bytes(32,'big'))
    owner=key(5)
    def holding(who,kind=HoldingKind.HOLDER,lock=None):return NS(owner_hash=who,kind=kind,amount=1,lock_id=lock)
    originals={key(i):holding(key(6)) for i in range(1,151)}
    originals.update({key(i):holding(owner) for i in range(151,251)})
    originals[key(251)]=holding(owner,HoldingKind.LOCKED_HOLDER,key(500))
    originals[key(252)]=holding(owner,HoldingKind.RESERVE)
    originals[key(253)]=holding(owner,HoldingKind.UNDELIVERED_ESCROW)
    live={k:v for k,v in originals.items() if k!=key(151)}
    live[key(254)]=holding(owner)
    root=NS(hash=key(15),eligible=251)
    active=NS(proposal_id=key(9),bill=None,ledger_sequence=17,snapshot=root,yes_weight=0,required_votes=126,
        opened_at=10,voting_seconds=259200,voting_closes_at=259210)
    gov=NS(active=active,closed=NS(keys={key(500)}),nonce=1)
    chain=NS(holdings=NS(state=(NS(holdings=live),18),transitions=[]),
        governance=NS(state=gov,transitions=[]),snapshots={key(9):(NS(root=root,holdings=originals),17)})
    result=view(chain,owner,12)['active']
    assert len(result['holdings'])==100
    assert result['holdings'][-1]['priorLock']=='0x'+key(500).hex()
    assert {item['coinId'] for item in result['holdings']}=={'0x'+key(i).hex() for i in range(152,252)}
    assert view(chain,owner,259210)['active']['stage']=='ENDED'


from tests.test_generation_customer_routes import customer
from tests.test_generation_genesis_core import core
from tests.test_genesis_customer_vaults import genesis_with_enrolled_custody_keys
from tests.test_generation_customer_purchase_native import real_synthetic_identity_policy


@pytest.mark.asyncio
@pytest.mark.parametrize('core',[('mainnet',(2,))],indirect=True)
async def test_restore_fresh_non_admin_from_registration(customer, tmp_path, monkeypatch):
    """A separate process accepts the actual site's session and only reads a synthetic registration."""
    from fastapi import FastAPI
    from chia_rs import AugSchemeMPL
    import httpx
    from solslot_api.generation_customer_store import read_consent
    from solslot_api.generation_operations import reconcile_saved_operation
    from solslot_api.mainnet_registration_csrf import MainnetRegistrationCsrf,READABLE
    from tests.test_generation_customer_launch import sign
    p=customer
    origin='https://solslot.com'
    prefix='/protocol-api/mainnet'
    registration=p.app.routes[-1].app
    registration.add_middleware(MainnetRegistrationCsrf,secret=p.settings.vault_session_jwt_secret)
    p.settings.generation_customer_public_origin=origin
    base=p.customer_path+'/registration'
    generation=p.settings.deployment_generation_id
    key=AugSchemeMPL.key_gen(os.urandom(32))
    p.settings.generation_customer_creation_owner=owner='0x'+bytes(key.get_g1()).hex()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=p.app),base_url=origin,headers={'Origin':origin}) as client:
        assert (await client.get(base+'/profile')).status_code==200
        client.headers['X-XSRF-TOKEN']=client.cookies[READABLE]
        body=dict(generationId=generation)
        r=await client.post(base+'/reviews',json=body|dict(owner=owner,authType='chia_bls'))
        assert r.status_code==200,r.text
        saved=r.json()
        path=base+'/reviews/'+saved['registrationId']
        signature=sign(read_consent(saved['review']),key)
        r=await client.post(path+'/authorize',json=body|dict(signature=signature))
        assert r.status_code==200,r.text
        operation=r.json()['operationId']
        r=await client.post(path+'/submit',json=body)
        assert r.status_code==200,r.text
        await p.c.sim.farm_block()
        await reconcile_saved_operation(p.journal,operation,p.node,clock=lambda:p.now[0])
        assert await p.runtime.reconcile_once()==1
        r=await client.post(path+'/connect',json=body)
        assert r.status_code==200,r.text
        s=configured(deployment_generation_id=generation,vault_session_jwt_secret=p.settings.vault_session_jwt_secret,
            generation_customer_db_path=p.store.path,generation_operations_db_path=p.journal.path,
            vault_registry_path=p.registry._store.path,generation_index_db_path=str(tmp_path/'committee-index'),
            committee_ballots_db_path=str(tmp_path/'committee-holder.sqlite3'),
            generation_chain_anchor_hash=p.index.store.anchor_hash,generation_preparation_path=p.settings.generation_preparation_path,
            generation_preparation_hash=p.settings.generation_preparation_hash)
        async def verify(node,*,require_routes):
            assert node is p.node and require_routes
        async def noop():pass
        monkeypatch.setattr(service,'get_settings',lambda:s)
        monkeypatch.setattr(service,'identity_node',lambda _:p.node)
        monkeypatch.setattr(service,'verify_node',verify)
        monkeypatch.setattr(service,'load_generation_read_anchor',lambda *args,**kwargs:p.index.anchor)
        monkeypatch.setattr(p.node,'primary',p.node,raising=False)
        monkeypatch.setattr(p.node,'start',noop,raising=False)
        monkeypatch.setattr(p.node,'close',noop,raising=False)
        app=service.create_app()
        root=FastAPI();root.mount(prefix,app)
        route=p.customer_path+'/vaults/'+saved['vaultLauncherId']+'/committee'
        async with app.router.lifespan_context(app), httpx.AsyncClient(transport=httpx.ASGITransport(app=root),
                base_url=origin,headers={'Origin':origin},cookies=client.cookies) as holder:
            result=await holder.get(route)
            assert result.status_code==200,result.text
            assert result.json()['vaultLauncherId']==saved['vaultLauncherId']
            assert result.json()['active'] is None and not result.json()['receipts']
            assert not result.json()['accepting']
            assert app.state.generation_customers.faucet is None and app.state.generation_customers.submitter is None
            assert (await holder.get(base+'/profile')).status_code==404
            assert (await holder.get(prefix+'/admin/auth/session')).status_code==404
            assert p.node.pushes==1


# Recreate the three projected on-chain programs, without an external wallet or bridge.
@pytest.mark.parametrize('asset,revision,previous,successor,bill_hash', [
    (  # Base USDC
        '0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d', 1,
        '0x4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a',
        '0xf6c92ac9bf58b62eec2765727d10c279c29a6013221a3d4143b61239afd82d74',
        '0x82528e3feefdf43e7dbcbe427eca440b2e3f0db96095057a42c198fe50c644f8'),
    (  # Ethereum USDC
        '0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e', 2,
        '0xf6c92ac9bf58b62eec2765727d10c279c29a6013221a3d4143b61239afd82d74',
        '0x8906a8aef2236abfb8671caf008407fc4110f982ea896d6edfcd100b41262dd7',
        '0xd469cc9aa77e7f5bca4959854fb56d006e032a0ab329776acbd75845a0a26aad'),
    (  # Ethereum USDT
        '0x634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c', 3,
        '0x8906a8aef2236abfb8671caf008407fc4110f982ea896d6edfcd100b41262dd7',
        '0x046af3840f054a856c9d3db88f4648a2b9b5596a9a6feb7ef995a04f8bf64421',
        '0xd3b70f019b6cb87efd4dd69b8e690575346494db0d61c9e62a3f60aab7a2bb3b'),
])
def test_projected_route_bills_bind_both_local_assets(asset, revision, previous, successor, bill_hash):
    from solslot_api.customer_committee import allowed
    from solslot_api.generation_chain_evidence import public_bill
    from chia.types.blockchain_format.program import Program
    from copy import deepcopy
    b = bytes32.from_hexstr
    generation = b('0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63')
    cat = b(asset)
    key = Program.to([b'SOLSLOT_SUNNYMEADE_LOCAL_CAT_V1', generation, cat]).get_tree_hash()
    def proposal(version):
        return public_bill(Program.to([b'STATUTES',
            b('0xd4edf59c9e1f845753e9212a54e7d2e0c27c820b0f91ba611bc4ebdc4e38286c'),
            b('0x8fd1818da983137bc71116494819983287f336d1e3b8f5f3a706a23d9da9e159'),
            version, b'ROUTE', key, [key, generation, generation, cat, cat, 3, 1], b(previous), b(successor)]))
    bill = proposal(revision)
    assert bill['billHash'] == bill_hash and allowed(bill)
    assert not allowed(proposal(revision + 1))
    assert allowed(proposal(revision + 2))
    assert not allowed(proposal(revision + 3))
    for i in range(7):
        other = deepcopy(bill)
        other['statutes']['record'][i] = '0x'+'77'*32 if i < 5 else 0
        assert not allowed(other)


@pytest.mark.parametrize('retained', [False, True])
def test_first_review_and_retained_document_apply_the_same_owner_and_route_checks(retained):
    from fastapi import HTTPException
    from solslot_api.customer_committee import personal
    def identity(n):
        return '0x' + ('%02x' % n) * 32
    vault, current, coin, generation = map(identity, (1, 2, 3, 4))
    snap = dict(owner='synthetic', ownerPublicKey='test-key', authType='chia_bls', generationId=generation,
                vault=dict(vaultLauncherId=vault, currentCoinId=current))
    context = dict(vault=dict(launcherId=vault), network='mainnet', generationId=generation,
                   owner=dict(address=snap['owner'], publicKey=snap['ownerPublicKey'], authType=1))
    req = dict(kind='CAST_VOTE', feeCapMojos=0, selected=[dict(vaultLauncherId=vault, coinId=coin)])
    bill = dict(kind='STATUTES', statutes=dict(recordKind='COLLECTION'))
    review = dict(proposal=bill, request=req)
    document = dict(review=review, request=req) if retained else review
    document['holders'] = [dict(context=context, request=dict(action='LOCK', vaultCoinId=current, sgtCoinId=coin))]
    assert personal(document, snap) == coin
    with pytest.raises(HTTPException):
        personal(document, snap | dict(ownerPublicKey='different-key'))
    review['proposal'] = dict(kind='UPGRADE')
    with pytest.raises(HTTPException):
        personal(document, snap)
    # Prior receipts must still be queryable after a proposal leaves signing scope.
    assert personal(document, snap, require_tip=False) == coin
