"""Offline generation and buyer fixtures. No live coins, signers, wallets or network."""
import json
import time
from dataclasses import replace
from types import SimpleNamespace as NS
from unittest.mock import Mock
import pytest
from fastapi import FastAPI
from httpx import AsyncClient, ASGITransport
from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, construct_cat_puzzle, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    DEFAULT_HIDDEN_PUZZLE_HASH, calculate_synthetic_secret_key, puzzle_for_pk, solution_for_conditions)
from chia.wallet.trading.offer import Offer, OFFER_MOD_HASH
from chia.wallet.conditions import CreateCoin
from chia_rs import AugSchemeMPL, Coin
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from solslot_puzzles.generation_mint import GenerationMint, MainnetMintEdition
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_statutes import GenerationStatutes
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute, BridgeRoute
from solslot_puzzles.sols_economics_v3 import SolsEconomicState
from solslot_puzzles.payment_artifacts_v2 import (
    OracleObservationV1,build_oracle_round,oracle_operator_set_root,oracle_round_signature_message,oracle_round_to_json)
from solslot_api import generation_sols_batch_observer as observer, generation_sols_batch_routes as routes
from solslot_api.generation_sols_batches import GenerationSolsOrderBook, external_inputs
from solslot_api.generation_sols_batch_assets import BatchCatPolicy, MAINNET_SOLS_TENDERS
from solslot_api.sunnymeade_sols import GENERATION, COLLECTION, SOLS
from solslot_api.config import get_settings
from solslot_api.faucet import AGG_SIG_ME_DATA
from solslot_api.payment_quotes import SNAPSHOT_SCHEMA
from tests.test_vault_card_mainnet_consensus import signed_spends

def b(n): return bytes32(bytes([n])*32)
def h(v): return '0x'+v.hex()
GEN = bytes32.from_hexstr(GENERATION)
CATS = tuple(map(bytes32.from_hexstr, sorted(MAINNET_SOLS_TENDERS)))
BYC = bytes32.from_hexstr('0xae1536f56760e471ad85ead45f00d680ff9cca73b8cc3407be778f1c0c606eac')
PATH='/sols/batches'

def prices(tmp_path, now, network):
    ops = [AugSchemeMPL.key_gen(bytes(b(i))) for i in (31,32,33)]
    pubs = [bytes(k.get_g1()) for k in ops]
    data=[]
    for asset in (*CATS, BYC, bytes32.zeros):
        decimals=3 if asset!=bytes32.zeros else 12
        price=build_oracle_round(network=network,sequence=1,asset_id=asset,asset_decimals=decimals,
            operator_set_root=oracle_operator_set_root(pubs),observations=tuple(
                OracleObservationV1(b(i),asset,decimals,100,now-10,now+35,b(i+10)) for i in (45,46)))
        msg=oracle_round_signature_message(price.round_hash)
        data.append(dict(round=oracle_round_to_json(price),signatures=[
            dict(signerIndex=i,signature=h(bytes(AugSchemeMPL.sign(ops[i],msg)))) for i in (0,1)]))
    path=tmp_path/'price.json'
    path.write_text(json.dumps(dict(schema=SNAPSHOT_SCHEMA,generatedAt=now,rounds=data)))
    return path,pubs

def buyer(asset, now, network='mainnet'):
    sk=AugSchemeMPL.key_gen(bytes(b(43)))
    key=calculate_synthetic_secret_key(sk,DEFAULT_HIDDEN_PUZZLE_HASH)
    wallet=puzzle_for_pk(sk.get_g1())
    lineage=LineageProof(b(20),wallet.get_tree_hash(),uint64(500))
    puzzle=construct_cat_puzzle(CAT_MOD,asset,wallet)
    parent=Coin(b(20),puzzle.get_tree_hash(),uint64(500))
    coin=Coin(parent.name(),puzzle.get_tree_hash(),uint64(500))
    requested=Offer.notarize_payments({SOLS:[CreateCoin(b(6),uint64(10))]},[coin])
    drivers={SOLS:chia_cat_driver(SOLS),asset:chia_cat_driver(asset)}
    conditions=[[51,OFFER_MOD_HASH,500],[85,now+600],
                *[v.to_program() for v in Offer.calculate_announcements(requested,drivers)]]
    legs=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(coin,asset,wallet,
        solution_for_conditions(conditions),lineage_proof=lineage)]).coin_spends
    signed,count=signed_spends(legs,[key],network)
    assert count==1
    return Offer(requested,signed,drivers)

async def setup(tmp_path,monkeypatch,fault=None):
    now=int(time.time())
    path,pubs=prices(tmp_path, now, 'testnet11' if fault=='test_price' else 'mainnet')
    policy=BatchCatPolicy.model_validate({'network':'mainnet','generationId':GENERATION,
            'assets':[dict(assetId=h(a),decimals=3) for a in CATS]})
    s=NS(network='mainnet',mainnet_confirmed_admin_only=True,generation_sols_batch_enabled=True,
       deployment_generation_id=GENERATION,generation_chain_anchor_hash=h(b(12)),generation_sols_batch_cat_policy=policy,
       payment_oracle_allowed_cat_asset_ids=list(MAINNET_SOLS_TENDERS),payment_oracle_rounds_path=str(path),
       payment_oracle_operator_pubkeys=list(map(h,pubs)))
    book=GenerationSolsOrderBook(str(tmp_path/'orders.sqlite3'),GENERATION,SOLS,CATS,
                   network='mainnet',signature_data=AGG_SIG_ME_DATA['mainnet'])
    mark=CollectionStatute(COLLECTION,87000000000,87000000000,1,now-40,now+600,1)
    if fault=='short': mark=replace(mark,valid_until=now+15)
    if fault=='expired': mark=replace(mark,valid_until=now)
    if fault=='future': mark=replace(mark,valid_after=now+20)
    if fault=='paused_collection': mark=replace(mark,status=2)
    if fault=='lower_nav': mark=replace(mark,nav_micro_usd=86999999999)
    if fault=='raised_ceiling': mark=replace(mark,allocation_ceiling_micro_usd=87000000001)
    if fault=='other_mark': mark=replace(mark,collection_id=b(42))
    cat_routes=tuple(BridgeRoute(Program.to([b'SOLSLOT_SUNNYMEADE_LOCAL_CAT_V1',GEN,a]).get_tree_hash(),GEN,GEN,a,a,3,1) for i,a in enumerate((*CATS,BYC)))
    if fault=='wrong_key': cat_routes=(replace(cat_routes[0],route_id=b(44)),*cat_routes[1:])
    if fault=='duplicate_key': cat_routes+= (replace(cat_routes[0],route_id=b(44)),)
    if fault=='no_route': cat_routes=()
    if fault=='one': cat_routes=cat_routes[:1]
    st=Mock(spec=GenerationStatutes,generation=GEN,values=(86400,600,100,70,30,86400))
    st.economic_parameters.return_value=NS(nav_validity_seconds=86400)
    pool=Mock(spec=GenerationPool,generation=GEN,permanent=NS(permanent_rules=NS(sols_tail_hash=SOLS,sgt_tail_hash=b(92))))
    pool.permanent.reserve_puzzle_hash = b(90)
    pool.economics=NS(validate=lambda inv:None,economics=SolsEconomicState(False,0,0,0,0,1,1))
    receipt=NS(coin=NS(name=lambda:b(30)))
    terms=NS(technology_fee_bps=100,inventory_version=6,network='mainnet',share_ppm=10000,
             collection_id=COLLECTION,deed_launcher_id=b(15),base_amount_minor=75000,subtotal_minor=75750)
    if fault=='wrong_network': terms.network='testnet11'
    if fault=='wrong_share': terms.share_ppm=9_999
    if fault=='wrong_base': terms.base_amount_minor=75_001
    if fault=='wrong_subtotal': terms.subtotal_minor=75_751
    if fault=='old_inventory': terms.inventory_version=5
    if fault=='wrong_fee': terms.technology_fee_bps=99
    inv=NS(terms=terms,coin=receipt.coin,inner=Program.to(1).curry(Program.to([0]*7+[pubs])))
    if fault=='wrong_operators': inv.inner=Program.to(1).curry(Program.to([0]*7+[pubs[::-1]]))
    ed=Mock(spec=MainnetMintEdition,collection=b(40) if fault=='other_mint' else COLLECTION,
            generation=GEN,technology_fee_bps=100,
            rows=tuple(NS(share_ppm=10_000,base_usd_minor=75_000) for _ in range(100)))
    entries=[NS(edition=ed,before=NS(inventories=lambda ed:[inv]))] if fault!='pre_mint' else []
    held=(NS(collection_id=COLLECTION,deed_launcher_id=b(77),deed_value_micro_usd=87000000000),) if fault=='cap' else ()
    if fault == 'pending_elsewhere':
        held = (NS(collection_id=b(78),deed_launcher_id=b(77),deed_value_micro_usd=600000000),)
    gov=NS(reserve_status=fault!='unknown_funding',closed=NS(keys={COLLECTION} if fault=='funded' else {b(78)} if fault=='pending_elsewhere' else set()),funded_key=lambda key:key)
    ev=NS(network='mainnet',governance=NS(state=gov,current=receipt),registry=NS(current=receipt,state=NS(pause_mask=12 if fault=='paused' else 0)),
        economic_components={'pool':NS(state=pool,current=receipt,transitions=[NS(inventory=held)]),
        'mint':NS(state=Mock(spec=GenerationMint),transitions=entries),
        'statutes':NS(state=st,current=receipt,transitions=[NS(statute_kind='COLLECTION',statute_records=[mark]),
                 NS(statute_kind='ROUTE',statute_records=cat_routes)])})
    index=NS(evidence=ev,verified=True,store=NS(status=lambda *a,**kw:{'status':'STALE' if fault=='stale' else 'READY'}))
    async def estimate(**kwargs):
        return dict(full_node_synced=True,peak_height=100,mempool_size=0,mempool_max_size=100,
                    last_peak_timestamp=now-60 if fault=='chain_early' else now,node_time_utc=now)
    async def inventory(*args):
        if fault=='sold': raise ValueError('PRIMARY_INVENTORY_NOT_AVAILABLE')
        return inv,None,receipt
    async def network():
        from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE
        return dict(network_name='mainnet', network_prefix='xch', genesis_challenge=MAINNET_GENESIS_CHALLENGE.hex())
    from solslot_api.sols_delivery_receipt import puzzle
    reserve_hash = puzzle(SOLS, pool.permanent.reserve_puzzle_hash)
    async def reserves(identity, *, include_spent):
        assert identity == h(reserve_hash) and not include_spent
        if fault == 'reserve_read':
            raise TimeoutError()
        if fault == 'reserve_missing':
            return []
        rows = []
        for i in range(2 if fault == 'reserve_split' else 1):
            coin = Coin(b(89+i), b(48) if fault == 'reserve_wrong' else reserve_hash,
                        uint64(2 if fault == 'reserve_amount' else 1))
            rows.append(dict(coin=coin.to_json_dict(), confirmed_block_index=10,
                             spent_block_index=11 if fault == 'reserve_spent' else 0))
        return rows
    provider=NS(get_fee_estimate=estimate,get_network_info_primary=network,
                get_coin_records_by_puzzle_hash_primary=reserves)
    monkeypatch.setattr(observer,'current_inventory',inventory)
    ob=observer.GenerationSolsBatchObserver(book,index,NS(batch_operations=lambda:[]),provider,s,clock=lambda:now)
    await ob.run_once()
    app=FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_settings]=lambda:s
    app.state.generation_index=index
    app.state.generation_sols_orders=book
    app.state.generation_sols_observer=ob
    from solslot_api.sunnymeade_reserve_admission import ReserveClearance
    from solslot_api.sunnymeade_close import SourceAuthority, SCOPE
    import sqlite3
    path=tmp_path/'local-sale-intake.db'
    known=[(b(15).hex(),b(31 if fault=='wrong_roster' else 30).hex())]
    provision(tmp_path,monkeypatch,known+[(b(n).hex(),b(n+100).hex()) for n in range(32,131)])
    from solslot_api.sunnymeade_roster import require_roster
    gate=NS(path=path, scope=SCOPE)
    from contextlib import closing
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript('''CREATE TABLE slots(launcher TEXT PRIMARY KEY, coin TEXT UNIQUE, scope TEXT, rail TEXT, purchase TEXT, receipt TEXT);
            CREATE TABLE intake(scope TEXT PRIMARY KEY, phase TEXT, proof TEXT);
            CREATE TABLE baskets(purchase TEXT PRIMARY KEY, scope TEXT, shape TEXT, receipt TEXT);''')
        db.execute("INSERT INTO intake VALUES(?, 'OPEN', NULL)",(SCOPE,))
        require_roster(db, SCOPE, initialize=True)
    app.state.sunnymeade_sources=SourceAuthority(gate)
    app.state.sunnymeade_reserve_admission=lambda digest,at: ReserveClearance(
        digest, at, at+45, True, True, True, True)  # offline fixture only
    app.state.protocol_submitter=NS(mainnet_sols_batch=fault!='no_submitter')
    app.state.coinset=provider
    from tests.joint_test_receipt import install_receipt
    install_receipt(tmp_path,ob,now)
    return app,now,book

@pytest.mark.asyncio
@pytest.mark.parametrize('fault',['wrong_key','duplicate_key','wrong_roster','reserve_split','reserve_missing','reserve_read','reserve_spent',
    'reserve_wrong','reserve_amount','pending_elsewhere','unknown_funding','pre_mint','sold','test_price','future','expired','paused_collection','funded','other_mark',
   'wrong_share','wrong_base','wrong_subtotal','lower_nav','raised_ceiling','other_mint','wrong_fee','wrong_network','old_inventory','paused','no_route','wrong_operators','chain_early','stale','cap',
   'no_submitter','restart','reorg','price_expires','changed_catalog'])
async def test_deny_unusable_launch(tmp_path,monkeypatch,fault):
    app,now,book=await setup(tmp_path,monkeypatch,fault)
    if fault=='restart': app.state.generation_sols_observer=None
    if fault=='reorg': app.state.generation_index.evidence=object()
    if fault=='price_expires': monkeypatch.setattr(routes,'time',NS(time=lambda:now+35))
    if fault=='changed_catalog': book.save_catalog(book.catalog() | {'inventory':[]})
    async with AsyncClient(transport=ASGITransport(app=app), base_url='http://fixture') as client:
        status=(await client.get(PATH+'/status')).json()
        assert status['enabled'] is False and not status['catalog']['inventory']
        assert 'deedReference' not in status['catalog']
        signed=buyer(CATS[0],now)
        assert (await client.post(PATH+'/review',json=dict(generationId=GENERATION,offer=signed.to_bech32()))).status_code in (409,503)
        assert not book.waiting()

@pytest.mark.asyncio
@pytest.mark.parametrize('asset', [*CATS,BYC])
async def test_signed_orders_and_recovery_after_close(tmp_path,monkeypatch,asset):
    app,now,book=await setup(tmp_path,monkeypatch)
    signed=buyer(asset,now)
    coin,=external_inputs(signed)
    async def lookup(identity):
        assert identity==h(coin.name())
        return {'coin':coin.to_json_dict(),'confirmed_block_index':11,'spent_block_index':0,'spent':False}
    app.state.coinset.get_coin_record_by_name_primary=lookup
    async with AsyncClient(transport=ASGITransport(app=app), base_url='http://fixture') as client:
        status=(await client.get(PATH+'/status')).json()
        cat=status['catalog']
        assert status['enabled'] and cat['ready'] and cat['validUntil']==now+35
        assert {a['assetId'] for a in cat['approvedPaymentAssets']}==MAINNET_SOLS_TENDERS
        assert cat['deedReference']==dict(referenceUsdMinor='87000',wholeDeedSolsAtomic='261261',
            rateBasis='INITIAL',paymentAtomicByAsset={a:'757500' for a in MAINNET_SOLS_TENDERS})
        assert cat['nativePaymentReady'] is False and 'signedPricesByAsset' not in cat
        review=dict(generationId=GENERATION,offer=signed.to_bech32())
        payload=dict(**review,paymentAsset=h(asset),destination=h(b(6)),receiptKey=h(b(9)))
        r=await client.post(PATH+'/review',json=review)
        saved=await client.post(PATH+'/orders',json=payload)
        if asset==BYC:
            assert r.status_code==saved.status_code==503 and not book.waiting()
            return
        assert r.status_code==saved.status_code==200, (r.text,saved.text)
        assert r.json()['paymentAsset']==h(asset)
        ticket=saved.json()
        assert ticket['stage']=='WAITING_FOR_MATCH' and ticket['orderId']==r.json()['orderId']
        app.state.generation_index.verified=False
        assert not (await client.get(PATH+'/status')).json()['enabled']
        assert (await client.post(PATH+'/orders',json=payload)).json()==ticket
        url=PATH+'/orders/'+ticket['orderId']
        assert (await client.get(url,headers={'X-Solslot-Order-Receipt':h(b(9))})).json()==ticket
        assert (await client.get(url,headers={'X-Solslot-Order-Receipt':h(b(8))})).status_code==404
        gone=await client.post(url+'/remove',json={'generationId':GENERATION,'receiptKey':h(b(9))})
        assert gone.json()['stage']=='REMOVED_FROM_MATCHING'

@pytest.mark.asyncio
@pytest.mark.parametrize('fault',['one','short'])
async def test_first_routed_asset_and_exact_valuation_cutoff(tmp_path,monkeypatch,fault):
    app,now,book=await setup(tmp_path,monkeypatch,fault)
    async with AsyncClient(transport=ASGITransport(app=app), base_url='http://fixture') as client:
        status=(await client.get(PATH+'/status')).json()
        assert status['enabled'] is (fault=='short')
        if fault=='short':
            assert status['catalog']['validUntil']==book.catalog()['valuationValidUntil']==now+15
            monkeypatch.setattr(routes,'time',NS(time=lambda:now+15))
            assert not (await client.get(PATH+'/status')).json()['enabled']
        else:
            assert status['catalog']['approvedPaymentAssets']==[]
            assert (await client.post(PATH+'/review',json=dict(generationId=GENERATION,
                          offer=buyer(CATS[1],now).to_bech32()))).status_code==503

@pytest.mark.parametrize('asset',[None, h(BYC), h(b(9)), h(CATS[0])])
def test_prepared_orders_do_not_override_launch_policy(asset):
    from solslot_api.sunnymeade_sols import require_saved_tender
    book=NS(generation_id=GENERATION,sols_asset=SOLS,approved_assets=CATS,status=lambda _:dict(paymentAsset=asset))
    saved={'stage':'PREPARED','review':{'orderIds':['a']}}
    if asset==h(CATS[0]):
        require_saved_tender(book,saved)
    else:
        with pytest.raises(ValueError,match='SOLS_ASSET_NOT_SELECTED'):
            require_saved_tender(book,saved)
    require_saved_tender(book,dict(saved,stage='CONFIRMED'))


@pytest.mark.asyncio
async def test_first_mint_then_withdrawal_without_restart(tmp_path,monkeypatch):
    app,now,book=await setup(tmp_path,monkeypatch)
    state=app.state
    ob=state.generation_sols_observer
    index=state.generation_index
    edition=index.evidence.economic_components['mint'].transitions.pop()
    async with AsyncClient(transport=ASGITransport(app=app), base_url='http://fixture') as client:
        async def observe():
            await ob.run_once()
            return (await client.get(PATH+'/status')).json()
        assert not (await observe())['enabled']
        index.evidence.economic_components['mint'].transitions.append(edition)
        enabled=await observe()
        assert enabled['enabled'] and len(enabled['catalog']['inventory'])==1
        assert {row['assetId'] for row in enabled['catalog']['approvedPaymentAssets']}==MAINNET_SOLS_TENDERS
        assert (await client.post(PATH+'/review',json=dict(generationId=GENERATION,
                        offer=buyer(BYC,now).to_bech32()))).status_code==503
        index.evidence.economic_components['mint'].transitions.clear()
        assert not (await observe())['enabled']
        assert not book.catalog()['inventory']


@pytest.mark.asyncio
async def test_unchanged_prepared_delivery_and_recovery(tmp_path,monkeypatch):
    from solslot_api.sunnymeade_sols import require_first_dispatch
    app,now,book=await setup(tmp_path,monkeypatch)
    state=app.state
    settings=app.dependency_overrides[get_settings]()
    monkeypatch.setattr(book,'status',lambda _:dict(paymentAsset=h(CATS[0])))
    review={'orderIds':['a'],'expiresAt':now+20,'primaryCoinIds':[h(b(30))]}
    catalog = book.catalog()
    review.update(priceRoundHash=catalog['signedPricesByAsset'][h(CATS[0])]['round']['roundHash'],
                  solsPaymentAsset=h(CATS[0]), feeAllocations=['750000','5250','2250'],
                  reviewedRegistryCoinId=h(b(30)), reviewedGovernanceCoinId=h(b(30)))
    review.update(deedReference={k:catalog['deedReference'][k] for k in
                  ('referenceUsdMinor','wholeDeedSolsAtomic','rateBasis')},
                  reviewedPoolCoinId=catalog['poolCoinId'], reviewedStatutesCoinId=catalog['statutesCoinId'])
    saved={'stage':'PREPARED','review':review}
    def check(**changes):
        require_first_dispatch(state,settings,book,dict(saved,review=review|changes),now)
    check()
    with pytest.raises(ValueError,match='SOLS_SINGLE_SOURCE_REQUIRED'):
        check(primaryCoinIds=[h(b(30)),h(b(31))])
    for change in ({'priceRoundHash':h(b(91))},{'solsPaymentAsset':h(BYC)},{'feeAllocations':['757501']},
                   {'reviewedRegistryCoinId':h(b(91))},{'reviewedGovernanceCoinId':h(b(91))},
                   {'reviewedStatutesCoinId':h(b(91))},{'reviewedPoolCoinId':h(b(91))},
                   {'deedReference':{}},{'expiresAt':now},{'expiresAt':now+601},{'primaryCoinIds':[h(b(29))]}):
        with pytest.raises(ValueError,match='SOLS_SAVED_SETTLEMENT_CHANGED'):
            check(**change)
    state.generation_index.store.status=lambda *a,**kw:{'status':'STALE'}
    with pytest.raises(ValueError,match='SOLS_LAUNCH_NOT_READY'):
        check()
    for stage in ('RECONCILING','CONFIRMED'):
        require_first_dispatch(state,settings,book,dict(saved,stage=stage),now)


@pytest.mark.asyncio
async def test_large_offer_is_quoted_once_with_change(tmp_path,monkeypatch):
    app,now,book = await setup(tmp_path,monkeypatch)
    state = app.state
    mint = state.generation_index.evidence.economic_components['mint'].transitions[0]
    original, = mint.before.inventories(mint.edition)
    second = NS(terms=NS(**{**vars(original.terms),'deed_launcher_id':b(21)}),
                coin=NS(name=lambda:b(22)),inner=original.inner)
    mint.before.inventories=lambda _:[original,second]
    async def current(item,provider):
        return item,None,None
    monkeypatch.setattr(observer,'current_inventory',current)
    order = dict(stage='WAITING_FOR_MATCH',paymentAsset=h(CATS[0]),orderId=h(b(23)),paymentAmount='1515000')
    monkeypatch.setattr(book,'waiting',lambda _:[order])
    await state.generation_sols_observer.run_once()
    catalog = book.catalog()
    assert len(catalog['inventory']) == 2
    match, = catalog['suggestedMatches']
    assert match['primaryCoinIds'] == [h(b(30))]
    assert match['sourceCount'] == 1
    assert match['paymentAmount'] == match['changeAmount'] == '757500'


def provision(tmp_path,monkeypatch,rows):
    import json
    from hashlib import sha256
    COLL=h(COLLECTION)
    rows=sorted(rows)
    assert len(rows)==100
    assert len({x for x,_ in rows})==len({y for _,y in rows})==100
    raw=json.dumps(dict(generation=GENERATION,collection=COLL,pairs=[['0x'+d,'0x'+c] for d,c in rows]),
                   sort_keys=True,separators=(',',':')).encode()
    file=tmp_path/'synthetic-roster.json'
    file.write_bytes(raw)
    file.chmod(0o600)
    monkeypatch.setenv('SOLSLOT_ROSTER_PATH',str(file.resolve()))
    monkeypatch.setenv('SOLSLOT_ROSTER_SHA256',sha256(raw).hexdigest())
