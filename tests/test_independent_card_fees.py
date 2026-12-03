"""Connect the current buyer worker's native BLS requests to a disposable private signer."""
from dataclasses import replace
import multiprocessing
import os
from pathlib import Path
import secrets
import tempfile

import pytest
from chia.types.blockchain_format.program import Program
from chia_rs import AugSchemeMPL, Coin, G2Element
from solslot_api.faucet import Faucet
from solslot_api import vault_card_reservations as reserve
from tests import test_vault_stripe_protection as protection
from solslot_api.vault_card_field.private_fee_policy import FeeAuthority, FeeScope, SignerSocket, request_signature
from solslot_api.vault_card_field.journal_read import JournalView
from solslot_api.vault_card_field.remote_wallet import FieldFeeWallet
from types import SimpleNamespace


# This known, synthetic key belongs exclusively to the upstream local test fixture.
# Its address and six coins match that fixture's complete chain. Field credentials never enter the test.
ROLES = ('reservation','receipt_parent','receipt_fee','delivery_fee','return_0','return_1')


def run_private(ready, address, secret, scope, sources, role, database, now):
    scope = replace(scope,coins={role:Coin.from_json_dict(c) for role,c in scope.coins.items()})
    till = Faucet.from_seed_hex('21' * 32, 'testnet11')
    paths, pubkeys, threshold = sources
    journal = JournalView(purchases=paths[0], deliveries=paths[1], funding=paths[2],
                          settings=SimpleNamespace(zkpassport_validator_pubkeys=pubkeys,
                                                   zkpassport_validator_threshold=threshold,
                                                   zkpassport_validator_urls=[f"https://fixture{i}.invalid" for i in range(len(pubkeys))]),
                          till=till, scope=scope, buyer_live=lambda: now < scope.intake_end)
    service = FeeAuthority(scope, till, journal.resolve, database, clock=lambda:now)
    with SignerSocket(address,service,secret,os.getuid()) as server:
        ready.set()
        server.serve_forever()


@pytest.mark.asyncio
@pytest.mark.parametrize('outcome',['delivered','returned'])
async def test_six_roles_use_constrained_native_key(tmp_path, monkeypatch, outcome):
    old_reserve = reserve.submit_reservation
    old_fixture = protection.fixture
    captured = {}
    completed = []
    # Short path keeps the fixture portable to Linux's AF_UNIX address length.
    with tempfile.TemporaryDirectory(prefix='ss-card-fee-') as network:
        async def prep_fixture(*args, **kwargs):
            f = await old_fixture(*args, **kwargs)
            captured['clock'] = lambda:f.clock[0]
            return f

        async def sponsored_reservation(app, order, purchases, saved):
            worker = app.state.stripe_delivery_worker
            till = worker.faucet
            now = int(__import__('time').time())
            rows = await worker.provider.get_coin_records_by_puzzle_hash(till.address_hex,include_spent=False)
            coins = sorted((Coin.from_json_dict(r['coin']) for r in rows),key=lambda c:int(c.amount))
            assert len(coins) == 6
            cap = min(worker.submitter.policy.maximum_mojos, order.maximum_fee_per_stage_mojos)
            scope = FeeScope('testnet11', order.purchase_id,order.release_id,order.batch_hash,order.vault_launcher_id,
                        dict(zip(ROLES,coins,strict=True)),tuple(order.original_coin_ids),tuple(order.reserved_coin_ids),
                        cap,5*cap+2,now-60,order.expires_at-1950,order.expires_at-1,order.expires_at,order.expires_at+7200)
            captured['clock'] = lambda:now
            fixture_key = secrets.token_bytes(32)
            expected_pubkey = till.key.wallet_pk
            domain = till.agg_sig_me_data

            def private_request(coin, program):
                role = next(r for r,x in scope.coins.items() if x == coin)
                moment = captured['clock']()
                sources = ([worker.settings.payment_purchase_db_path, worker.store.path, worker.submitter.funding_store.path],
                           worker.settings.zkpassport_validator_pubkeys, worker.settings.zkpassport_validator_threshold)
                fee = sum(part.at('rf').as_int() for part in program.as_iter() if part.first().as_int() == 52)
                request = dict(release=scope.release,purchase=scope.purchase,role=role,
                               fee=fee,conditionsHash=program.get_tree_hash().hex())
                # The child owns the only private signing implementation called by the worker.
                # The stage is captured from the actual original durable funding/receipt and verified claim.
                ctx=multiprocessing.get_context('spawn')
                wire_scope=replace(scope,coins={name:c.to_json_dict() for name,c in scope.coins.items()})
                ready=ctx.Event()
                address=str(Path(network)/('fee-'+str(len(completed))+'.sock'))
                process=ctx.Process(target=run_private,args=(ready,address,fixture_key,wire_scope,sources,role,str(tmp_path/'fee-ledger.sqlite'),moment))
                process.start()
                try:
                    assert ready.wait(15)
                    assert request_signature(address, secrets.token_bytes(32),request)=={'error':'Denied'}
                    for changed in (dict(purchase='0x'+'17'*32),dict(release='0x'+'18'*32),dict(fee=cap+1),
                                    dict(conditionsHash='23'*32),dict(rawConditions='unexpected'),
                                    dict(role='return_1' if role!='return_1' else 'receipt_parent')):
                        assert request_signature(address,fixture_key,{**request,**changed})=={'error':'Denied'}
                    signed = request_signature(address,fixture_key,request)
                    assert 'signature' in signed, (role, moment, fee, request['conditionsHash'])
                    assert request_signature(address,fixture_key,request)==signed
                    application_key = FieldFeeWallet(
                        'testnet11', bytes(expected_pubkey), address, fixture_key, roles=scope.coins,
                        purchase=scope.purchase, release=scope.release, expected_puzzle=till.address_hex)
                    signature = application_key._delegated_signature(coin, program)
                    assert signature.hex() == signed['signature']
                    message=bytes(Program.to((1,program)).get_tree_hash())+bytes(coin.name())+domain
                    assert AugSchemeMPL.verify(expected_pubkey,message,G2Element.from_bytes(signature))
                    completed.append(role)
                    return signature
                finally:
                    process.terminate();process.join(3)
            monkeypatch.setattr(till,'_delegated_signature',private_request)
            # The source application's test fixture still needs the public puzzle and public key.
            # Remove exposed private wallet handles from the buyer worker before its first signature.
            from types import SimpleNamespace
            till.master_sk=None
            till.key=SimpleNamespace(wallet_pk=expected_pubkey,puzzle=till.key.puzzle,
                                     puzzle_hash=till.key.puzzle_hash)
            return await old_reserve(app,order,purchases,saved)

        monkeypatch.setattr(reserve,'submit_reservation',sponsored_reservation)
        monkeypatch.setattr(protection,'fixture',prep_fixture)
        if outcome=='delivered':
            await protection.test_scoped_worker_paid_delivery_and_terminal_refund_exclusion(tmp_path,monkeypatch)
            assert set(completed)=={'reservation','receipt_parent','receipt_fee','delivery_fee'}
        else:
            await protection.test_expired_two_deed_chain_recovery_and_restart(tmp_path,monkeypatch,True)
            assert set(completed)=={'reservation','return_0','return_1'}


def test_split_requires_base_retirement_and_native_fresh_confirmed_change(tmp_path):
    from solslot_api.vault_card_field.private_fee_policy import SplitObservation, FixedTreasurySplit
    from chia_rs.sized_bytes import bytes32
    till = Faucet.from_seed_hex('19'*32,'testnet11')
    coin = Coin(bytes32(b'z'*32),till.address_puzzle_hash,997060453645)
    amounts = tuple(range(343089409,343089415))
    fee = 153052134
    live=[SplitObservation(coin,'testnet11',98,False,False,130,True,True,True,fee)]
    args=dict(release='fixture-scope',source=coin,child_amounts=amounts,key=till,
              observe=lambda _:live[0],journal=str(tmp_path/'split.sqlite'),earliest=100,latest=180,fee_cap=200000000,clock=lambda:135)
    service=FixedTreasurySplit(**args)
    def prepare(fee):
        change=coin.amount-sum(amounts)-fee
        conditions=Program.to([[51,coin.puzzle_hash,n] for n in (*amounts,change)]+[[52,fee]])
        req=dict(release='fixture-scope',coin='0x'+coin.name().hex(),fee=fee,conditionsHash=conditions.get_tree_hash().hex())
        return req,conditions
    original=live[0]
    req,conditions=prepare(fee)
    for diff in (dict(confirmed_height=0),dict(network='mainnet'),dict(spent=True),dict(pending=True),dict(observed_at=10),
                 dict(base_complete=False),dict(base_signer_retired=False),dict(other_grants_excluded=False),dict(fee_quote=fee+1)):
        live[0]=replace(original,**diff)
        with pytest.raises(ValueError): service.sign(req)
    live[0]=original
    for diff in (dict(conditionsHash='0'*64),dict(release='foreign'),dict(coin='0x'+'ab'*32),dict(fee=210000000)):
        with pytest.raises(ValueError): service.sign({**req,**diff})
    sig=service.sign(req)
    assert FixedTreasurySplit(**args).sign(req)==sig
    msg=bytes(Program.to((1,conditions)).get_tree_hash())+bytes(coin.name())+till.agg_sig_me_data
    assert AugSchemeMPL.verify(till.key.wallet_pk,msg,G2Element.from_bytes(bytes.fromhex(sig)))
    live[0]=replace(original,fee_quote=fee+1)
    with pytest.raises(ValueError,match='already'): service.sign(prepare(fee+1)[0])


@pytest.mark.asyncio
async def test_uncharged_hold_recovers_after_precharge_crash(tmp_path, monkeypatch):
    from unittest.mock import AsyncMock
    from solslot_api import vault_card_checkout, vault_stripe_protection as cover
    from solslot_api.vault_card_field import authorization as field
    from solslot_api.protocol_funding_store import ProtocolFundingStore
    from tests.test_inventory_timeout_recovery import record

    # Crash between the actual two-deed hold confirmation and precharge funding.
    monkeypatch.setattr(vault_card_checkout, 'allocate_current_card_coverage', AsyncMock(side_effect=[False]))
    f = await protection.fixture(tmp_path, monkeypatch)
    assert f.fondos.cards.get(f.o.purchase_id) is None
    items = cover.timeout_items(f.x.purchases, f.o.purchase_id)
    for attr, value in dict(RELEASE=f.o.release_id, PURCHASE=f.o.purchase_id, BATCH=f.o.batch_hash,
                            VAULT=f.o.vault_launcher_id, FEE_PER_STAGE=100, NATIVE_END=f.o.expires_at,
                            ACCESS_END=f.o.expires_at+7200).items():
        monkeypatch.setattr(field, attr, value)
    monkeypatch.setattr(field, 'funding_coins', lambda: dict(zip(ROLES, f.coins, strict=True)))
    f.x.app.state.vault_card_checkout = None
    monkeypatch.setattr(f.worker, 'current_card_order', lambda: None)

    async def recover():
        return await cover.prepare_unpaid_release(f.x.app, f.x.s, f.o, now=f.clock[0], session_evidence=None)

    assert not await recover()
    f.clock[0] = f.o.expires_at + 5
    f.node.get_mempool_items_by_coin_name.side_effect = lambda cid: [{}] if cid == f.o.reserved_coin_ids[0] else []
    assert not await recover()
    assert f.fondos.cards.get(f.o.purchase_id) is None
    f.node.get_mempool_items_by_coin_name.side_effect = None
    assert not await recover()
    assert {op['prepared']['feeCoinId'] for op in f.x.purchases.inventory_timeout_operations(f.o.purchase_id)} == {
        cover.hx(f.coins[i].name()) for i in (4, 5)}
    assert f.fondos.cards.get(f.o.purchase_id)['state'] == 'UNPAID_RETURNING'
    assert not f.x.store.dispatch(f.o.purchase_id)
    f.sub.funding_store = ProtocolFundingStore(f.fondos.path)
    for item, height in zip(items, (132, 139), strict=True):
        coin = item.release_spend.coin
        f.node.records[cover.hx(coin.name())] = record(coin, 121, height)
        f.node.records[cover.hx(item.successor.name())] = record(item.successor, height)
        f.x.r.spends[cover.hx(coin.name())] = item.release_spend.to_json_dict()
    f.node.height = 145
    assert await recover() and await recover()
    assert f.fondos.cards.get(f.o.purchase_id)['state'] == 'ABANDONED'
