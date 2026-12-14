from types import SimpleNamespace

import pytest
from chia.wallet.trading.offer import Offer
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import DEFAULT_HIDDEN_PUZZLE_HASH, calculate_synthetic_secret_key
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from chia_rs.sized_ints import uint64
from fastapi.testclient import TestClient

from solslot_api.faucet import AGG_SIG_ME_DATA
from solslot_api.generation_operations import prove_mainnet_batch_outputs
from solslot_api.generation_sols_batch_assets import BatchCatPolicy, MAINNET_BATCH_CAT_IDS
from solslot_api.generation_sols_batches import GenerationSolsOrderBook, verify_order_signature
from solslot_api.generation_storage import GenerationStorageError
from solslot_api.mainnet_confirmed_admin import allowed
from solslot_api.validator_app import create_validator_app
from solslot_api.validator_settings import ValidatorSettings
from tests.test_generation_sols_orders import DEST, GEN, SOLS, h, offer
from tests.test_validator_app import _settings


def test_mainnet_domain_rejects_testnet_and_launch_book_rejects_even_signed_native_tenders(tmp_path):
    test_offer = offer()
    spends = test_offer._bundle.coin_spends
    key = calculate_synthetic_secret_key(AugSchemeMPL.key_gen(b'S'*32), DEFAULT_HIDDEN_PUZZLE_HASH)
    domain = AGG_SIG_ME_DATA['mainnet']
    mainnet_signature = AugSchemeMPL.aggregate([
        AugSchemeMPL.sign(key, message)
        for spend in spends
        for _, message in pkm_pairs_for_conditions_dict(
            conditions_dict_for_solution(spend.puzzle_reveal, spend.solution, DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM),
            spend.coin, domain,
        )
    ])
    mainnet_offer = Offer(test_offer.requested_payments, WalletSpendBundle(spends, mainnet_signature),
                          test_offer.driver_dict)
    path = str(tmp_path/'order.sqlite3')
    book = GenerationSolsOrderBook(path, GEN, SOLS, signature_data=domain, network='mainnet')
    with pytest.raises(ValueError, match='ORDER_SIGNATURE_INVALID'):
        verify_order_signature(test_offer, additional_data=domain)
    with pytest.raises(ValueError, match='ORDER_SIGNATURE_INVALID'):
        verify_order_signature(mainnet_offer)
    verify_order_signature(mainnet_offer, additional_data=domain)
    with pytest.raises(ValueError, match='SOLS_ASSET_NOT_SELECTED'):
        book.place(mainnet_offer, payment_asset=None, destination=DEST, now=1000)
    assert not book.waiting()
    with pytest.raises(GenerationStorageError):
        GenerationSolsOrderBook(path, GEN, SOLS)


def test_mainnet_cat_policy_uses_exact_ids_with_three_decimals():
    approved = [{'assetId':asset, 'decimals':3} for asset in sorted(MAINNET_BATCH_CAT_IDS)]
    fields = {'network':'mainnet', 'generationId':GEN}
    assert len(BatchCatPolicy.model_validate(fields | {'assets':approved}).assets) == 4
    for wrong in ({'assetId':'0x'+h(8).hex(),'decimals':3}, approved[0] | {'decimals':6}):
        with pytest.raises(ValueError, match='exact approved asset IDs'):
            BatchCatPolicy.model_validate(fields | {'assets':[wrong]})


def test_mainnet_batch_routes_are_selected_separately_from_existing_admin_routes():
    path = '/admin/generation/sols-batches/submit'
    assert allowed('POST', path, batch=True)
    assert not allowed('POST', path)
    assert not allowed('GET', path, batch=True)
    assert not allowed('POST', '/admin/generation/operations/submit', batch=True)


def test_mainnet_validator_exposes_only_batch_signing_and_health(tmp_path):
    configuration = _settings(tmp_path).model_dump() | {
        'network': 'mainnet', 'evm_chain_id': 8453, 'deployment_generation_id': GEN,
        'generation_primary_url': 'https://mainnet.example.invalid',
        'generation_chain_anchor_path': str(tmp_path / 'anchor.json'),
        'generation_chain_anchor_hash': GEN,
        'generation_preparation_path': str(tmp_path / 'preparation.json'),
        'generation_preparation_hash': GEN,
        'generation_sols_batch_enabled': True,
        'generation_sols_batch_cat_policy': {
            'network': 'mainnet', 'generationId': GEN,
            'assets': [{'assetId': asset, 'decimals': 3} for asset in sorted(MAINNET_BATCH_CAT_IDS)],
        },
    }
    with pytest.raises(ValueError, match='independent mainnet generation evidence and ledger'):
        ValidatorSettings.model_validate(configuration | {'stripe_settlement_enabled': True})
    with pytest.raises(ValueError, match='independent mainnet generation evidence and ledger'):
        ValidatorSettings.model_validate(configuration | {'ledger_db_path': './old-testnet-ledger.db'})
    client = TestClient(create_validator_app(settings=ValidatorSettings.model_validate(configuration)))
    assert client.post('/v1/generation/identity/sign', json={}).status_code == 404
    assert client.post('/v1/generation/primary-sols/sign', json={}).status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize('wrong', [None, 'height', 'coin', 'reorg'])
async def test_mainnet_batch_checks_created_coins_and_rechecks_the_confirmation(wrong):
    puzzle = Program.to(1)
    origin = Coin(h(5), puzzle.get_tree_hash(), uint64(20))
    bundle = SpendBundle([make_spend(origin, puzzle, Program.to([[51, h(7), 9], [51, h(8), 10]]))], G2Element())
    outputs = {'0x'+coin.name().hex():coin for coin in bundle.additions()}
    read = set()

    async def coin_record(identity):
        coin = outputs[identity]
        read.add(identity)
        amount = coin.amount + (wrong == 'coin')
        return {'coin': coin.to_json_dict() | {'amount':int(amount)},
            'confirmed_block_index':199 if wrong == 'height' else 200,
            'spent_block_index':0, 'spent':False}

    async def observe(_):
        return {'status':'CONFIRMED', 'confirmed_height':201 if wrong == 'reorg' else 200}
    provider = SimpleNamespace(get_coin_record_by_name_primary=coin_record, observe_exact_protocol_bundle=observe)
    if wrong is None:
        await prove_mainnet_batch_outputs(provider, bundle.to_json_dict(), 200)
        assert read == set(outputs)
    else:
        with pytest.raises(ValueError):
            await prove_mainnet_batch_outputs(provider, bundle.to_json_dict(), 200)
