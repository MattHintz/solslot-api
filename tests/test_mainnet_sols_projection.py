"""Synthetic evidence for the read gate. No node, wallet, signer or deployment."""
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace as NS

import pytest
from chia.types.blockchain_format.program import Program
from chia_rs import AugSchemeMPL
from chia_rs.sized_bytes import bytes32

from solslot_api.generation_sols_batch_assets import BatchCatPolicy, active_batch_cats
from solslot_api.generation_sols_batch_routes import batch_capability, require_payment_route
from solslot_api.generation_sols_batch_validators import generation_settings
from solslot_api.generation_sols_policy import REVIEWED_FEES
from solslot_api.generation_sols_projection import checked_price
from solslot_puzzles.payment_artifacts_v2 import (
    OracleObservationV1, build_oracle_round, oracle_operator_set_root,
    oracle_round_signature_message, oracle_round_to_json,
)
from solslot_puzzles.protocol_statutes_v1 import BridgeRoute


def key(n):
    return bytes32(bytes([n]) * 32)


def hx(value):
    return '0x' + value.hex()


# These Chia CAT IDs are independent of any user's EVM account.
CATS = (
    '0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d',
    '0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e',
    '0x634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c',
)
BYC = '0xae1536f56760e471ad85ead45f00d680ff9cca73b8cc3407be778f1c0c606eac'
from solslot_api.sunnymeade_sols import GENERATION
GEN = bytes32.from_hexstr(GENERATION)
NOW = 1500


def route(asset):
    target = bytes32.from_hexstr(asset)
    identity = Program.to([b'SOLSLOT_SUNNYMEADE_LOCAL_CAT_V1', GEN, target]).get_tree_hash()
    return BridgeRoute(identity, GEN, GEN, target, target, 3, 1)


@pytest.mark.parametrize('asset', CATS)
def test_exact_local_projection_is_required_by_coordinator_and_validator(asset):
    ids = [*CATS, BYC]
    policy = BatchCatPolicy.model_validate(dict(network='mainnet', generationId=hx(GEN),
        assets=[dict(assetId=v, decimals=3) for v in ids]))
    settings = NS(network='mainnet', deployment_generation_id=hx(GEN),
        generation_sols_batch_cat_policy=policy, payment_oracle_allowed_cat_asset_ids=ids,
        generation_preparation_path='', generation_preparation_hash='',
        generation_chain_anchor_path='', generation_chain_anchor_hash='')
    pool = NS(generation=GEN, permanent=NS(permanent_rules=NS(sols_tail_hash=key(2), sgt_tail_hash=key(3))))
    exact = route(asset)
    for actor in (settings, generation_settings(settings)):
        assert active_batch_cats(actor, pool, map(route, ids)) == {bytes32.from_hexstr(k): 3 for k in CATS}
        assert not active_batch_cats(actor, pool, [exact, object()])
        assert not active_batch_cats(actor, pool, [route(BYC)])
        for fault in (dict(active=True), dict(active=0), dict(decimals=6), dict(decimals=3.0),
                      dict(route_id=GEN), dict(asset_id=GEN), dict(remote_asset_id=GEN),
                      dict(source_chain_id=key(4)), dict(destination_chain_id=key(4)), {}):
            other = replace(exact, **fault)
            if fault:
                assert not active_batch_cats(actor, pool, [other])
            assert not active_batch_cats(actor, pool, [exact, other])


def fixture():
    keys = tuple(AugSchemeMPL.key_gen(bytes(key(n))) for n in (31, 32, 33))
    pubs = tuple(bytes(k.get_g1()) for k in keys)
    prices = {}
    for rate, item in enumerate(CATS, start=99):
        asset = bytes32.from_hexstr(item)
        observations = tuple(OracleObservationV1(key(n), asset, 3, rate, NOW-10, NOW+60, key(n+3))
                             for n in (50, 51))
        row = build_oracle_round(network='mainnet', sequence=4, asset_id=asset, asset_decimals=3,
            operator_set_root=oracle_operator_set_root(pubs), observations=observations)
        message = oracle_round_signature_message(row.round_hash)
        prices[item] = dict(round=oracle_round_to_json(row), signatures=[
            dict(signerIndex=i, signature=hx(bytes(AugSchemeMPL.sign(keys[i], message)))) for i in (0, 1)])
    settings = NS(network='mainnet', deployment_generation_id=hx(GEN), generation_chain_anchor_hash=hx(key(2)),
                  generation_sols_batch_enabled=True, mainnet_confirmed_admin_only=True,
                  payment_oracle_operator_pubkeys=list(map(hx, pubs)))
    catalog = dict(ready=True, generationId=hx(GEN), feePolicy=REVIEWED_FEES, errorCode=None,
                   inventory=[dict(inventoryId=hx(key(6)))], nativePaymentReady=False,
                   lastCheckedAt=NOW, signedPricesByAsset=prices, anchorHash=settings.generation_chain_anchor_hash,
                   approvedPaymentAssets=[dict(assetId=k, decimals=3) for k in CATS])
    evidence = NS(network='mainnet')
    book = NS(network='mainnet', generation_id=hx(GEN), sols_asset=key(7), catalog=lambda: deepcopy(catalog),
              approved_assets=frozenset(bytes32.from_hexstr(k) for k in CATS))
    state = NS(generation_sols_orders=book, protocol_submitter=NS(mainnet_sols_batch=True),
               generation_index=NS(verified=True, evidence=evidence, store=NS(status=lambda *a, **k: dict(status='READY'))),
               generation_sols_observer=NS(published_evidence=evidence, published_catalog=deepcopy(catalog)))
    return settings, catalog, book, state


def test_mainnet_catalog_rechecks_exact_two_signature_non_parity_prices(monkeypatch):
    settings, catalog, book, state = fixture()
    monkeypatch.setattr('solslot_api.generation_sols_batch_routes.time.time', lambda: NOW)
    for rate, item in enumerate(CATS, start=99):
        asset = bytes32.from_hexstr(item)
        assert checked_price(state, settings, book, catalog, asset, NOW).price_usd_minor_per_asset == rate
        # Price validity alone is insufficient without a verified release and assignment.
        with pytest.raises(ValueError, match="SOLS_LAUNCH_NOT_READY"):
            require_payment_route(book, asset, state=state, settings=settings)
    for other in (None, bytes32.from_hexstr(BYC), key(10)):
        with pytest.raises(ValueError, match='SOLS_PAYMENT_PRICE_UNAVAILABLE'):
            checked_price(state, settings, book, catalog, other, NOW)
        with pytest.raises(ValueError, match="SOLS_LAUNCH_NOT_READY"):
            require_payment_route(book, other, state=state, settings=settings)
    state.generation_index.evidence = NS(network='mainnet')
    result = batch_capability(NS(app=NS(state=state)), settings)
    assert not result['enabled'] and not result['catalog']['ready']
    assert result['catalog']['approvedPaymentAssets'] == []


@pytest.mark.parametrize('fault', [
    'stale', 'expired', 'unsupported', 'foreign', 'changed', 'missing', 'precision',
    'restarted', 'stale_index', 'duplicate_oracle', 'wrong_anchor', 'native', 'disabled',
])
def test_untrusted_prices_and_partial_route_sets_are_not_accepted(fault):
    settings, catalog, book, state = fixture()
    proof = catalog['signedPricesByAsset'][CATS[0]]
    if fault == 'stale': catalog['lastCheckedAt'] -= 46
    if fault == 'expired': proof['round']['validUntil'] = NOW
    if fault == 'unsupported': proof['round']['assetId'] = BYC
    if fault == 'foreign': proof['round']['network'] = 'testnet11'
    if fault == 'changed': proof['round']['priceUsdMinorPerAsset'] = 100
    if fault == 'missing': del catalog['signedPricesByAsset'][CATS[1]]
    if fault == 'precision': proof['round']['assetDecimals'] = 6
    if fault == 'restarted': state.generation_sols_observer.published_evidence = None
    if fault == 'stale_index': state.generation_index.verified = False
    if fault == 'duplicate_oracle': proof['signatures'][1] = proof['signatures'][0]
    if fault == 'wrong_anchor': catalog['anchorHash'] = hx(key(7))
    if fault == 'native': catalog['nativePaymentReady'] = True
    if fault == 'disabled': settings.generation_sols_batch_enabled = False
    state.generation_sols_observer.published_catalog = deepcopy(catalog)
    with pytest.raises(ValueError, match='SOLS_PAYMENT_PRICE_UNAVAILABLE'):
        checked_price(state, settings, book, catalog, bytes32.from_hexstr(CATS[0]), NOW)


def test_other_generation_cannot_reuse_asset_policy():
    other = key(1)
    policy = BatchCatPolicy.model_validate(dict(network="mainnet", generationId=hx(other),
        assets=[dict(assetId=v, decimals=3) for v in CATS]))
    settings = NS(network="mainnet", deployment_generation_id=hx(other),
        generation_sols_batch_cat_policy=policy, payment_oracle_allowed_cat_asset_ids=list(CATS))
    pool = NS(generation=other, permanent=NS(permanent_rules=NS(sols_tail_hash=key(2), sgt_tail_hash=key(3))))
    asset = bytes32.from_hexstr(CATS[0])
    identity = Program.to([b'SOLSLOT_SUNNYMEADE_LOCAL_CAT_V1', other, asset]).get_tree_hash()
    assert not active_batch_cats(settings, pool, [BridgeRoute(identity, other, other, asset, asset, 3, 1)])
