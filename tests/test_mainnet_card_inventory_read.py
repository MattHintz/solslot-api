"""The production inventory read must derive all authority from the selected network."""
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock
import pytest
from chia_rs.sized_bytes import bytes32

from solslot_api import generation_customer_inventory as inv


@pytest.mark.asyncio
@pytest.mark.parametrize('case,reason', [
    ('unspecified', 'GENERATION_CHANGED'), ('other-node', 'NETWORK_CHANGED'),
    ('other-founder', 'NETWORK_CHANGED'), ('other-chain', 'NETWORK_CHANGED'),
    ('no-issued-deeds', 'AUTHORITIES_INCOMPLETE')])
async def test_mainnet_read_does_not_borrow_the_testnet_authority_cache(case, reason, monkeypatch):
    from solslot_api import vault_card_authority_reads
    gen = bytes32(b'g'*32)
    node = AsyncMock(return_value={'network_name': 'testnet11' if case == 'other-node' else 'mainnet'})
    read = AsyncMock(return_value=NS(network='testnet11' if case == 'other-chain' else 'mainnet',
                                     economic_components={}))
    cache = AsyncMock(side_effect=AssertionError('staging cache used'))
    monkeypatch.setattr(inv, 'resolve_generation_chain', read)
    monkeypatch.setattr(vault_card_authority_reads, 'checkout_authority_history', cache)
    anchor = NS(issuance=NS(generation=gen),
                administrator=NS(identity_vaults=[NS(network=n) for n in
                                ['mainnet', 'mainnet', 'testnet11' if case == 'other-founder' else 'mainnet']]))
    with pytest.raises(ValueError, match=reason):
        await inv.resolve_current_primary_inventory(
            settings=NS(network='mainnet', deployment_generation_id=gen.hex()), anchor=anchor,
            provider=NS(get_network_info_primary=node), collection=gen, edition_hash=gen, metadata_root=gen,
            checkout_release='same-reviewed-checkout', **({} if case=='unspecified' else {'network':'mainnet'}))
    assert read.await_count == int(case in ('no-issued-deeds','other-chain'))
    cache.assert_not_awaited()


def test_mainnet_worker_requires_original_order_and_matching_deployment_before_dispatch(monkeypatch):
    from unittest.mock import Mock
    from solslot_api import stripe_delivery_worker as delivery
    from solslot_api import vault_card_store
    worker = object.__new__(delivery.StripeDeliveryWorker)
    worker.settings = NS(network='mainnet', mainnet_card_reconciliation_only=True,
                         payment_purchase_db_path='unused', deployment_generation_id='current',
                         stripe_account_id='acct_company', generation_chain_anchor_hash='approved')
    op = NS(payment_rail=delivery.PAYMENT_RAIL_STRIPE, delivery_kind=delivery.DELIVERY_SMARTDEED,
            purchase_id='purchase')
    load = Mock(return_value=None)
    monkeypatch.setattr(vault_card_store,'VaultCardStore', lambda _: NS(get=load))
    with pytest.raises(delivery.StripeDeliveryManualReview, match='original mainnet vault order is missing'):
        worker._check_saved_mainnet_card_outputs(op)
    load.return_value = NS(generation_id='older',account_id='acct_company',generation_anchor_hash='approved')
    with pytest.raises(delivery.StripeDeliveryManualReview, match='another deployment'):
        worker._check_saved_mainnet_card_outputs(op)
    worker.settings.network = 'testnet11'
    worker._check_saved_mainnet_card_outputs(op)
    assert load.call_count == 2
