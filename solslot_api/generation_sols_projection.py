"""Additional read checks on an already authorized SOLS batch catalog.

A persisted row does not establish live authority. Keep the existing observer,
minted roster and independent validator checks at their own trust boundaries.
"""
from .generation_sols_batch_assets import MAINNET_SOLS_TENDERS
from .generation_sols_policy import REVIEWED_FEES
from .payment_quotes import parse_authorized_oracle_round


def require_projection(state, settings, book, catalog, now):
    """Reject stale, mismatched or incomplete Mainnet route publication."""
    try:
        index = state.generation_index
        observer = state.generation_sols_observer
        prices = catalog['signedPricesByAsset']
        assets = catalog['approvedPaymentAssets']
        if (settings.network != 'mainnet' or book.network != 'mainnet'
                or settings.generation_sols_batch_enabled is not True
                or settings.mainnet_confirmed_admin_only is not True
                or state.protocol_submitter.mainnet_sols_batch is not True
                or index.verified is not True or index.evidence is None
                or index.evidence.network != 'mainnet'
                or observer.published_evidence is not index.evidence
                or observer.published_catalog != catalog
                or index.store.status(now, verified_in_process=True)['status'] != 'READY'
                or catalog['generationId'] != book.generation_id
                or book.generation_id != settings.deployment_generation_id
                or catalog['anchorHash'] != settings.generation_chain_anchor_hash
                or catalog['feePolicy'] != REVIEWED_FEES
                or catalog['ready'] is not True or catalog['errorCode'] is not None
                or not catalog['inventory'] or catalog['nativePaymentReady'] is not False
                or type(catalog['lastCheckedAt']) is not int or not 0 <= now - catalog['lastCheckedAt'] <= 45
                or set(prices) != MAINNET_SOLS_TENDERS
                or len(assets) != len(prices) or {row['assetId'] for row in assets} != set(prices)
                or any(type(row['decimals']) is not int or row['decimals'] != 3 for row in assets)):
            raise ValueError
        for asset, proof in prices.items():
            row = proof['round']
            if (row['network'] != 'mainnet' or row['assetId'] != asset
                    or row['assetDecimals'] != 3 or type(row['assetDecimals']) is not int
                    or type(row['validFrom']) is not int or type(row['validUntil']) is not int
                    or not row['validFrom'] <= now < row['validUntil']):
                raise ValueError
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise ValueError('SOLS_PAYMENT_PRICE_UNAVAILABLE') from exc


def checked_price(state, settings, book, catalog, asset, now):
    """Verify the specific signed price again on new buyer orders only."""
    require_projection(state, settings, book, catalog, now)
    if asset is None or asset not in book.approved_assets or '0x' + asset.hex() not in MAINNET_SOLS_TENDERS:
        raise ValueError('SOLS_PAYMENT_PRICE_UNAVAILABLE')
    proof = catalog['signedPricesByAsset']['0x' + asset.hex()]
    try:
        value = parse_authorized_oracle_round(settings, proof)
        value.round.assert_live(now)
        if value.round.asset_id != asset or value.round.asset_decimals != 3 or value.round.network != 'mainnet':
            raise ValueError
    except (ValueError, TypeError, KeyError, AttributeError, RuntimeError) as exc:
        raise ValueError('SOLS_PAYMENT_PRICE_UNAVAILABLE') from exc
    return value.round
