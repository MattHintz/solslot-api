"""First-collection release constraints. No authority to sign or submit."""
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_mint import MainnetMintEdition
from solslot_puzzles.sols_pool_v4 import governed_deed_value
from solslot_puzzles.sols_economics_v3 import quote_deed_to_sols

from .generation_sols_batch_assets import MAINNET_SOLS_TENDERS
from .generation_sols_policy import REVIEWED_FEES
from .sunnymeade_value import (
    DEED_MINOR, SUBTOTAL_MINOR, SHARE, SERIES_USD_MICRO, edition_matches, require_one,
)

# Public identifiers from the confirmed launch anchor and the Sunnymeade ballot.
from .sunnymeade_issuance.mint_preflight import GENERATION, COLLECTION as COLLECTION_ID
SOLS = bytes32.from_hexstr('0x566613671421ce11274cc0b181ad7466968aae5e29886d876d4ace89e2fb300f')
COLLECTION = bytes32.from_hexstr(COLLECTION_ID)


def active_valuation(pool, statutes, collections, governance, now):
    if ('0x' + pool.generation.hex() != GENERATION or statutes.generation != pool.generation
            or pool.permanent.permanent_rules.sols_tail_hash != SOLS):
        raise ValueError('SOLS_LAUNCH_GENERATION_CHANGED')
    from .sunnymeade_reserve_guard import require_first_sale_reserve
    require_first_sale_reserve(pool)
    matches = [record for record in collections if record.collection_id == COLLECTION]
    if len(matches) != 1:
        raise ValueError('SOLS_AWAITING_APPLIED_VALUATION')
    mark = matches[0].validate()
    if (mark.nav_micro_usd != SERIES_USD_MICRO or mark.allocation_ceiling_micro_usd != SERIES_USD_MICRO
            or mark.status != 1 or not mark.valid_after <= now < mark.valid_until
            or mark.valid_until - mark.valid_after > statutes.economic_parameters().nav_validity_seconds
            or (governance.reserve_status and governance.funded_key(COLLECTION) in governance.closed.keys)):
        raise ValueError('SOLS_COLLECTION_UNAVAILABLE')
    return mark


def eligible_edition(edition, pool):
    return (isinstance(edition, MainnetMintEdition) and edition.collection == COLLECTION
            and edition_matches(edition) and edition.generation == pool.generation and edition.technology_fee_bps == REVIEWED_FEES['feeBps'])


def check_source(terms, mark, pool, inventory):
    if (terms.network != 'mainnet' or terms.inventory_version != 6 or terms.collection_id != COLLECTION
            or terms.share_ppm != SHARE or terms.base_amount_minor != DEED_MINOR
            or terms.subtotal_minor != SUBTOTAL_MINOR
            or terms.technology_fee_bps != REVIEWED_FEES['feeBps']
            or any(entry.deed_launcher_id == terms.deed_launcher_id for entry in inventory)):
        raise ValueError('SOLS_INELIGIBLE_MINT')
    value = governed_deed_value(mark, terms.share_ppm)
    used = sum(row.deed_value_micro_usd for row in inventory if row.collection_id == COLLECTION)
    if used + value > mark.allocation_ceiling_micro_usd:
        raise ValueError('SOLS_RESERVE_CAP_EXCEEDED')
    # The native quote handles the genesis seed and subsequent valuations.
    return quote_deed_to_sols(pool.economics.economics, deed_value_micro_usd=value)


def require_available(state, settings, book, catalog, now):
    """A replayed database row, a stale observer or an expired quote cannot open orders."""
    index = getattr(state, 'generation_index', None)
    observer = getattr(state, 'generation_sols_observer', None)
    if (not settings.generation_sols_batch_enabled or not settings.mainnet_confirmed_admin_only
            or book.network != 'mainnet' or book.generation_id != GENERATION
            or settings.deployment_generation_id != GENERATION or book.sols_asset != SOLS
            or not getattr(getattr(state, 'protocol_submitter', None), 'mainnet_sols_batch', False)
            or not getattr(index, 'verified', False) or index.evidence is None
            or index.store.status(now, verified_in_process=True)['status'] != 'READY'
            or getattr(observer, 'published_evidence', None) is not index.evidence
            or not catalog or catalog != observer.published_catalog
            or catalog.get('generationId') != GENERATION or catalog.get('feePolicy') != REVIEWED_FEES
            or catalog.get('anchorHash') != settings.generation_chain_anchor_hash
            or catalog.get('ready') is not True or catalog.get('errorCode') is not None
            or type(catalog.get('lastCheckedAt')) is not int or not 0 <= now - catalog['lastCheckedAt'] <= 45
            or type(catalog.get('validUntil')) is not int or now >= catalog['validUntil']
            or not catalog.get('inventory')
            or any(row.get('collectionId') != '0x' + COLLECTION.hex() for row in catalog['inventory'])
            or catalog.get('nativePaymentReady') is not False
            or not catalog.get('approvedPaymentAssets')
            or any(entry.get('assetId') not in MAINNET_SOLS_TENDERS or entry.get('decimals') != 3
                   for entry in catalog['approvedPaymentAssets'])):
        raise ValueError('SOLS_LAUNCH_NOT_READY')
    from .sunnymeade_reserve_guard import recheck_first_sale_pool
    recheck_first_sale_pool(index.evidence, catalog)
    from .generation_sols_projection import require_projection
    require_projection(state, settings, book, catalog, now)
    from .sunnymeade_joint import require_joint
    gov = '0x' + index.evidence.governance.current.coin.name().hex()
    end = require_joint(settings, catalog, gov, now)
    # This host check covers the period after an installment and before a
    # canonical full-funding bill exists. A signed launch receipt alone can
    # outlive a changed reserve. A read failure is never an empty ledger.
    from .sunnymeade_joint import binding
    reader = getattr(state, 'sunnymeade_reserve_admission', None)
    try:
        from .sunnymeade_reserve_admission import ReserveClearance
        digest = binding(catalog, gov)
        decision = reader(digest, now) if callable(reader) else None
        if type(decision) is ReserveClearance:
            from .sunnymeade_close import intake_open, SourceAuthority
            if type(getattr(state, 'sunnymeade_sources', None)) is not SourceAuthority:
                raise ValueError('SOLS_LAUNCH_NOT_READY')
            intake_open(state.sunnymeade_sources.placement,catalog['inventory'])
            return min(end, decision.deadline(digest, now))
    except Exception as exc:
        raise ValueError('SOLS_LAUNCH_NOT_READY') from exc
    raise ValueError('SOLS_LAUNCH_NOT_READY')


def require_saved_tender(book, saved):
    """Retain legacy receipts but never dispatch a disallowed saved tender."""
    if saved['stage'] == 'CONFIRMED':
        return
    identities = saved['review']['orderIds']
    assets = {book.status(identity)['paymentAsset'] for identity in identities}
    if (book.generation_id != GENERATION or book.sols_asset != SOLS
            or len(assets) != 1 or not assets.issubset(MAINNET_SOLS_TENDERS)
            or not all(bytes32.from_hexstr(asset) in book.approved_assets for asset in assets)):
        raise ValueError('SOLS_ASSET_NOT_SELECTED')
    return next(iter(assets))


def require_first_dispatch(state, settings, book, saved, now):
    """Only start funding while the exact reviewed sale is still eligible.

    Previously funded operations must retain their own native admission and
    reconciliation path, even after inventory has moved.
    """
    asset = require_saved_tender(book, saved)
    if saved['stage'] != 'PREPARED':
        return
    catalog = book.catalog()
    require_available(state, settings, book, catalog, now)
    review = saved['review']
    sources = review.get('primaryCoinIds', [])
    require_one(sources)
    price = catalog.get('signedPricesByAsset', {}).get(asset, {}).get('round', {})
    reference = catalog.get('deedReference') or {}
    if (not price.get('roundHash') or price['roundHash'] != review.get('priceRoundHash')
            or review.get('solsPaymentAsset') != asset
            or review.get('reviewedRegistryCoinId') != catalog['registryCoinId']
            or review.get('reviewedGovernanceCoinId') != '0x' + state.generation_index.evidence.governance.current.coin.name().hex()
            or str(sum(int(v) for v in review.get('feeAllocations', ()))) != reference.get('paymentAtomicByAsset', {}).get(asset)
            or review.get('deedReference') != {k: reference.get(k)
                                        for k in ('referenceUsdMinor', 'wholeDeedSolsAtomic', 'rateBasis')}
            or review.get('reviewedPoolCoinId') != catalog['poolCoinId']
            or review.get('reviewedStatutesCoinId') != catalog['statutesCoinId']
            or not set(sources) <= {row['currentCoinId'] for row in catalog['inventory']}
            or type(review.get('expiresAt')) is not int
            or not now < review['expiresAt'] <= catalog['valuationValidUntil']
            or asset not in {row['assetId'] for row in catalog['approvedPaymentAssets']}):
        raise ValueError('SOLS_SAVED_SETTLEMENT_CHANGED')
