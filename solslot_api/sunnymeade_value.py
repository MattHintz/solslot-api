"""Sunnymeade purchase controls. No signing, execution or independent CAT transfer rules."""
SERIES_USD_MICRO = 87_000_000_000
DEED_USD_MICRO = 870_000_000
DEED_MINOR = 75_000
SUBTOTAL_MINOR = 75_750
SHARE = 10_000
COUNT = 100


def edition_matches(edition):
    rows = getattr(edition, 'rows', ())
    return (isinstance(rows, (list, tuple)) and len(rows) == COUNT and
            all(row.share_ppm == SHARE and row.base_usd_minor == DEED_MINOR for row in rows))


def require_one(sources):
    if not isinstance(sources, (tuple, list)) or len(sources) != 1:
        raise ValueError('SOLS_SINGLE_SOURCE_REQUIRED')


def reference(quote):
    if (quote.deed_value_micro_usd != DEED_USD_MICRO or quote.seller_sols_mojos <= 0
            or quote.reserve_sols_mojos_paid + quote.fresh_sols_mojos_minted != quote.seller_sols_mojos):
        raise ValueError('SOLS_REFERENCE_MISMATCH')
    return {'referenceUsdMinor': str(DEED_USD_MICRO // 10000),
            'wholeDeedSolsAtomic': str(quote.seller_sols_mojos),
            'rateBasis': 'INITIAL' if quote.used_bootstrap_price else 'RESERVE'}


def offer_preview(quote, prices):
    # Use each eligible CAT's authenticated price and precision. Never assume parity.
    amounts = {}
    for asset, evidence in prices.items():
        row = evidence['round']
        rate = int(row['priceUsdMinorPerAsset'])
        if rate <= 0 or row['assetId'] != asset or row['assetDecimals'] != 3:
            raise ValueError('SOLS_INVALID_QUOTE_ASSET')
        amounts[asset] = str((SUBTOTAL_MINOR * 1000 + rate - 1) // rate)
    return dict(reference(quote), paymentAtomicByAsset=amounts)
