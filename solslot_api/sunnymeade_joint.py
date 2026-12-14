"""Verify short-lived, server-side readiness for Sunnymeade new orders only.

The pinned verifier is public. The API cannot sign, choose a ready rail or
upgrade a SmartDeed, bridge deposit or payment success to SOLS eligibility.
Receipt reconciliation and independently owned SOLS never call this guard.
"""
import hashlib
import json
import os
import stat

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .generation_sols_batch_assets import MAINNET_SOLS_TENDERS

PROFILE = '22e8e48a0285c7b8b99b82778a33674e52a4bc9d539b1ccef8325c7c691da6f0'
RAILS = ('baseUsdc', 'ethereumUsdc', 'ethereumUsdt', 'stripeCard', 'stripeAch')
CHECKS = ('productApproval', 'webhookReconciled', 'identityPolicy', 'prefunding',
          'holdsAndReversals', 'partialFundingRights', 'mixedReserveCoverage',
          'exactCustomerDelivery', 'custodyAndRestore', 'customerCheckout')
DENY = 'SOLS_LAUNCH_NOT_READY'


def canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def binding(catalog, governance_coin):
    """Commit to the provider-verified catalogue without unstable queue metadata."""
    from .sunnymeade_sols import COLLECTION, SOLS, GENERATION
    prices = catalog['signedPricesByAsset']
    allowed = catalog['approvedPaymentAssets']
    if (set(prices) != MAINNET_SOLS_TENDERS or len(allowed) != 3
            or {a['assetId'] for a in allowed if a['decimals'] == 3} != MAINNET_SOLS_TENDERS
            or set(catalog['deedReference']['paymentAtomicByAsset']) != MAINNET_SOLS_TENDERS
            or catalog['generationId'] != GENERATION):
        raise ValueError(DENY)
    body = {k: catalog[k] for k in ('generationId', 'anchorHash', 'poolCoinId',
            'registryCoinId', 'statutesCoinId', 'feePolicy', 'valuationValidUntil', 'deedReference')}
    body.update(network='mainnet', collection='0x'+COLLECTION.hex(), sols='0x'+SOLS.hex(),
                profileSha256=PROFILE, governanceCoinId=governance_coin,
                inventory=catalog['inventory'],
                rounds={a: prices[a]['round']['roundHash'] for a in prices})
    return hashlib.sha256(canonical(body)).hexdigest()


def require_joint(settings, catalog, governance_coin, now):
    """Validate one shared receipt on every new request and before first dispatch."""
    try:
        path = settings.sunnymeade_joint_receipt_path
        public = settings.sunnymeade_joint_verifier_hex
        if not path or not os.path.isabs(path) or not public:
            raise ValueError(DENY)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as src:
            meta = os.fstat(src.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_size > 8192 or meta.st_mode & 0o022:
                raise ValueError(DENY)
            raw = src.read(8193)
        if len(raw) > 8192:
            raise ValueError(DENY)
        signed = json.loads(raw)
        if set(signed) != {'record', 'signature'} or raw != canonical(signed):
            raise ValueError(DENY)
        record = signed['record']
        verifier = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
        verifier.verify(bytes.fromhex(signed['signature']), canonical(record))
        start, end = record['checkedAt'], record['validUntil']
        if (type(start) is not int or type(end) is not int
                or not catalog['lastCheckedAt'] <= start <= now < end <= min(start + 45, catalog['validUntil'])
                or record['scope'] != 'solslot.mainnet.sunnymeade.sols.new-orders.v1'
                or record['binding'] != binding(catalog, governance_coin)
                or set(record) != {'checkedAt','validUntil','scope','binding','rails','checks'}
                or set(record['rails']) != set(RAILS) or set(record['checks']) != set(CHECKS)
                or any(record['rails'][k] is not True for k in RAILS)
                or any(record['checks'][k] is not True for k in CHECKS)):
            raise ValueError(DENY)
        for asset, proof in catalog['signedPricesByAsset'].items():
            r = proof['round']
            if (r['assetId'] != asset or r['assetDecimals'] != 3
                    or not r['validFrom'] <= now < end <= r['validUntil']):
                raise ValueError(DENY)
        return end
    except (InvalidSignature, TypeError, OSError, KeyError, ValueError, AttributeError,
            RecursionError, OverflowError) as exc:
        raise ValueError(DENY) from exc
