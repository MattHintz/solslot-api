"""Immutable public terms for the separately funded single-order Testnet checkout."""
import hashlib
import json
import os
import stat
from pathlib import Path

from chia_rs import Coin
from chia_rs.sized_bytes import bytes32

from ..vault_card_native import EASTMORELAND_INDEPENDENT_CARD_RELEASE as RELEASE
from .intake_window import IntakeWindow

PURCHASE = '0x94d09c9430f55c24203092678c1d1d55f23199bf53b55259718ae689ab44e12f'
BATCH = '0x3ea5f8c849d5c58a34fb23e28466d0bb6d756408267afea750c9c56b3da29d3e'
VAULT = '0xee7fc9daeb6b72a140439557ca1bf3cdfa4d946bad3f7afe050ede41a9e26eca'
COLLECTION = '0x2186273445db018251c1d046f09f48f9a1d978aa373bac4bea126ebe5fd98653'
GENERATION = '0x2219d1e2dba64ceb4df84e70ce14b6b2d8d94b0e99350664dd3371c2f3234d57'
COMPANY_CHANGE = '0x934a2d1456737d95c02c1e520a488522f2c84973b8974f4636e317132f8fa827'
TREASURY = '0x985f94630074ea217d92a3bbe39813e9d7a1757405773a345b449b699150d8e0'
FEE_PER_STAGE = 343089406
MAX_NATIVE = 5 * FEE_PER_STAGE + 2
ACCESS_FROM = 1796352300
INTAKE_FROM = 1796355000
LATEST_START = 1796358600
LAST_ADMISSION = 1796359500
PAYMENT_END = 1796362200
NATIVE_END = 1796376600
ACCESS_END = 1796383800
if os.getenv('SOLSLOT_ONE_NATIVE_CARD')=='1':
    from .on_demand_binding import load_binding
    _once=load_binding();_scope=_once['scope']
    if _once['releaseId']!=RELEASE:raise ValueError('Isolated original source differs')
    from . import reference_card_profile as _ref
    if _once['schema']==_ref.SCHEMA:
        COMPANY_CHANGE,TREASURY=_ref.SOURCE,_ref.PUZZLE
    PURCHASE=_once['purchaseId'];BATCH=_once['batchHash']
    ACCESS_FROM=INTAKE_FROM=_scope['validFrom'];PAYMENT_END=_scope['paymentExpiresAt']
    NATIVE_END=_scope['expiresAt'];ACCESS_END=_once['recoveryExpiresAt']
    LAST_ADMISSION=PAYMENT_END-1950;LATEST_START=LAST_ADMISSION-900
ROLES = ('reservation', 'receipt_parent', 'receipt_fee', 'delivery_fee', 'return_0', 'return_1')


def funding_coins():
    parent, puzzle = (bytes32.from_hexstr(value) for value in (COMPANY_CHANGE, TREASURY))
    return {role: Coin(parent, puzzle, FEE_PER_STAGE + 3 + index)
            for index, role in enumerate(ROLES)}


def build_primary(provider, fee_cap, settings, limit):
    from .isolated_funding import IsolatedPrimary
    from ..vault_card_runtime import EASTMORELAND_DECEMBER_2_FEE_INPUTS
    if (settings.network != 'testnet11' or settings.stripe_mode != 'test'
            or settings.vault_card_fee_puzzle_hash != TREASURY or fee_cap != FEE_PER_STAGE):
        raise ValueError('Unexpected fee wallet or policy for this private field order')
    document = {'network': 'testnet11', 'purchase': PURCHASE, 'release': RELEASE, 'puzzle': TREASURY,
                'stageCap': FEE_PER_STAGE, 'totalCap': MAX_NATIVE,
                'coins': [coin.to_json_dict() for coin in funding_coins().values()]}
    raw = json.dumps(document, separators=(',', ':'), sort_keys=True).encode()
    return IsolatedPrimary(provider, raw, reviewed_digest=hashlib.sha256(raw).hexdigest(),
                           purchase=PURCHASE, release=RELEASE,
                           bank_roots={bytes32.fromhex(value) for value in EASTMORELAND_DECEMBER_2_FEE_INPUTS},
                           fee_limit=FEE_PER_STAGE, external_advice_limit=limit)


def read_private(path, max_bytes):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or info.st_mode & 0o077 or not 0 < info.st_size <= max_bytes):
            raise ValueError('Private field service identity is unavailable')
        return handle.read(max_bytes + 1)


def field_intake(settings):
    path = settings.vault_card_field_intake_db
    if not path or not Path(path).is_absolute():
        raise ValueError('Isolated buyer window journal unavailable')
    return IntakeWindow(path, PURCHASE, INTAKE_FROM, LATEST_START, LAST_ADMISSION)


def buyer_deadline(settings, purchase):
    from .journal_read import connection
    from contextlib import closing
    if purchase != PURCHASE:
        raise ValueError('Unexpected field purchase')
    if os.getenv('SOLSLOT_ONE_NATIVE_CARD')=='1':
        from .on_demand_worker_window import original_deadline
        return original_deadline(settings.payment_purchase_db_path,PURCHASE)
    with closing(connection(settings.vault_card_field_intake_db)) as db:
        row = db.execute('SELECT started FROM buyer_window WHERE purchase=?', (purchase,)).fetchone()
    if row is None:
        return None
    started, = row
    if type(started) is not int or not INTAKE_FROM <= started <= LATEST_START:
        raise ValueError('Invalid original buyer window')
    return min(started + 900, LAST_ADMISSION)
