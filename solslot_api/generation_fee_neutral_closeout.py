"""Time-bounded continuation of the final three operations of an opened Testnet round."""
from dataclasses import dataclass
from hashlib import sha256
import json

from .generation_coin_evidence import read_confirmed_coin
from .generation_operations import bundle_id, canonical


ACTION = 'AE-SOLSLOT-EASTMORELAND-CLOSEOUT-20261202-R1'
START = 1796256000
END = 1796258700
KINDS = ('FINALIZE_VOTE', 'APPLY_STATUTES', 'UNLOCK_STAKES')
ORIGINAL_POLICY_SHA = '6356298dc2498200ab1150e2a5166c21f5b0e1245ef3d68048636501e3071489'
OPENED_AT = 1796251921
OPENING_ID = '0xdd21dc1a2582553ab7730b69449bf09e4b02eb2678f6170823f69ebfe01ac07c'
OPENING_HEIGHT = 5048699


@dataclass(frozen=True)
class CloseoutAuthority:
    original: object
    starts_at: int = START
    closes_at: int = END

    def __post_init__(self):
        from .generation_fee_neutral import JointFeeNeutralAuthority
        if (not isinstance(self.original, JointFeeNeutralAuthority) or self.starts_at != START
                or self.closes_at != END or self.original.closes_at != START):
            raise ValueError('Original closeout authority or interval differs')

    def __getattr__(self, name):
        return getattr(self.original, name)

    @property
    def fingerprint(self):
        doc = dict(action=ACTION, originalAuthority=self.original.fingerprint, startsAt=START,
                   closesAt=END, kinds=list(KINDS))
        return '0x' + sha256(canonical(doc).encode()).hexdigest()


def unwrap(document):
    if document.get('action') != ACTION:
        return document
    original = document.get('originalPolicy')
    raw = (json.dumps(original, sort_keys=True, indent=2) + '\n').encode()
    expected = dict(action=ACTION, startsAt=START, closesAt=END, kinds=list(KINDS), originalPolicy=original)
    if document != expected or sha256(raw).hexdigest() != ORIGINAL_POLICY_SHA:
        raise ValueError('Signed original policy or closeout scope differs')
    return original


def dispatch_time(journal, identity):
    with journal._db() as db:
        row = db.execute('SELECT last_attempt FROM generation_fee_neutral_dispatch WHERE operation_id=?',
                         (identity,)).fetchone()
    if row is None or type(row['last_attempt']) is not int:
        raise ValueError('Missing original dispatch')
    return row['last_attempt']


def proven_receipt(journal, scope, row, bundle):
    """Return only the exact receipt actually claimed under its original time-bound authority."""
    from .generation_fee_neutral import _receipt
    existing = journal.saved_funding(row['operationId'])
    if not isinstance(scope, CloseoutAuthority):
        return existing == _receipt(scope, row, bundle)
    attempt = dispatch_time(journal, row['operationId'])
    old = scope.original
    if 0 < attempt < (old.open_before if row['kind'] == 'OPEN_PROPOSAL' else START):
        return existing == _receipt(old, row, bundle)
    return (START <= attempt < END and row['kind'] in KINDS and existing == _receipt(scope, row, bundle))


def original_rows(journal, scope):
    from .generation_fee_neutral import KINDS as sequence
    rows = []
    for kind, key in zip(sequence[:2], scope.request_keys[:2], strict=True):
        row = journal.request_status(key)
        if (not row or row['kind'] != kind or row['stage'] != 'CONFIRMED'
                or row['generationId'] != scope.generation_id or row['network'] != 'testnet11'
                or row['review']['requestKey'] != key or type(row['confirmedHeight']) is not int
                or row['confirmedHeight'] <= 0):
            raise ValueError('Both opening and clock must already be confirmed')
        bundle = journal.protocol_bundle(row['operationId'])
        if (row['transactionId'] != bundle_id(bundle) or not proven_receipt(journal, scope, row, bundle)):
            raise ValueError('Original opening or clock receipt differs')
        rows.append((row, bundle))
    opening, clock = rows
    if (opening[0]['transactionId'] != OPENING_ID or opening[0]['confirmedHeight'] != OPENING_HEIGHT
            or clock[0]['confirmedHeight'] <= OPENING_HEIGHT):
        raise ValueError('Unexpected opening or clock inclusion')
    return rows


async def verify_originals(state, scope):
    import asyncio
    rows = original_rows(state.generation_operations, scope)

    async def verify(row, bundle):
        observed = await state.coinset.observe_exact_protocol_bundle(bundle.to_json_dict())
        height = row['confirmedHeight']
        if not (observed and observed.get('provider') == 'local-full-node' and observed['status'] == 'CONFIRMED'
                and observed['confirmed_height'] == height):
            raise ValueError('Original opening or clock lost its native confirmation')
        # The creating transaction block timestamp is retained on every non-ephemeral output.
        removed = set(bundle.removals())
        net = [c for c in bundle.additions() if c not in removed]
        if not net:
            raise ValueError('Missing original governance output')
        coin = net[0]
        raw = await state.coinset.get_coin_record_by_name_primary('0x' + coin.name().hex())
        proven = read_confirmed_coin(raw, coin.name(), allow_zero=True)
        at = raw.get('timestamp')
        if (proven.coin != coin or proven.confirmed_height != height or type(at) is not int
                or not OPENED_AT <= at < START or (row['kind'] == 'OPEN_PROPOSAL' and at != OPENED_AT)):
            raise ValueError('Both original operations must confirm before the original cutoff')

    await asyncio.gather(*(verify(row, bundle) for row, bundle in rows))
