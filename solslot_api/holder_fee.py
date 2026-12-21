"""Single external fee for a previously signed vote. No sponsor keys or wallet RPC."""
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import stat

from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.coin_spend import make_spend
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    puzzle_for_synthetic_public_key, solution_for_conditions,
)
from chia_rs import AugSchemeMPL, G1Element, SpendBundle
from chia_rs.sized_bytes import bytes32

from .committee_admission import _CommitteeQuote
from .mainnet_valuation_export import check_network_fee, QuoteAdvanced, QuoteInputUnavailable, QuoteOverCap
from .protocol_submission import ProtocolSubmissionError
from .protocol_admission import admission_conditions

FEE = 7_000_000_000
MAX_COST = 1_300_000_000
GRANT = 'single-holder-fee'
PURPOSE = 'CAST_VOTE_EXTERNAL_FEE_V1'


def require(test):
    if not test:
        raise ValueError('External voting fee does not match this signed review')


def digest(package):
    return sha256(bytes32.from_hexstr(package)).hexdigest()


@dataclass(frozen=True)
class Offer:
    identity: str
    inputs: tuple
    payment: SpendBundle
    expires: int

    @property
    def source(self):
        return self.payment.coin_spends[0].coin.name()

    def public(self):
        return {'offerId': self.identity, 'feeMojos': FEE, 'expiresAt': self.expires}

    def attach(self, vote):
        require(tuple(c.name() for c in vote.removals()) == self.inputs)
        require(self.source not in {c.name() for c in vote.additions()})
        require(sum(c.amount for c in vote.removals()) == sum(c.amount for c in vote.additions()))
        return SpendBundle.aggregate([vote, self.payment])


def parse_offer(raw, pin, package, doc, now):
    """The runtime supplies one immutable, previously reviewed wallet return. Never read from a request."""
    require(0 < len(raw) <= 16384 and sha256(raw).hexdigest() == pin)
    packet = json.loads(raw)
    require(set(packet) == {'purpose', 'recordHash', 'proposal', 'expiresAt', 'publicKey', 'payment'})
    require(packet['purpose'] == PURPOSE)
    expiry = approved_expiry()
    require(expiry > 0)
    if packet['recordHash'] != digest(package) or now >= expiry:
        return None
    req, review = doc['request'], doc['review']
    require(req == review['request'] and req['kind'] == 'CAST_VOTE' and review['network'] == 'mainnet')
    require(req['proposalId'] == review['proposalId'] == packet['proposal'])
    require(type(req['feeCapMojos']) is int and req['feeCapMojos'] == 0 and review['feeCapMojos'] == '0')
    require(type(packet['expiresAt']) is int and 0 < expiry - doc['createdAt'] <= 86400)
    require(doc['createdAt'] <= now < doc['expiresAt'] == packet['expiresAt'] == expiry <= review['votingClosesAt'])
    holder, = doc['holders']
    lock = holder['request']
    require(lock['action'] == 'LOCK' and lock['expiresAt'] == expiry)
    names = (req['expectedInputs']['governance'], lock['sgtCoinId'], lock['vaultCoinId'],
             req['expectedInputs']['holdings'])
    ids = tuple(bytes32.from_hexstr(n) for n in names)
    require(len(set(ids)) == 4)
    announcement = sha256(ids[1] + bytes32.from_hexstr(holder['transitionDigest'])).digest()
    payment = SpendBundle.from_json_dict(packet['payment'])
    spend, = payment.coin_spends
    coin = spend.coin
    require(coin.amount > FEE and coin.name() not in ids)
    owner = G1Element.from_bytes(bytes.fromhex(packet['publicKey'].removeprefix('0x')))
    puzzle = puzzle_for_synthetic_public_key(owner)
    require(puzzle.get_tree_hash() == coin.puzzle_hash)
    conditions = [[51, coin.puzzle_hash, int(coin.amount) - FEE], [52, FEE], [61, announcement],
                  [85, expiry], *[[64, cid] for cid in ids]]
    solution = solution_for_conditions(conditions)
    require(make_spend(coin, puzzle, solution) == spend)
    sig, = [c for c in puzzle.run(solution).as_iter() if c.first().as_int() == 50]
    require(sig.at('rf').as_atom() == bytes(owner))
    message = sig.at('rrf').as_atom() + bytes(coin.name()) + DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA
    require(AugSchemeMPL.verify(owner, message, payment.aggregated_signature))
    return Offer('0x' + pin, ids, payment, expiry)


def approved_expiry():
    value = os.environ.get('SOLSLOT_HOLDER_FEE_EXPIRES', '')
    return int(value) if len(value) == 10 and value.isascii() and value.isdecimal() else 0


def current(package, doc, now):
    # Missing/unreadable sponsorship must never block another holder from seeing
    # their original vote. No sponsored submission falls back to a different route.
    try:
        return _credential(package, doc, now)
    except (OSError, KeyError, ValueError, RuntimeError, TypeError, OverflowError):
        return None


def _credential(package, doc, now):
    """Disabled on every installation without both the release pin and encrypted credential."""
    pin = os.environ.get('SOLSLOT_HOLDER_FEE_SHA256')
    if not pin or now >= approved_expiry():
        return None
    directory = os.environ.get('CREDENTIALS_DIRECTORY')
    require(directory and Path(directory).is_absolute())
    file = Path(directory) / GRANT
    info = file.lstat()
    require(file.resolve() == file and stat.S_ISREG(info.st_mode) and not info.st_mode & 0o277)
    require(info.st_uid in (0, os.geteuid()) and 0 < info.st_size <= 16384)
    return parse_offer(file.read_bytes(), pin, package, doc, now)


class FeeReviewHeld(ValueError):
    """Coarse pre-dispatch location. Never carry signatures, inputs or error text."""

    def __init__(self, stage):
        self.stage = stage if stage in ('link', 'node', 'check', 'original') else 'verification'
        super().__init__('Sponsor verification incomplete')


async def preflight(vote, offer, provider, *, retry_tip=None):
    stage = 'link'
    try:
        combined = offer.attach(vote)
        stage = 'node'
        exact = _CommitteeQuote(combined, provider)
        stage = 'check'
        proof = await check_network_fee(combined, exact, 300, expected_fee=FEE, max_cost=MAX_COST,
                                        detect_advance=True, retry_tip=retry_tip)
        stage = 'node'
        exact.validate()
        require(exact.checked and proof['spendBundleId'] == '0x' + combined.name().hex() and proof['feeMojos'] == FEE)
        stage = 'original'
        original = admission_conditions(vote, proof['quoteHeight'], 'mainnet', reviewed_network='mainnet')
        require(not original.reserve_fee and original.removal_amount == original.addition_amount)
        return combined, proof
    except (QuoteAdvanced, QuoteInputUnavailable, QuoteOverCap):
        raise
    except (ValueError, ProtocolSubmissionError):
        raise FeeReviewHeld(stage) from None


def reserve(db, package, offer, vote, combined):
    """Run inside the existing BEGIN IMMEDIATE. If either insert fails both roll back."""
    require(offer.attach(vote) == combined)
    db.execute('''CREATE TABLE IF NOT EXISTS committee_external_fee (
        package TEXT PRIMARY KEY, offer TEXT UNIQUE NOT NULL, source TEXT UNIQUE NOT NULL,
        original_tx TEXT UNIQUE NOT NULL, combined_tx TEXT UNIQUE NOT NULL,
        fee INTEGER NOT NULL, expires INTEGER NOT NULL)''')
    db.execute('INSERT INTO committee_external_fee VALUES (?,?,?,?,?,?,?)',
               (package, offer.identity, '0x' + offer.source.hex(), '0x' + vote.name().hex(),
                '0x' + combined.name().hex(), FEE, offer.expires))
