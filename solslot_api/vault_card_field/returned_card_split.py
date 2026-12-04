"""Private-signer policy for a newly approved split of one released Testnet card return.

No web route or authorization is installed by this module. Its observer and independently
trusted digest belong on the private signer. Never obtain them from a buyer or caller payload.
"""
from dataclasses import dataclass
from hashlib import sha256
import hmac
import re

from chia_rs import Coin

from .private_fee_policy import FixedTreasurySplit, canonical

ACTION = 'AE-SOLSLOT-EASTMORELAND-INDEPENDENT-CARD-20261203-R1'
GENERATION = '0x2219d1e2dba64ceb4df84e70ce14b6b2d8d94b0e99350664dd3371c2f3234d57'
SOURCE = '0x934a2d1456737d95c02c1e520a488522f2c84973b8974f4636e317132f8fa827'
PARENT = '0xa4dbbbbbe3db1fc806106359098451c57a796877705184131aecccff5fd22fd2'
PUZZLE = '0x985f94630074ea217d92a3bbe39813e9d7a1757405773a345b449b699150d8e0'
CLOSED_SPONSOR = 'AE-SOLSLOT-EASTMORELAND-SPONSORED-2200-20261202-R1'
CHILDREN = tuple(range(343089409, 343089415))
AMOUNT = 9193509507
RETURN_HEIGHT = 5043517
SPLIT_CAP = 200000000
CARD_CAP = 1715447032
COMBINED_CAP = 1915447032
CLAIM_CLASSES = frozenset(('card','fundedProtocolInputs','reservedSwapInputs','currentSwapReviews',
                           'currentSponsorRequests','currentTransferReviews'))

@dataclass(frozen=True)
class ReleasedCardChangeObservation:
    coin: Coin
    network: str
    confirmed_height: int
    spent: bool
    pending: bool
    observed_at: int
    fee_quote: int
    generation: str
    parent_spent_height: int
    reproduced_only_return_id: str
    sponsor_action: str
    sponsor_window_closed_without_order: bool
    sponsor_signer_inactive: bool
    claims_checked_at: int
    claim_counts: dict
    protected_inputs_checked_at: int
    protected_inputs_disjoint: bool
    fee_checked_at: int
    primary_fee_verified: bool

def identifier(value):
    return isinstance(value,str) and re.fullmatch('0x[0-9a-f]{64}',value) is not None

def fresh(t,now):
    return type(t) is int and 0<=now-t<=60

class ReturnedCardTreasurySplit(FixedTreasurySplit):
    """Select only the approved card return. The Base-source class keeps its original conditions."""
    def __init__(self, *, grant, trusted_grant_sha256, source, key, observe, journal, clock):
        digest=sha256(canonical(grant)).hexdigest()
        if (not isinstance(trusted_grant_sha256,str) or not hmac.compare_digest(digest,trusted_grant_sha256)
                or set(grant)!={'action','generation','network','release','source','parent','puzzle',
                               'sourceAmount','returnHeight','children','splitCap','cardCap','combinedCap',
                               'fee','conditionsHash','unsignedSpendSHA256','notBefore','expiresAt'}
                or grant['action']!=ACTION or grant['generation']!=GENERATION or grant['network']!='testnet11'
                or not identifier(grant['release']) or grant['source']!=SOURCE or grant['parent']!=PARENT
                or grant['puzzle']!=PUZZLE or grant['sourceAmount']!=AMOUNT or grant['returnHeight']!=RETURN_HEIGHT
                or tuple(grant['children'])!=CHILDREN or grant['splitCap']!=SPLIT_CAP
                or grant['cardCap']!=CARD_CAP or grant['combinedCap']!=COMBINED_CAP
                or grant['cardCap']+grant['splitCap']!=grant['combinedCap']
                or type(grant['fee']) is not int or not 0<grant['fee']<=SPLIT_CAP
                or not isinstance(grant['conditionsHash'],str) or not re.fullmatch('[0-9a-f]{64}',grant['conditionsHash'])
                or not isinstance(grant['unsignedSpendSHA256'],str) or not re.fullmatch('[0-9a-f]{64}',grant['unsignedSpendSHA256'])
                or type(grant['notBefore']) is not int or type(grant['expiresAt']) is not int
                or not 0<grant['notBefore']<grant['expiresAt']
                or '0x'+source.name().hex()!=SOURCE or '0x'+source.parent_coin_info.hex()!=PARENT
                or '0x'+source.puzzle_hash.hex()!=PUZZLE or source.amount!=AMOUNT):
            raise ValueError('Returned coin does not match the authorized Stripe funding scope')
        self._exact_fee=grant['fee']
        self._exact_conditions=grant['conditionsHash']
        self.unsigned_sha256=grant['unsignedSpendSHA256']
        self.grant_sha256=digest
        super().__init__(release=grant['release'],source=source,child_amounts=CHILDREN,key=key,
                         observe=observe,journal=journal,earliest=grant['notBefore'],latest=grant['expiresAt'],
                         fee_cap=SPLIT_CAP,clock=clock)

    def _qualified_source(self,obs,now):
        return (type(obs) is ReleasedCardChangeObservation and obs.generation==GENERATION
                and obs.confirmed_height==RETURN_HEIGHT and obs.parent_spent_height==RETURN_HEIGHT
                and obs.reproduced_only_return_id==SOURCE and obs.sponsor_action==CLOSED_SPONSOR
                and obs.sponsor_window_closed_without_order is True and obs.sponsor_signer_inactive is True
                and all(fresh(t,now) for t in (obs.observed_at,obs.claims_checked_at,obs.protected_inputs_checked_at,
                                              obs.fee_checked_at))
                and isinstance(obs.claim_counts,dict) and set(obs.claim_counts)==CLAIM_CLASSES
                and all(type(n) is int and n==0 for n in obs.claim_counts.values())
                and obs.protected_inputs_disjoint is True and obs.primary_fee_verified is True)

    def prepare(self,request):
        if request.get('fee')!=self._exact_fee or request.get('conditionsHash')!=self._exact_conditions:
            raise ValueError('Reprice and rebind any changed proposed split')
        return super().prepare(request)
