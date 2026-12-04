"""Private host permission for a single, buyer-funded Testnet deed exchange."""
from dataclasses import dataclass
import re
from time import time

from fastapi import HTTPException
from starlette.responses import JSONResponse

HASH = r'0x[0-9a-f]{64}'
SCOPE = 'solslot.native_deed_swap'
PATH = re.compile(
    rf'/customer/vaults/({HASH})/deed-swaps/({HASH})/'
    rf'(preview|fee-coins|operations/({HASH})(?:/(wallet-review|wallet-return|sponsor-review|sponsor-return|submit))?)\Z'
)

@dataclass(frozen=True)
class CompanySwapGrant:
    owner: str
    coin: str
    puzzle: str
    maximum_fee: int
    maximum_backing: int
    coin_amount: int

    def __post_init__(self):
        if (not re.fullmatch(r'0x[0-9a-f]{40}', self.owner) or not re.fullmatch(HASH, self.coin)
                or not re.fullmatch(HASH, self.puzzle)
                or any(type(x) is not int for x in (self.maximum_fee, self.maximum_backing, self.coin_amount))
                or not 0 < self.maximum_fee <= min(100_000_000, self.coin_amount) or not self.coin_amount < 2**64
                or not 0 <= self.maximum_backing <= min(900_900, self.coin_amount-self.maximum_fee)):
            raise ValueError("Invalid company-funded exchange authority")

    def public(self):
        return dict(feeCoinId=self.coin, feeCoinPuzzleHash=self.puzzle, feeCoinAmountMojos=str(self.coin_amount),
                    maximumFeeMojos=str(self.maximum_fee), maximumBackingMojos=str(self.maximum_backing))


@dataclass(frozen=True)
class NativeDeedSwapScope:
    generation: str
    vault: str
    deed: str
    custody_coin: str
    begins: int
    ends: int
    allow_wallet: bool = False
    sponsor: CompanySwapGrant | None = None
    allow_transferable_payout: bool = False

    def __post_init__(self):
        if not all(isinstance(key, str) and re.fullmatch(HASH, key)
                   for key in (self.generation, self.vault, self.deed, self.custody_coin)):
            raise ValueError('Invalid native Testnet deed scope')
        if (type(self.begins) is not int or type(self.ends) is not int or not 0 < self.begins < self.ends
                or type(self.allow_wallet) is not bool or type(self.allow_transferable_payout) is not bool
                or (self.allow_transferable_payout and self.sponsor is not None)):
            raise ValueError('Invalid native Testnet exchange window')
        if self.sponsor is not None and not isinstance(self.sponsor, CompanySwapGrant):
            raise ValueError('Invalid sponsor authority')

    def is_open(self, now):
        return self.begins <= now < self.ends

    def check_candidate(self, candidate):
        held, = [spend for role, spend in zip(candidate.spend_roles, candidate.coin_spends, strict=True)
                 if role == 'held_deed']
        if '0x' + held.coin.name().hex() != self.custody_coin:
            raise ValueError('The deed has moved since this exchange was authorized')


def require_exchange_scope(settings, request, launcher, deed, *, new, clock=time):
    permit = request.scope.get(SCOPE)
    if (not isinstance(permit, NativeDeedSwapScope) or settings.network != 'testnet11'
            or settings.deployment_generation_id != permit.generation
            or (launcher, deed) != (permit.vault, permit.deed)
            or (new and not (permit.allow_wallet and permit.is_open(clock())))):
        raise HTTPException(503, detail={'code': 'DEED_EXCHANGE_WINDOW_CLOSED'},
                            headers={'Cache-Control': 'no-store'})
    return permit


class NativeDeedSwapGate:
    """Delegate unrelated requests to the gate already selected by the host."""

    def __init__(self, native, retained, permit, *, clock=time):
        if not isinstance(permit, NativeDeedSwapScope):
            raise ValueError('Reviewed native exchange scope required')
        self.native = native
        self.retained = retained
        self.permit = permit
        self.clock = clock

    async def __call__(self, scope, receive, send):
        path = scope.get('path', '')
        if scope.get('type') != 'http' or not path.startswith('/customer/vaults/') or '/deed-swaps' not in path:
            return await self.retained(scope, receive, send)
        permit = self.permit
        match = PATH.fullmatch(path)
        if (match and scope.get('raw_path') == path.encode('ascii')
                and match.groups()[:2] == (permit.vault, permit.deed)):
            _, _, action, operation, suffix = match.groups()
            method = scope.get('method')
            query = scope.get('query_string', b'')
            review = 'sponsor-review' if permit.sponsor is not None else 'wallet-review'
            reply = 'sponsor-return' if permit.sponsor is not None else 'wallet-return'
            saved_read = operation and method == 'GET' and suffix in (None, review) and not query
            preview = action == 'preview' and method == 'GET' and (
                not query or re.fullmatch(rb'expiresAt=[1-9][0-9]{0,11}', query) or
                (permit.allow_transferable_payout and re.fullmatch(
                    rb'(?:expiresAt=[1-9][0-9]{0,11}&)?payoutMode=transferable_v1',query)))
            write = method == 'POST' and not query and (
                (action == 'fee-coins' and permit.sponsor is None) or suffix in (review, reply, 'submit'))
            if saved_read or (permit.is_open(self.clock()) and (preview or (permit.allow_wallet and write))):
                return await self.native({**scope, SCOPE: permit}, receive, send)
        elif (match and isinstance(self.retained, NativeDeedSwapGate)
              and match.groups()[:2] == (self.retained.permit.vault,self.retained.permit.deed)):
            return await self.retained(scope, receive, send)
        return await JSONResponse({'detail': {'code': 'DEED_EXCHANGE_WINDOW_CLOSED'}}, status_code=404,
                                  headers={'Cache-Control': 'no-store'})(scope, receive, send)
