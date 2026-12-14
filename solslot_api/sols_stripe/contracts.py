"""Offline test fixtures for a confirmed prefunded batch. Never accept an HTTP body here."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re
from chia.types.blockchain_format.program import Program
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from chia.wallet.cat_wallet.cat_utils import CAT_MOD_HASH,CAT_MOD_HASH_HASH
from chia.wallet.util.curry_and_treehash import curry_and_treehash,calculate_hash_of_quoted_mod_hash
from solslot_api.sols_delivery_receipt import confirmed_delivery,hx
from solslot_api.generation_sols_batch_assets import MAINNET_SOLS_TENDERS
from .pricing import Budget, split, need, nat


from solslot_api.sunnymeade_sols import GENERATION, SOLS
from solslot_api.sunnymeade_value import DEED_MINOR, SUBTOTAL_MINOR, reference
from solslot_api.generation_sols_policy import REVIEWED_FEES


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False)


def digest(obj):
    return sha256(canonical(obj).encode()).hexdigest()


def ident(s):
    need(isinstance(s,str) and re.fullmatch('0x[0-9a-f]{64}',s) and int(s,16)>0,'invalid digest')
    return bytes32.from_hexstr(s)


def output(parent,destination,amount):
    need(nat(amount) and amount>0,'invalid SOLS amount')
    # Never move a CLVM LazyNode across worker threads. Share immutable hashes only.
    ph=curry_and_treehash(calculate_hash_of_quoted_mod_hash(CAT_MOD_HASH),CAT_MOD_HASH_HASH,
                          Program.to(SOLS).get_tree_hash(),ident(destination))
    return hx(Coin(ident(parent),ph,amount).name())


@dataclass(frozen=True)
class Profile:
    merchant: str
    release: str
    approved_credit_quotes: frozenset[str]=frozenset()

    def permits_credit(self, fingerprint):
        return type(self.approved_credit_quotes) is frozenset and fingerprint in self.approved_credit_quotes


@dataclass(frozen=True)
class Purchase:
    purchase: str
    release: str
    batch: str
    primary: str
    backing: str
    merchant: str
    budget: Budget
    hold_inner: str
    hold_parent: str
    destination: str
    recovery: str
    timeout: int
    quantity: int
    technology_minor: int
    expires: int
    price_round: str

    @property
    def held(self):
        return output(self.hold_parent,self.hold_inner,self.quantity)

    @property
    def fingerprint(self):
        return digest(dict(scope='sols.test.stripe.v1',generation=GENERATION,asset=hx(SOLS),terms=asdict(self)))

    @property
    def metadata(self):
        return dict(sols_order=self.budget.order,sols_terms=self.fingerprint,
                    sols_purchase=self.purchase,sols_batch=self.batch,sols_release=self.release)

    def validate(self,profile):
        for x in (self.purchase,self.release,self.batch,self.primary,self.backing,self.price_round,
                  self.destination,self.recovery,self.hold_inner,self.hold_parent,self.budget.order): ident(x)
        need(self.merchant==profile.merchant and re.fullmatch(r'acct_[a-zA-Z0-9]+',self.merchant)
             and self.release==profile.release and len({self.destination,self.recovery,self.hold_inner})==3,
             'wrong merchant, release or hold')
        amount=self.budget.net()
        need(nat(self.timeout) and nat(self.expires) and 0<self.expires<self.timeout and
             nat(self.technology_minor) and self.technology_minor<amount and
             nat(self.quantity) and self.quantity>0,'bad purchase terms')
        if self.budget.card_cost:
            need(profile.permits_credit(self.fingerprint), 'exact credit quote not approved')


@dataclass(frozen=True)
class Registration:
    terms: Purchase
    session: str
    intent: str
    charge: str


def batch_digest(asset,buyers):
    # Protocol BuyerBatch.commitment. Bind order, destination, tender and minimum, in order.
    fields=[[ident(b['orderId']),ident(b['destinationInnerHash']),int(b['paymentAmount']),
             int(b['minimumSolsAmount'])] for b in buyers]
    return hx(Program.to([b'SOLS_BUYER_BATCH_V1',ident(GENERATION),ident(asset),fields]).get_tree_hash())


def register_rows(profile,entries,economy,operation,receipts):
    """Join the original terms to the already-confirmed prefunding transaction.

    One exact allocation per held output. A split payout must be re-quoted.
    """
    need(1<=len(entries)==len(receipts)<=32,'unexpected order count')
    review=operation['review']
    need(review['solsPaymentAsset'] in MAINNET_SOLS_TENDERS
         and type(review['paymentDecimals']) is int and review['paymentDecimals']==3,
         'unsupported sponsored tender')
    ids=[e.terms.budget.order for e in entries]
    need(ids==review['orderIds'] and len(review['buyers'])==len(entries),'wrong batch order')
    need(batch_digest(review['solsPaymentAsset'],review['buyers'])==review['batchCommitment'],
         'invalid buyer batch commitment')
    need(nat(operation['confirmedHeight']) and operation['confirmedHeight']>0,'invalid batch confirmation')
    quote,shares=split(economy,[e.terms.budget for e in entries])
    need(review.get('deedReference')==reference(quote)
         and review['generationId']==GENERATION
         and review['kind']=='PRIMARY_SOLS_BATCH','wrong quote or asset')
    for value in (operation['operationId'],operation['transactionId']): ident(value)
    weights=[]
    for reg,receipt,share,buyer in zip(entries,receipts,shares,review['buyers'],strict=True):
        t=reg.terms
        t.validate(profile)
        for value,prefix in ((reg.intent,'pi_'),(reg.charge,'ch_'),(reg.session,'cs_test_')):
            need(isinstance(value,str) and re.fullmatch(prefix+'[a-zA-Z0-9]+',value),'test references required')
        need(t.batch==review['batchCommitment'] and t.primary==review['primaryCoinId']
             and [t.primary]==review['primaryCoinIds'] and t.backing==review['backingCoinId']
             and [t.backing]==review['backingCoinIds'] and t.price_round==review['priceRoundHash'],
             'different batch or source')
        need(receipt['orderId']==t.budget.order and receipt['destinationInnerHash']==t.hold_inner and
             receipt['solsAmount']==str(t.quantity)==str(share['sols_mojos']) and
             t.technology_minor==share['tech'],'customer allocation changed')
        need(confirmed_delivery(receipt,operation,SOLS)==dict(deliveredSolsAssetId=hx(SOLS),
             deliveredSolsAmount=str(t.quantity),deliveredSolsCoinIds=[t.held]),'unconfirmed or wrong held output')
        n=int(buyer['netPaymentAmount'])
        need(n>0 and str(n)==buyer['netPaymentAmount'] and int(buyer['changeAmount'])>=0,'wrong tender')
        weights.append(n)
    # Matching the fiat ratio exactly avoids hidden rounding transfers or assuming CAT parity.
    total=sum(weights)
    need(all(n*SUBTOTAL_MINOR==total*r.terms.budget.net() for n,r in zip(weights,entries,strict=True)),
         'sponsored tender weights differ')
    # Match PrimaryFeeRouting.allocations in CAT atomic units, including ceiling rounding.
    fee=(total*(SUBTOTAL_MINOR-DEED_MINOR)+SUBTOTAL_MINOR-1)//SUBTOTAL_MINOR
    bps=REVIEWED_FEES['feeBps']
    protocol=(fee*REVIEWED_FEES['protocolFeeBps']+bps-1)//bps
    need(0<fee<total<2**64 and review.get('feeAllocations')==[str(total-fee),str(protocol),str(fee-protocol)],
         'sponsored tender allocations differ')
    need(str(sum(int(x['paymentAmount']) for x in review['buyers']))==review['paymentAmount'],'wrong payment total')
    return [dict(**asdict(reg),held=reg.terms.held,fingerprint=reg.terms.fingerprint,
                 operation=operation['operationId'],transaction=operation['transactionId'],
                 height=operation['confirmedHeight'],asset=review['solsPaymentAsset']) for reg in entries]


def preview(terms,profile,*,now,flow='hosted'):
    """Test-only checkout review. Return exact disclosure fields and both metadata copies."""
    terms.validate(profile)
    budget=terms.budget
    need(nat(now) and now+1830<=terms.expires<=now+86400,'expired quote or unsupported window')
    need(flow in ('hosted','prequalified_credit') and
         (not budget.card_cost if flow=='hosted' else
          budget.method=='card' and budget.funding_type=='credit' and budget.card_cost>0),
         'card cost unavailable in this checkout')
    return dict(reviewOnly=True,mode='test',flow=flow,paymentMethod='card' if budget.method=='card' else 'us_bank_account',
                totalMinor=budget.gross,principalMinor=budget.net()-terms.technology_minor,
                technologyMinor=terms.technology_minor,cardCostMinor=budget.card_cost,solsAtomic=terms.quantity,
                sessionMetadata=terms.metadata,intentMetadata=terms.metadata,
                idempotencyKey='sols-v1-'+budget.order)
