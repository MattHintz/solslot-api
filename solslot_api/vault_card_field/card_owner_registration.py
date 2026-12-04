"""Owner-side registration. Uses an opaque signing capability supplied by the real custodian.

No provider client, network, key download, universal signing endpoint or operator-selected wallet.
The old governance entry is deliberately independent.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import hmac,time
from solslot_api.vault_card_field import on_demand_binding as binding,original_fee_custody as card
from solslot_api.vault_card_field.private_fee_policy import canonical
from solslot_api.vault_card_field.treasury_credential import UNIT_SPLIT, UNIT_FEES

FEE_PUBLIC='807034de0146e489654d7f93869f00300738543c106c916ba04f48fb38b7adc0349a17b985400103fac5ea4ab1826a8c'
CONNECTION='AE-SOLSLOT-TESTNET-CARD-FEE-CONNECTION-20261203-R1'
NATIVE='AE-SOLSLOT-ON-DEMAND-CARD-NATIVE-ACCESS-20261203-R1'

@dataclass(frozen=True)
class Use:
    binding_digest:str
    grant_digest:str
    public_key:str
    puzzle:str
    until:int

def select_original(phase,*,order,public,current,clock=time.time):
    """Use the genuine receiver's same existing public registration and live controls."""
    if phase not in ('source','fees'):raise ValueError('Unknown card custody phase')
    b=order();ref=binding.check(b);now=int(clock());end=b['recoveryExpiresAt']
    expected={'connectionAction':CONNECTION,'accessDecision':NATIVE,'bindingSha256':ref,'connectionExpiresAt':end}
    if public('custody-enrollment.json')!=expected:raise ValueError('Original enrollment is not for this single card order')
    if (b['fundingSource']!=card.rules.SOURCE or not b['scope']['validFrom']<=now<(b['scope']['paymentExpiresAt'] if phase=='source' else end) or end-b['scope']['validFrom']!=28800):raise ValueError('Original lease unavailable')
    grant=public('grant.json');profile=public('installation.json')
    digest=sha256(canonical(grant)).hexdigest()
    if ((grant['action'],grant['release'],grant['puzzle'],grant['source'])!=(card.rules.ACTION,b['releaseId'],card.rules.PUZZLE,b['fundingSource']) or not hmac.compare_digest(digest,profile['grantSHA256'])):raise ValueError('Different original public grant')
    if current(UNIT_SPLIT if phase=='source' else UNIT_FEES)!=end:raise ValueError('Missing legitimate bound and restored scope')
    return Use(ref,digest,FEE_PUBLIC,card.rules.PUZZLE,end)

def run_registered(owner_capability,*,order=binding.load_binding,public=card.public_json,current=card.current,clock=time.time,serve=None):
    """The custody owner's *already authorized* in-process adapter must call this entry.

    The callback accepts only this validated use and returns a wallet facade that exposes
    its public identity and its normal guarded transaction-signing method, or refuses.
    """
    card.principal(card.GUEST_UNIT,'solslot-govfee')
    def wallet():
        ctl=public('custody-control.json');phase={'UNSPENT_SOURCE':'source','SPLIT_CONFIRMED':'fees'}.get(ctl.get('state'))
        if phase is None:raise ValueError('Missing true chain stage')
        selected=select_original(phase,order=order,public=public,current=current,clock=clock)
        result=owner_capability(selected)
        if (result.network!='testnet11' or '0x'+bytes(result.address_puzzle_hash).hex()!=selected.puzzle or bytes(result.key.wallet_pk).hex()!=selected.public_key or not callable(getattr(result,'sign_delegated_spend',None))):raise ValueError('Existing custody backend did not authorize this account')
        if select_original(phase,order=order,public=public,current=current,clock=clock)!=selected:raise ValueError('Original registration changed')
        return result
    # The existing receiver supplies its original socket and verifies both peers and every native condition.
    return (card.serve_card_from_owner if serve is None else serve)(wallet)
