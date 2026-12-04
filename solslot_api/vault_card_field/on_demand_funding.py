"""Bind existing card-only Testnet funding to the original once-created native order.

There is no calendar selector, Key Vault client, key export, fallback wallet or
submission endpoint here. The genuine enrolled service supplies its existing
signing callback after the protected native binding and fresh public controls pass.
"""
from hashlib import sha256
import time
from types import SimpleNamespace
from chia_rs import Coin,CoinSpend
from . import on_demand_binding as binding
from . import returned_card_split as rules
from .private_fee_policy import canonical
from .split_job import run_job
from .treasury_credential import UNIT_SPLIT,UNIT_FEES

def public_plan(grant_template,verified,*,check=binding.check):
    check(verified);s=verified['scope'];g=dict(grant_template)
    if (g.get('action'),g.get('source'),g.get('network'),g.get('generation'))!=(rules.ACTION,verified['fundingSource'],'testnet11',s['generationId']):
        raise ValueError('Funding template is for a different owner or order')
    if (g.get('splitCap'),g.get('cardCap'),g.get('combinedCap'))!=(rules.SPLIT_CAP,rules.CARD_CAP,rules.COMBINED_CAP):
        raise ValueError('Funding cap changed')
    g.update(release=verified['releaseId'],notBefore=s['validFrom'],expiresAt=s['paymentExpiresAt'])
    p={k:g[k] for k in ('action','generation','network','release')};p['grantSHA256']=sha256(canonical(g)).hexdigest()
    return p,g

def qualify(unit,*,profile,grant,unsigned,control,observe,clock=time.time,load=binding.load_binding,check=binding.check):
    b=load();lease=check(b);now=int(clock());s=b['scope']
    if unit not in (UNIT_SPLIT,UNIT_FEES):
        raise ValueError('No other funding recipient')
    expected,_=public_plan(grant,b,check=check)
    if (expected!=profile or (grant['release'],grant['notBefore'],grant['expiresAt'])!=(b['releaseId'],s['validFrom'],s['paymentExpiresAt'])
        or not s['validFrom']<=now<(s['paymentExpiresAt'] if unit==UNIT_SPLIT else b['recoveryExpiresAt'])):
        raise ValueError('Different or expired single native order')
    required={'bindingSha256','release','purchase','batch','activeReleases','checkedAt','bankHealthy','sourceAndRestoreVerified','cutoffArmed','state','confirmedOutputs','grantSHA256'}
    if (type(control)!=dict or set(control)!=required or
        (control['bindingSha256'],control['release'],control['purchase'],control['batch'],control['activeReleases'],control['grantSHA256'])!=(lease,b['releaseId'],b['purchaseId'],b['batchHash'],[b['releaseId']],profile['grantSHA256']) or
        type(control['checkedAt'])!=int or not 0<=now-control['checkedAt']<=60 or
        any(control[k] is not True for k in ('bankHealthy','sourceAndRestoreVerified','cutoffArmed'))):
        raise ValueError('Unverified scope, temporary custody or recovery controls')
    cs=CoinSpend.from_json_dict(unsigned)
    if sha256(bytes(cs)).hexdigest()!=grant['unsignedSpendSHA256']:raise ValueError('Unsigned source differs')
    a=rules.ReturnedCardTreasurySplit(grant=grant,trusted_grant_sha256=profile['grantSHA256'],source=cs.coin,
        key=SimpleNamespace(network='testnet11',address_puzzle_hash=cs.coin.puzzle_hash),observe=observe,journal=':memory:',clock=lambda:now)
    if unit==UNIT_SPLIT:
        if control['state']!='UNSPENT_SOURCE' or control['confirmedOutputs']!=[]:raise ValueError('No new funding may be signed')
        a.prepare(dict(release=grant['release'],coin=grant['source'],fee=grant['fee'],conditionsHash=grant['conditionsHash']))
    else:
        ids=['0x'+Coin(cs.coin.name(),cs.coin.puzzle_hash,n).name().hex() for n in a.child_amounts]
        if control['state']!='SPLIT_CONFIRMED' or control['confirmedOutputs']!=ids:raise ValueError('The six original field outputs must be confirmed')
    return b['recoveryExpiresAt']

def sign_once(*,profile,grant,unsigned,control_reader,observe,journal,original_signer,load=binding.load_binding,check=binding.check,clock=time.time):
    def verify():
        return qualify(UNIT_SPLIT,profile=profile,grant=grant,unsigned=unsigned,control=control_reader(),
                       observe=observe,clock=clock,load=load,check=check)
    verify()
    # This callback belongs inside the already-enrolled original owner; the
    # caller-facing work only receives the public retained signature receipt.
    def open_original():
        verify()
        return original_signer()
    return run_job('sign',profile=profile,grant=grant,unsigned=unsigned,observe=observe,journal=journal,
                   clock=clock,faucet_factory=open_original)
