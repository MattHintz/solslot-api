"""systemd credential provider for the two approved Testnet private fee signer units only.

The normal operator sees public status. This process has no terminal, user-selected
URL, credential listing action, client-controlled request fields or general wallet API.
"""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import time
from hashlib import sha256
from types import SimpleNamespace
from urllib.parse import urlencode

from chia_rs import CoinSpend
from solslot_api.faucet import Faucet
from solslot_api.vault_card_field import split_job as job
from solslot_api.vault_card_field.returned_card_split import ReturnedCardTreasurySplit

ENROLLMENT_SHA256='600e408b5be385f4d80219d766454bcf804c94d9d4462690bb5dd64979a75b4e'
def enrolled(document):
    from .private_fee_policy import canonical
    if sha256(canonical(document)).hexdigest()!=ENROLLMENT_SHA256:raise ValueError('Original enrollment changed')
    return document

UNIT_SPLIT='solslot-card-split-sign.service'
UNIT_FEES='solslot-field-card-fees.service'
UNITS=(UNIT_SPLIT,UNIT_FEES)
FIELDS={'tonight':('0x79ccf8528ae6d2844149a1a0d6f1567c1d0134cc6fa012056e2f5d46d79ec17a',1796352300,1796355000,1796383800),
        'tomorrow':('0x9a108446460a447bc84d62fd2c36d51ef2ddc6922a9dc62fa654d2c8a1b361c5',1796425200,1796432400,1796461200)}

def manager_unit(uid,peer):
    if uid!=0 or not isinstance(peer,bytes):raise ValueError('Denied')
    for unit in UNITS:
        if re.fullmatch(rb'\x00[0-9a-f]+/unit/'+re.escape(unit.encode())+rb'/treasury-key',peer):return unit
    raise ValueError('Denied')

def qualify(unit, profile, grant, unsigned, control, observe, now):
    if unit not in UNITS or set(profile)!={'action','generation','network','release','grantSHA256'} or any(profile[k]!=grant[k] for k in ('action','network','generation','release')):raise ValueError('Different release')
    window=[(name,t) for name,t in FIELDS.items() if t[0]==grant['release']]
    if len(window)!=1:raise ValueError('Different release')
    label,(_,begin,buyer,end)=window[0]
    if tuple(grant[k] for k in ('notBefore','expiresAt'))!=(begin,buyer) or not begin<=now<end:raise ValueError('Lease not active')
    if (set(control)!={'schedule','release','activeReleases','decision','checkAt','bankHealthy','sourceAndRestoreVerified',
           'cutoffArmed','state','confirmedOutputs','priorFirstUseAbsent','grantSHA256'} or
        control['decision']!=grant['action'] or control['activeReleases']!=[grant['release']] or
        control['release']!=grant['release'] or control['grantSHA256']!=profile['grantSHA256'] or control['schedule']!=label or
        type(control['checkAt']) is not int or not 0<=now-control['checkAt']<=60 or
        any(control[k] is not True for k in ('bankHealthy','sourceAndRestoreVerified','cutoffArmed')) or
        label=='tomorrow' and control['priorFirstUseAbsent'] is not True):raise ValueError('Private system controls not verified')
    cs=CoinSpend.from_json_dict(unsigned)
    if sha256(bytes(cs)).hexdigest()!=grant['unsignedSpendSHA256']:raise ValueError('Changed verified source')
    a=ReturnedCardTreasurySplit(grant=grant,trusted_grant_sha256=profile['grantSHA256'],source=cs.coin,
        key=SimpleNamespace(network='testnet11',address_puzzle_hash=cs.coin.puzzle_hash),observe=observe,journal=':memory:',clock=lambda:now)
    if unit==UNIT_SPLIT:
        if control['state']!='UNSPENT_SOURCE' or control['confirmedOutputs']!=[]:raise ValueError('Funding phase is not open')
        a.prepare(dict(release=grant['release'],coin=grant['source'],fee=grant['fee'],conditionsHash=grant['conditionsHash']))
    else:
        from chia_rs import Coin
        ids=['0x'+Coin(cs.coin.name(),cs.coin.puzzle_hash,n).name().hex() for n in a.child_amounts]
        if control['state']!='SPLIT_CONFIRMED' or control['confirmedOutputs']!=ids:raise ValueError('No exact fee-output confirmation')
    return end

def get_document(host,path,headers,*,tls):
    # No redirect and no proxy. These are the only two URLs called by the installed service.
    con=(http.client.HTTPSConnection(host,443,context=ssl.create_default_context(),timeout=6) if tls
         else http.client.HTTPConnection(host,80,timeout=3))
    try:
        con.request('GET',path,headers=headers);reply=con.getresponse()
        if reply.status!=200:raise ValueError('Protected custody unavailable')
        raw=reply.read(32769)
        if len(raw)>32768:raise ValueError('Unexpected reply')
        return json.loads(raw)
    finally:con.close()

def deliver(unit, *, uid, peer, host, enrollment, profile, grant, unsigned, control, observe, now, fetch, send):
    e=enrolled(enrollment)
    if manager_unit(uid,peer)!=unit or host!=e['host']:raise ValueError('Unauthorized recipient')
    access_end=qualify(unit,profile,grant,unsigned,control,observe,int(now()))
    ident=fetch('169.254.169.254','/metadata/identity/oauth2/token?'+urlencode({'api-version':'2018-02-01','resource':'https://vault.azure.net','object_id':e['identity']}),{'Metadata':'true'},tls=False)
    if ident.get('resource','').rstrip('/')!='https://vault.azure.net' or str(ident.get('token_type','')).lower()!='bearer' or not isinstance(ident.get('access_token'),str) or not ident['access_token']:raise ValueError('Wrong workload audience')
    path='/secrets/'+e['record']+'/'+e['version'];pub='https://'+e['vault']+path
    doc=fetch(e['vault'],path+'?api-version=7.4',{'Authorization':'Bearer '+ident['access_token']},tls=True)
    at=doc.get('attributes',{})
    if doc.get('id')!=pub or at.get('enabled') is not True or at.get('exp')!=e['expiry'] or doc.get('tags')!=e['tags'] or (at.get('nbf') or 0)>now():raise ValueError('Enrollment changed')
    value=doc.get('value')
    if not isinstance(value,str) or not re.fullmatch(r'(?:0x)?[0-9a-fA-F]{64}',value.strip()):raise ValueError('Invalid enrollment format')
    value=value.strip().removeprefix('0x')
    if Faucet.from_master_private_key_hex(value,'testnet11').address_hex!=grant['puzzle']:raise ValueError('Company fee key does not match')
    qualify(unit,profile,grant,unsigned,control,observe,int(now()))
    if not now()<access_end:raise ValueError('Lease ended')
    send(value.encode('ascii'))

def current_machine():
    # The unprivileged provider verifies the public VM UUID using Azure's local metadata service.
    con=http.client.HTTPConnection('169.254.169.254',80,timeout=3)
    try:
        con.request('GET','/metadata/instance/compute/vmId?api-version=2021-02-01&format=text',headers={'Metadata':'true'})
        res=con.getresponse();v=res.read(39)
        if res.status!=200 or len(v)>38 or not re.fullmatch(rb'[0-9a-fA-F-]{36}',v.strip()):raise ValueError('Unknown Azure recipient')
        return v.strip().decode('ascii').lower()
    finally:con.close()

def main():
    # The service has no command-line operation, arbitrary resource arguments or output logger.
    with socket.socket(fileno=os.dup(0)) as client:
        try:
            if os.geteuid()==0 or client.family!=socket.AF_UNIX:raise ValueError('Incorrect service identity')
            _pid,uid,_gid=struct.unpack('3i',client.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            peer=client.getpeername();unit=manager_unit(uid,peer)
            control=job.public_json('custody-control.json');enrollment=job.public_json('custody-enrollment.json')
            deliver(unit,uid=uid,peer=peer,enrollment=enrollment,host=current_machine(),
                profile=job.public_json('installation.json'),grant=job.public_json('grant.json'),unsigned=job.public_json('unsigned.json'),control=control,observe=job.public_observe,now=time.time,fetch=get_document,send=client.sendall)
        except Exception:
            # Never place provider responses, credentials or request headers on standard streams.
            return 1
        return 0
if __name__=='__main__':raise SystemExit(main())
