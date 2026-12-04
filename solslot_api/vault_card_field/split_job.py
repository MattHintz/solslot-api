"""Private one-shot split job. No public listener, caller-selected input, or arbitrary submission endpoint."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import time
from types import SimpleNamespace

from chia_rs import Coin,CoinSpend
from chia_rs.sized_bytes import bytes32
from ..faucet import Faucet
from .authorization import read_private
from .returned_card_split import ACTION,GENERATION,ReturnedCardTreasurySplit,ReleasedCardChangeObservation
from .split_runner import SignedSplitRunner

# Package ships no field profile, observer, grant digest or credential. A separately approved
# operator puts trusted public documents here. The signer can write only its protected state.
CONF=Path('/etc/solslot/independent-card-split')
STATE=Path('/var/lib/solslot-independent-card-split/split.sqlite')

def public_json(name):
    if name not in ('installation.json','grant.json','unsigned.json','observation.json','sender.json','custody-control.json','custody-enrollment.json'):raise ValueError('Unknown public document')
    path=CONF/name
    for parent in path.parents:
        s=parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:raise ValueError('Public configuration directory is not operator-controlled')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        s=os.fstat(fd);payload=stream.read(65537)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022 or not 0<len(payload)<=65536:raise ValueError('Public configuration file is not operator-controlled')
        return json.loads(payload)

def acquire_enrolled_faucet():
    directory=os.environ.get('CREDENTIALS_DIRECTORY')
    if not directory or not Path(directory).is_absolute():raise ValueError('No private signer credential directory')
    return Faucet.from_master_private_key_hex(read_private(str(Path(directory)/'treasury-key'),128).strip().decode('ascii'),'testnet11')

def run_job(action, *, profile, grant, unsigned, observe, journal, faucet_factory, clock=time.time, primary=None, submit_exact=None):
    if action not in ('sign','submit','confirm'):raise ValueError('Unsupported split action')
    if (set(profile)!={'action','network','grantSHA256','release','generation'} or profile['action']!=ACTION or
            profile['network']!='testnet11' or profile['release']!=grant['release'] or profile['generation']!=GENERATION):
        raise ValueError('Independent signer installation does not authorize this scope')
    spend=CoinSpend.from_json_dict(unsigned)
    if sha256(bytes(spend)).hexdigest()!=grant['unsignedSpendSHA256']:raise ValueError('Incorrect unsigned spend')
    kwargs=dict(grant=grant,trusted_grant_sha256=profile['grantSHA256'],source=spend.coin,observe=observe,journal=journal,clock=clock)
    public=ReturnedCardTreasurySplit(key=SimpleNamespace(network='testnet11',address_puzzle_hash=spend.coin.puzzle_hash),**kwargs)
    if action=='confirm':
        if primary is None:raise ValueError('A read-only Testnet verifier is required')
        return SignedSplitRunner(public).confirm(primary)
    req={'release':grant['release'],'coin':grant['source'],'fee':grant['fee'],'conditionsHash':grant['conditionsHash']}
    public.prepare(req)  # deny before enabling treasury access
    runner=SignedSplitRunner(public)
    retained=runner._retained()
    if action=='submit':
        if retained is None or submit_exact is None:raise ValueError('Only a verified retained split can be sent')
        return runner.submit_once(req, submit_exact)
    if retained is None:
        runner=SignedSplitRunner(ReturnedCardTreasurySplit(key=faucet_factory(),**kwargs))
        retained=runner.sign_and_retain(req)
    return {'state':'SIGNED_RETAINED','bundleId':'0x'+retained.name().hex(),
            'signedSHA256':sha256(bytes(retained)).hexdigest(),'submitted':False}

class TestnetConfirmationReader:
    """Fixed public Testnet11 corroboration only. Exposes no calls that can submit a spend."""
    def _read(self,path,body):
        import httpx
        if path not in ('get_network_info','get_blockchain_state','get_coin_record_by_name','get_block_record_by_height'):raise ValueError('Invalid chain read')
        with httpx.Client(timeout=7.0,trust_env=False,follow_redirects=False) as client:
            reply=client.post('https://testnet11.api.coinset.org/'+path,json=body);reply.raise_for_status();v=reply.json()
        if v.get('success') is not True:raise ValueError('Incomplete chain observation')
        return v
    def network(self):return self._read('get_network_info',{})['network_name']
    def tip(self):
        s=self._read('get_blockchain_state',{})['blockchain_state']
        if s['sync']['synced'] is not True:raise ValueError('Testnet reader unsynced')
        return (s['peak']['height'],s['peak']['header_hash'])
    def record(self,coin):return self._read('get_coin_record_by_name',{'name':coin})['coin_record']
    def canonical_hash(self,h):return self._read('get_block_record_by_height',{'height':h})['block_record']['header_hash']

def public_observe(_):
    o=public_json('observation.json');o['coin']=Coin.from_json_dict(o['coin'])
    return ReleasedCardChangeObservation(**o)

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=('sign','submit','confirm'))
    action=parser.parse_args(argv).action
    # An unprivileged per-job service account owns the state directory. Its public
    # observer files are separately installed by the trusted private field checker.
    for parent in STATE.parent.parents:
        st=parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:raise ValueError('Untrusted signer state ancestry')
    st=STATE.parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError('Signer state not isolated')
    if STATE.exists() or STATE.is_symlink():
        st=STATE.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError('Signer journal not isolated')
    from .split_dispatch import send_to_private_socket
    os.umask(0o077)
    print(json.dumps(run_job(action,profile=public_json('installation.json'),grant=public_json('grant.json'),
                             unsigned=public_json('unsigned.json'),observe=public_observe,journal=STATE,
                             faucet_factory=acquire_enrolled_faucet,primary=TestnetConfirmationReader(), submit_exact=send_to_private_socket)))
if __name__=='__main__':main()
