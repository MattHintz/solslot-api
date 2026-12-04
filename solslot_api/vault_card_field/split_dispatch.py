"""On-demand Unix receiver for this one signed split. No wallet, generic RPC or remote route."""
import asyncio
import json
import os
from pathlib import Path
import pwd
import socket
import stat
import struct
from types import SimpleNamespace

from chia_rs import CoinSpend, SpendBundle
from chia_rs.sized_bytes import bytes32
from ..kos_exact_execution import ExactExecutionAction,ExactExecutionOutput,ExactExecutionRequest,KeyOfSolomonExactExecutor
from ..protocol_submission import PreparedProtocolBundle
from .private_fee_policy import canonical
from .returned_card_split import ReturnedCardTreasurySplit
from .split_job import public_json,public_observe
from .split_runner import SignedSplitRunner
from hashlib import sha256

SOCKET='/run/solslot-field-card-r1/split-submit.sock'
SIGNER_USER='solslot-card-split'
KOS_URL='http://127.0.0.1:8794'
KOS_RELEASE='8c7d9f78c173ac2e4f38115592c6158173d20534'

def send_to_private_socket(bundle):
    signed=bytes(bundle)
    if len(signed)>8192:raise ValueError('Oversize signed split')
    uid=pwd.getpwnam(SIGNER_USER).pw_uid;path=Path(SOCKET)
    for parent in path.parents:
        ss=parent.lstat()
        if not stat.S_ISDIR(ss.st_mode) or ss.st_uid!=0 or ss.st_mode&0o022:raise ValueError('Untrusted socket directory')
    ss=path.lstat()
    if not stat.S_ISSOCK(ss.st_mode) or ss.st_uid!=uid or ss.st_mode&0o077 or os.geteuid()!=uid:raise ValueError('Signer socket is not isolated')
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(12);s.connect(SOCKET)
        pid,peer,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if peer!=0 or pid!=1:raise ValueError('Only the system service manager may own the listener')
        s.sendall(canonical({'signed':signed.hex()})+b'\n')
        with s.makefile('rb') as f:return json.loads(f.readline(513))

async def dispatch_exact(raw, *, profile, grant, unsigned, observe, executor, clock):
    if set(profile)!={'action','network','grantSHA256','release','generation'} or any(profile[k]!=grant[k] for k in ('action','network','release','generation')):raise ValueError('Different field release')
    cs=CoinSpend.from_json_dict(unsigned)
    if sha256(bytes(cs)).hexdigest()!=grant['unsignedSpendSHA256']:raise ValueError('Changed unsigned spend')
    key=SimpleNamespace(network='testnet11',address_puzzle_hash=cs.coin.puzzle_hash)
    a=ReturnedCardTreasurySplit(grant=grant,trusted_grant_sha256=profile['grantSHA256'],source=cs.coin,key=key,observe=observe,journal=':memory:',clock=clock)
    req=dict(release=grant['release'],coin=grant['source'],fee=grant['fee'],conditionsHash=grant['conditionsHash'])
    a.prepare(req)
    b=SignedSplitRunner(a)._verify(raw)
    if not await executor.release_ready(KOS_RELEASE):raise ValueError('Expected isolated card sender release')
    a.prepare(req)  # fresh policy once more after the network health check
    # A domain-separated operation for the one company split keeps the buyer's own operation independent.
    op=bytes32(sha256(b'SOLSLOT-CARD-SPLIT-V1\0'+bytes(cs.coin.name())).digest())
    outputs=tuple(sorted((ExactExecutionOutput(c.name(),c.puzzle_hash,int(c.amount)) for c in b.additions()),key=lambda o:bytes(o.coin_id)))
    args=ExactExecutionRequest(ExactExecutionAction.RELEASE,op,bytes32.from_hexstr(grant['release']),bytes32.from_hexstr(profile['grantSHA256']),outputs)
    result=await executor.dispatch(args,PreparedProtocolBundle(b,grant['fee'],grant['source']))
    if result.get('accepted') is not True or result.get('executor')!=KOS_URL:raise ValueError('Reconcile original split dispatch')
    return {'state':'ACCEPTED_FOR_SUBMISSION','bundleId':'0x'+b.name().hex()}

def main():
    """systemd Accept=yes, StandardInput=socket, passes the connected Unix socket on fd 0."""
    import time
    with socket.socket(fileno=os.dup(0)) as s:
        s.settimeout(12)
        try:
            _pid,uid,_gid=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if s.family!=socket.AF_UNIX or uid!=pwd.getpwnam(SIGNER_USER).pw_uid:raise ValueError('Wrong private client')
            with s.makefile('rb') as f:data=f.readline(16417)
            record=json.loads(data)
            if not data.endswith(b'\n') or set(record)!={'signed'} or not isinstance(record['signed'],str) or not 2<=len(record['signed'])<=16384:raise ValueError('Unexpected private request')
            p=public_json('sender.json');d=os.environ.get('CREDENTIALS_DIRECTORY','')
            if set(p)!={'url','releaseSha','requestPublicKey'} or p['url']!=KOS_URL or p['releaseSha']!=KOS_RELEASE or not Path(d).is_absolute():raise ValueError('Sender installation differs')
            ex=KeyOfSolomonExactExecutor(url=KOS_URL,private_key_file=str(Path(d)/'solslot-field-kos-request'),expected_public_key=p['requestPublicKey'],timeout_seconds=8)
            result=asyncio.run(dispatch_exact(bytes.fromhex(record['signed']),profile=public_json('installation.json'),grant=public_json('grant.json'),unsigned=public_json('unsigned.json'),observe=public_observe,executor=ex,clock=time.time))
        except Exception:
            result={'state':'DENIED_OR_UNCERTAIN'}
        s.sendall(canonical(result)+b'\n')
if __name__=='__main__':main()
