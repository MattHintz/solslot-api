"""One owner, one previously frozen attempt. No network, wallet, or transaction submission."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import secrets
from chia_rs import AugSchemeMPL, G1Element, G2Element
from chia.types.blockchain_format.program import Program
from solslot_api.generation_customer_identity_validators import verified_identity_owner
from solslot_api.validator_quorum import CurrentIdentityClaim
from solslot_api.credential_ledger import _canonical_json
from solslot_puzzles.vault_driver import AUTH_TYPE_BLS

# Installed separately under the recovery lock, never by a customer request.
# The original record remains in enrollment_stamp_attempts. The single row
# also serves as the allowlist, and cannot be created through the application.
SCHEMA = """CREATE TABLE sage_recovery(
 slot INTEGER PRIMARY KEY CHECK(slot=1),
 vault_launcher_id TEXT NOT NULL UNIQUE REFERENCES enrollment_stamp_attempts(vault_launcher_id),
 parent TEXT NOT NULL UNIQUE REFERENCES enrollment_stamp_attempts(claim_hash),
 admission TEXT NOT NULL, valid_until INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('eligible','offered','reviewed','claimed')),
 session_digest TEXT, nonce TEXT UNIQUE, expires INTEGER,
 confirmation TEXT, approval_digest TEXT, prepared INTEGER,
 claim_hash TEXT UNIQUE, claim_json TEXT, expected_coin_json TEXT,
 bundle_hex TEXT, bundle_id TEXT UNIQUE, dispatch_count INTEGER NOT NULL DEFAULT 0,
 dispatch_status TEXT NOT NULL DEFAULT 'not_submitted', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 CHECK(dispatch_status IN ('not_submitted','unknown','submitted','rejected')),
 CHECK((state='claimed')=(claim_json IS NOT NULL)),
 CHECK((state IN ('reviewed','claimed'))=(confirmation IS NOT NULL)),
 CHECK((bundle_hex IS NULL)=(bundle_id IS NULL)),
 CHECK(bundle_hex IS NULL OR state='claimed'))"""

def require(flag):
    if not flag:
        raise ValueError('CURRENT_ID_RECOVERY_HELD')

def digest(value):
    return hashlib.sha256(value.encode('ascii')).hexdigest()

def binding(launcher, parent, successor, profile, generation, owner, coin, root):
    return digest(_canonical_json(['solslot.com','sage-held-r2','mainnet',launcher,parent,
        successor,profile,generation,owner,coin,root]))

def installed(db):
    row=db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='sage_recovery'").fetchone()
    if row is None:
        return False
    require(row[0]==SCHEMA)
    return True

def row_for(db, vault):
    if not installed(db):
        return None
    return db.execute('SELECT * FROM sage_recovery WHERE slot=1 AND vault_launcher_id=?',(vault,)).fetchone()

def child(db, vault):
    row=row_for(db,vault)
    if row is not None and row['state']=='claimed':
        original=db.execute('SELECT claim_hash, bundle_id, dispatch_count, dispatch_status FROM enrollment_stamp_attempts WHERE vault_launcher_id=?',(vault,)).fetchone()
        require(original and tuple(original)==(row['parent'],None,0,'not_submitted'))
        return row
    return None

@contextmanager
def atomic(ledger):
    with ledger._lock:
        db=ledger._conn
        require(not db.in_transaction and db.execute('PRAGMA synchronous').fetchone()[0]==2)
        db.execute('BEGIN IMMEDIATE')
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise

@dataclass(frozen=True)
class Context:
    vault:str
    owner:str
    session:str
    profile:str
    generation:str
    coin:str
    root:str
    bridge:str
    event:str
    height:int
    proof:int
    deadline:int

def inspect(db,ctx,now):
    entry=row_for(db,ctx.vault)
    require(entry and entry['created_at']<=now<min(ctx.deadline,entry['valid_until']))
    original=db.execute('SELECT * FROM enrollment_stamp_attempts WHERE vault_launcher_id=?',(ctx.vault,)).fetchone()
    enrollment=db.execute('SELECT status,owner_key,record_json FROM enrollments WHERE vault_launcher_id=?',(ctx.vault,)).fetchone()
    require(enrollment and enrollment['status']=='evm_confirmed' and enrollment['owner_key']==ctx.owner)
    require(original and original['claim_hash']==entry['parent'] and original['dispatch_count']==0
        and original['dispatch_status']=='not_submitted' and original['bundle_hex'] is None and original['bundle_id'] is None)
    claim=CurrentIdentityClaim.model_validate_json(original['claim_json'])
    require(claim.canonical_hash()==entry['parent'] and claim.owner_auth_type==AUTH_TYPE_BLS
        and claim.network=='mainnet' and claim.owner_key==ctx.owner and claim.vault_launcher_id==ctx.vault
        and claim.current_timestamp+90<now and claim.proof_timestamp==ctx.proof and 0<=now-ctx.proof<=604800
        and claim.identity_attest_root==ctx.root and claim.current_vault_coin_id==ctx.coin
        and claim.identity_profile_hash==ctx.profile and claim.generation_id==ctx.generation
        and claim.bridge_coin_id==ctx.bridge and claim.evm_transaction_hash==ctx.event and claim.evm_block_number==ctx.height)
    verified_identity_owner(claim,expected_network='mainnet')
    record=json.loads(enrollment['record_json'])
    receipt=record['receipt']
    require(record['network']=='mainnet' and record['status']=='evm_confirmed' and record['vaultLauncherId']==ctx.vault
        and record['bridgeCoinId']==ctx.bridge and receipt['identityAttestRoot']==ctx.root
        and receipt['evmTxHash']==ctx.event and receipt['evmConfirmedBlockIndex']==ctx.height
        and receipt['proofTimestamp']==ctx.proof and not any(receipt.get(v) for v in ('chiaSpendBundleId','chiaStampCoinId','confirmedBlockIndex')))
    require(entry['admission']==binding(ctx.vault,entry['parent'],original['expected_coin_json'],ctx.profile,
        ctx.generation,ctx.owner,ctx.coin,ctx.root))
    return entry,original

def display(entry,ctx):
    expires=datetime.fromtimestamp(entry['expires'],timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    ref=digest(_canonical_json([entry['admission'],entry['session_digest'],entry['nonce'],entry['expires']]))
    return (f'Solslot.com | Chia Mainnet\nResume my saved Private ID check for vault ending {ctx.vault[-10:]}.\n'
            'This only confirms recovery. A separate approval is required to finish. No funds move.\n'
            f'Expires {expires}\nOne-time reference {ref}')

def challenge(ledger,ctx,now):
    with atomic(ledger) as db:
        row,_=inspect(db,ctx,now)
        require(row['state'] in ('eligible','offered'))
        if row['state']=='eligible':
            expires=min(now+240,ctx.deadline-120,row['valid_until']-120)
            require(expires>=now+60)
            db.execute("""UPDATE sage_recovery SET state='offered',session_digest=?,nonce=?,expires=?,
                updated_at=? WHERE slot=1""",(digest(ctx.session),secrets.token_hex(32),expires,now))
            row=row_for(db,ctx.vault)
        require(row['session_digest']==digest(ctx.session) and now<row['expires'])
        return dict(message=display(row,ctx),expires=row['expires'])

def verify_confirmation(row,ctx,signature):
    require(re.fullmatch(r'0x[0-9a-f]{192}',signature))
    public=G1Element.from_bytes(bytes.fromhex(ctx.owner[2:]))
    proof=G2Element.from_bytes(bytes.fromhex(signature[2:]))
    message=Program.to((b'Chia Signed Message',display(row,ctx).encode('ascii'))).get_tree_hash()
    require(public!=G1Element() and proof!=G2Element() and AugSchemeMPL.verify(public,bytes(message),proof))

def review(ledger,ctx,signature,now):
    with atomic(ledger) as db:
        row,_=inspect(db,ctx,now)
        require(row['state']=='offered' and row['session_digest']==digest(ctx.session) and now<row['expires'])
        verify_confirmation(row,ctx,signature)
        ticket=secrets.token_hex(32)
        db.execute("""UPDATE sage_recovery SET state='reviewed',confirmation=?,approval_digest=?,
            prepared=?,updated_at=? WHERE slot=1""",(signature,digest(ticket),now,now))
        return ticket

def authorize(row,ctx,ticket,now):
    require(row['state']=='reviewed' and row['session_digest']==digest(ctx.session)
        and row['created_at']<=row['prepared']<row['expires'] and now<row['expires']
        and 0<=now-row['prepared']<=90 and re.fullmatch('[0-9a-f]{64}',ticket)
        and hmac.compare_digest(row['approval_digest'],digest(ticket)))

def consume(ledger,ctx,ticket,claim,expected,now):
    # Both fresh approvals must be verified before the only durable claim update.
    # No saved owner signature is copied into the outgoing request.
    with atomic(ledger) as db:
        row,original=inspect(db,ctx,now)
        authorize(row,ctx,ticket,now)
        verify_confirmation(row,ctx,row["confirmation"])
        verified_identity_owner(claim,expected_network='mainnet')
        before=json.loads(original['claim_json'])
        signed=claim.model_dump(mode='json')
        require(signed['current_timestamp']==row['prepared'] and signed['current_timestamp']>before['current_timestamp'])
        require({k:v for k,v in signed.items() if k!='current_timestamp'}==
                {k:v for k,v in before.items() if k!='current_timestamp'})
        require(_canonical_json(expected.to_json_dict())==original['expected_coin_json'])
        require(claim.canonical_hash()!=original['claim_hash'])
        cur=db.execute("""UPDATE sage_recovery SET state='claimed',claim_hash=?,claim_json=?,
                    expected_coin_json=?,updated_at=? WHERE slot=1 AND state='reviewed'""",
                    (claim.canonical_hash(),_canonical_json(signed),original['expected_coin_json'],now))
        require(cur.rowcount==1)

async def preflight(service,launcher,owner,reads,native):
    """Reconcile again before each fresh wallet decision. No Base sponsorship."""
    import asyncio
    import owner_gate
    from sponsor_capacity import available_inputs,chia_ready,COST
    require(service.ledger is not None and service.funding_store is not None and service.authority is not None)
    record=service.read_saved_progress(launcher,owner)
    now=int(service.clock())
    profile=service.profile()
    require(owner.auth_type=='chia_bls' and owner.scope=='vault' and owner.network=='mainnet'
        and owner.vault_launcher_id==launcher and owner.session_id and owner.expires_at>now
        and profile.network=='mainnet' and profile.commitment==reads.profile.commitment==owner_gate.PROFILE
        and profile.generation_id==owner_gate.GEN and service.compatibility_ready(profile)
        and not native.identity_verified and record['status']=='evm_confirmed'
        and record['bridgeCoinId']==owner_gate.BRIDGE and record['identityDeployment']['identityProfileHash']==profile.commitment
        and service.funding_store.latest(launcher) is None
        and service.ledger.has_confirmed_enrollment_event(launcher,owner.owner_key,record))
    receipt=record['receipt']
    event=reads.verified_event(receipt['evmTxHash'],launcher)
    require(event.identity_attest_root==receipt['identityAttestRoot'] and event.validator_message==receipt['validatorMessage']
        and event.bridge_coin_id==record['bridgeCoinId'] and event.proof_timestamp==receipt['proofTimestamp']
        and event.block_number==receipt['evmConfirmedBlockIndex'])
    require(reads.initial_coin_id not in (owner_gate.STAMP,owner_gate.BRIDGE))
    ctx=Context(launcher,owner.owner_key,owner.session_id,profile.commitment,profile.generation_id,
        reads.initial_coin_id,receipt['identityAttestRoot'],record['bridgeCoinId'],receipt['evmTxHash'],
        receipt['evmConfirmedBlockIndex'],receipt['proofTimestamp'],min(owner.expires_at,service.authority.expires_at))
    provider=service.customers.provider
    async with asyncio.timeout(16):
        # Spare connections on the shared private node.
        quote,backed,*pending=await asyncio.gather(provider.get_fee_estimate(cost=COST,target_times=[60],require_primary=True),
            available_inputs(provider,profile,owner_gate.selected.authority),
            *(provider.get_mempool_items_by_coin_name(coin) for coin in (owner_gate.STAMP,owner_gate.BRIDGE,ctx.coin)))
        require(backed and chia_ready(quote,service.authority.maximum_stamp_fee_mojos))
        require(pending==[[],[],[]])
    reads.live()
    require(service.funding_store.latest(launcher) is None and int(service.clock())<ctx.deadline)
    return ctx
