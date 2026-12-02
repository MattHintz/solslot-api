"""Exact Testnet custody transfer from an enrolled Sage vault to an enrolled EVM vault."""
from dataclasses import asdict, dataclass
import json
import re
from time import time

from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.condition_opcodes import ConditionOpcode as Op
from chia_rs import AugSchemeMPL, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from eth_keys import keys
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_vault_migration import review_verified_deed_transfer, verified_deed_transfer
from solslot_puzzles.vault_driver import puzzle_for_p2_vault

from .evm_auth import recover_evm_signer
from .faucet import AGG_SIG_ME_DATA
from .generation_coin_evidence import read_confirmed_coin
from .generation_customer_context import current_customer_launch_bindings
from .generation_customer_portfolio import PrimarySingletonReader
from .generation_companion_pair import read_companion_pair
from .generation_customer_vault import resolve_native_identity_vault
from .generation_deed_swap_execution import _require_admission
from .generation_deed_swap_reader import _parent
from .generation_deed_swap_scope import CompanySwapGrant, HASH
from .generation_sponsored_deed_swap import ExactCompanyInput
from .protocol_admission import admission_conditions, mempool_fee_floor, primary_admission_state
from .sols_market import _singleton_tip
from .sols_swap_execution import execution_confirmation_height
from .sols_swap_funding import canonical, digest, hx, public_spend

TRANSFER_COST_LIMIT = 700_000_000


@dataclass(frozen=True)
class VerifiedTransferScope:
    generation: str
    source: str
    recipient: str
    deed: str
    custody_coin: str
    sponsor: CompanySwapGrant
    begins: int
    ends: int

    def __post_init__(self):
        if (not all(re.fullmatch(HASH, value) for value in (self.generation, self.source, self.recipient, self.deed, self.custody_coin))
                or self.source == self.recipient or type(self.begins) is not int or type(self.ends) is not int
                or not 0 < self.begins < self.ends or self.sponsor.maximum_backing != 0):
            raise ValueError("Invalid verified deed transfer grant")

    def live(self):
        return self.begins <= time() < self.ends


async def read_transfer_inputs(runtime, scope, snapshot):
    now = int(time())
    if (snapshot["network"] != "testnet11" or snapshot["authType"] != "chia_bls"
            or snapshot["generationId"] != scope.generation or snapshot["vault"]["vaultLauncherId"] != scope.source):
        raise ValueError("The original Testnet vault owner must open this transfer")
    bindings = current_customer_launch_bindings(runtime.settings, runtime.index, now=now)
    async def resolve(launcher):
        record = await resolve_native_identity_vault(bindings=bindings, launcher=bytes32.from_hexstr(launcher), provider=runtime.provider)
        if not record.identity_verified or hx(record.generation) != scope.generation:
            raise ValueError("Both vaults must have confirmed identity stamps in this generation")
        return record, SingletonTip(record.launcher,record.inner,record.coin,record.parent_spend).validate()
    source, sender = await resolve(scope.source)
    _, recipient = await resolve(scope.recipient)
    sf = list(sender.inner.uncurry()[1].as_iter())
    rf = list(recipient.inner.uncurry()[1].as_iter())
    if (source.public() != snapshot["vault"] or sf[2].as_int() != 1 or rf[2].as_int() != 3
            or hx(sf[1].as_atom()).lower() != snapshot["ownerPublicKey"].lower()
            or keys.PublicKey.from_compressed_bytes(rf[1].as_atom()).to_checksum_address().lower() != scope.sponsor.owner):
        raise ValueError("The vault registration and on-chain owner differ")
    history, = (c for c in runtime.index.evidence.economic_components.values() if isinstance(c.state, GenerationMint))
    entries = [item for t in history.transitions if t.edition is not None for item in t.before.inventories(t.edition)
               if hx(item.terms.deed_launcher_id) == scope.deed]
    issuer = history.state.launcher_id
    companion = await read_companion_pair(runtime.settings, snapshot, runtime.provider, requested_deed=scope.deed)
    if companion:
        if entries:
            raise ValueError("The current and companion issuers claim the same deed")
        entries = [item for _,_,item in companion.entries if hx(item.terms.deed_launcher_id) == scope.deed]
        issuer = companion.mint.launcher_id
    tip = await _singleton_tip(PrimarySingletonReader(runtime.provider),scope.deed)
    if (len(entries) != 1 or tip is None or tip.live.coin_id != scope.custody_coin
            or hx(entries[0].coin.name()) not in {r.coin_id for r in tip.lineage}):
        raise ValueError("The requested deed or its confirmed custody changed")
    record = read_confirmed_coin(await runtime.provider.get_coin_record_by_name_primary(scope.custody_coin),
                                 bytes32.from_hexstr(scope.custody_coin))
    if record.spent_height:
        raise ValueError("The approved deed coin was spent")
    held = HeldSmartDeedTip(issuer, bytes32.from_hexstr(scope.deed), puzzle_for_p2_vault(sender.launcher_id),
                            record.coin, await _parent(runtime.provider,record)).validate()
    if companion:
        await companion.require_same_tip(runtime.provider)
    return dict(generation=bytes32.from_hexstr(scope.generation), sender=sender, recipient=recipient, deed=held)


def sender_review_spend(args):
    # The EVM recipient's native action can execute only after the wallet returns
    # its signature. Use the shared context and compare this sender spend to the
    # driver's complete operation before sealing.
    from solslot_puzzles.generation_vault_migration import _transfer_context
    module, _, destination, *_ = _transfer_context(**args)
    sender, recipient, deed = args["sender"], args["recipient"], args["deed"]
    return sender.spend(Program.to([sender.coin.name(), sender.inner.get_tree_hash(), sender.coin.amount, b"m",
        [deed.launcher_id, deed.coin.name(), args["timestamp"], b"", module.get_tree_hash(),
         [*destination[:5], recipient.inner.get_tree_hash(), recipient.coin.name()]]]))


def transfer_table(store):
    with store._transaction() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS verified_deed_transfers (
            operation TEXT PRIMARY KEY, grant_hash TEXT NOT NULL, session TEXT NOT NULL,
            expires INTEGER NOT NULL, review TEXT NOT NULL, sender_signature TEXT, recipient_signature TEXT,
            sealed TEXT, status TEXT NOT NULL, height INTEGER)""")
        conn.execute("CREATE INDEX IF NOT EXISTS verified_deed_transfer_grant ON verified_deed_transfers(grant_hash)")


class TransferReviewNotFound(ValueError):
    pass


def saved_transfer(store, grant_hash, session, identity=None, *, owner=None):
    with store._connect() as db:
        query="SELECT * FROM verified_deed_transfers WHERE grant_hash=?"
        args=[grant_hash]
        if identity is not None:
            query+=" AND operation=?"
            args.append(identity)
        row=db.execute(query+" ORDER BY expires DESC LIMIT 1",args).fetchone()
    if row is None:
        return None
    # Check the real public key on every recovery, including a renewed cookie.
    # Legacy callers with no key can use only their original session.
    review=json.loads(row["review"])
    if owner is not None and owner.lower()!=review["sourceOwner"].lower():
        raise ValueError("The saved transfer requires its verified sender")
    if owner is None and row["session"]!=session:
        raise ValueError("The original verified sender is unavailable")
    return dict(row)


def envelope(row, *, stage=None):
    review=json.loads(row["review"])
    stage = stage or row["status"]
    if stage=="AWAITING_SIGNATURES" and time()>=row["expires"]:
        stage="EXPIRED"
    sealed = SpendBundle.from_json_dict(json.loads(row["sealed"])) if row["sealed"] is not None else None
    return dict(stage=stage,operationHash=row["operation"],reviewHash=digest(review),review=review,
                senderSigned=row["sender_signature"] is not None,recipientSigned=row["recipient_signature"] is not None,
                transactionId=hx(sealed.name()) if sealed else None,confirmedHeight=row["height"] if stage=="CONFIRMED" else None)


async def prepare_transfer(*, store, runtime, service, scope, snapshot, recover_only):
    grant_hash=digest(asdict(scope))
    session=snapshot["vaultSessionFingerprint"]
    transfer_table(store)
    existing=saved_transfer(store,grant_hash,session,owner=snapshot["ownerPublicKey"])
    if existing and (recover_only or existing["sealed"] or existing["expires"]>time()):
        return envelope(existing)
    if recover_only:
        raise TransferReviewNotFound("No saved transfer for this source and deed")
    if not scope.live() or service is None:
        raise ValueError("Transfer grant is closed")
    if service.provider is not runtime.provider:
        raise ValueError("The independent signer and custodian are not on the same Testnet node")
    inputs=await read_transfer_inputs(runtime,scope,snapshot)
    quote=await runtime.provider.get_fee_estimate(cost=TRANSFER_COST_LIMIT,target_times=[300],require_primary=True)
    _,used,capacity,peak_time=primary_admission_state(quote)
    estimates=quote.get("estimates")
    if (quote.get("target_times")!=[300] or not isinstance(estimates,list) or len(estimates)!=1
            or type(estimates[0]) is not int or estimates[0]<0):
        raise ValueError("The primary transfer fee estimate is unavailable")
    # The vault program compares the two-minute interval to the transaction-block timestamp.
    # A stale peak would give the wallet an unusably short interval.
    timestamp=min(int(time()),peak_time)
    if timestamp+120 > scope.ends or time()+40 >= timestamp+120:
        raise ValueError("Wait for a fresh primary transaction block")
    args={**inputs,"timestamp":timestamp}
    review=review_verified_deed_transfer(**args)
    sender_spend=sender_review_spend(args)
    exact=ExactCompanyInput(service,scope.sponsor)
    fee=max(estimates[0],mempool_fee_floor(TRANSFER_COST_LIMIT,used,capacity),exact.policy.minimum_mojos)
    if fee > exact.policy.maximum_mojos:
        raise ValueError("Transfer fee exceeds the company cap")
    coin=await exact._select_fee_coin(fee,excluded_coin_ids={bytes(inputs[k].coin.name()) for k in ("sender","recipient","deed")},selection_purpose=None)
    review_hash=hx(review["operationHash"])
    payload=dict(network="testnet11",generationId=scope.generation,operationHash=review_hash,
        sourceVaultLauncherId=scope.source,sourceVaultCoinId=hx(inputs["sender"].coin.name()),
        sourceOwner=snapshot["ownerPublicKey"],recipientVaultLauncherId=scope.recipient,recipientVaultCoinId=hx(inputs["recipient"].coin.name()),
        recipientOwner=scope.sponsor.owner,deedLauncherId=scope.deed,deedCoinId=scope.custody_coin,
        destinationPuzzleHash=hx(puzzle_for_p2_vault(inputs["recipient"].launcher_id).get_tree_hash()),
        timestamp=timestamp,expiresAt=timestamp+120,feeMojos=str(fee),feeCapMojos=str(exact.policy.maximum_mojos),
        feeCoinId=hx(coin.name()),feeCoinPuzzleHash=hx(coin.puzzle_hash),feeCoinAmountMojos=str(coin.amount),
        changeMojos=str(int(coin.amount)-fee),changePuzzleHash=hx(coin.puzzle_hash),backingMojos="0",
        senderCoinSpend=public_spend(sender_spend),recipientTypedData=review["recipient"])
    if not scope.live() or time()>=payload["expiresAt"]:
        raise ValueError("The transfer review expired")
    with store._transaction() as db:
        row=db.execute("SELECT * FROM verified_deed_transfers WHERE grant_hash=? ORDER BY expires DESC LIMIT 1",(grant_hash,)).fetchone()
        if row and (row["sealed"] or row["expires"]>time()):
            if row["session"]!=session and json.loads(row["review"])["sourceOwner"].lower()!=snapshot["ownerPublicKey"].lower():
                raise ValueError("Another authenticated owner holds this review")
            return envelope(row)
        db.execute("INSERT INTO verified_deed_transfers VALUES (?,?,?,?,?,NULL,NULL,NULL,'AWAITING_SIGNATURES',NULL)",
                   (review_hash,grant_hash,session,payload["expiresAt"],canonical(payload)))
    return envelope(saved_transfer(store,grant_hash,session,review_hash,owner=snapshot["ownerPublicKey"]))


def validate_sender(spend, public_key, signature):
    conditions=conditions_dict_for_solution(spend.puzzle_reveal,spend.solution,TRANSFER_COST_LIMIT)
    pairs=pkm_pairs_for_conditions_dict(conditions,spend.coin,AGG_SIG_ME_DATA["testnet11"])
    if not pairs or any(hx(key)!=public_key.lower() for key,_ in pairs):
        raise ValueError("The reviewed sender spend contains unexpected signing conditions")
    result=G2Element.from_bytes(bytes.fromhex(signature[2:]))
    if not AugSchemeMPL.aggregate_verify([key for key,_ in pairs],[message for _,message in pairs],result):
        raise ValueError("Sage did not sign the exact sender spend")
    return result


def transfer_fee_spend(service, coin, review, native):
    change=int(coin.amount)-int(review["feeMojos"])
    if (change<0 or review["changeMojos"]!=str(change) or review["changePuzzleHash"]!=hx(coin.puzzle_hash)
            or review["backingMojos"]!="0" or service.faucet.address_puzzle_hash!=coin.puzzle_hash):
        raise ValueError("The approved company change has moved")
    conditions=[[Op.RESERVE_FEE,int(review["feeMojos"])],[Op.ASSERT_BEFORE_SECONDS_ABSOLUTE,review["expiresAt"]]]
    if change:
        conditions.append([Op.CREATE_COIN,coin.puzzle_hash,change])
    conditions.extend([Op.ASSERT_CONCURRENT_SPEND,s.coin.name()] for s in native.spends)
    program=Program.to(conditions)
    return make_spend(coin,service.faucet.key.puzzle,Program.to([0,Program.to((1,program)),0])),program


async def return_transfer(*,store,runtime,service,scope,snapshot,operation,hash_value,side,signature):
    grant_hash=digest(asdict(scope))
    session=snapshot["vaultSessionFingerprint"]
    row=saved_transfer(store,grant_hash,session,operation,owner=snapshot["ownerPublicKey"])
    if row is None:
        raise ValueError("Transfer review was not found")
    public=envelope(row)
    if public["reviewHash"]!=hash_value or side not in ("sender","recipient"):
        raise ValueError("The wallet returned another transfer")
    key=f"{side}_signature"
    if row[key] is not None:
        if row[key]!=signature:
            raise ValueError("The original signature is already saved")
        if row["sealed"] or not (row["sender_signature"] and row["recipient_signature"]):
            return public
    if row["sealed"] or time()>=row["expires"] or not scope.live() or service is None:
        raise ValueError("The transfer no longer accepts wallet replies")
    inputs=await read_transfer_inputs(runtime,scope,snapshot)
    review=public["review"]
    args={**inputs,"timestamp":review["timestamp"]}
    sender_spend=sender_review_spend(args)
    typed=review_verified_deed_transfer(**args)
    if (hx(typed["operationHash"])!=operation or typed["recipient"]!=review["recipientTypedData"]
            or public_spend(sender_spend)!=review["senderCoinSpend"]):
        raise ValueError("Current vaults differ from the reviewed transfer")
    if side=="sender":
        validate_sender(sender_spend,review["sourceOwner"],signature)
    elif recover_evm_signer(typed["recipient"],signature).address.lower()!=scope.sponsor.owner:
        raise ValueError("The EVM signature is not from the receiving vault owner")
    with store._transaction() as db:
        prior=db.execute("SELECT * FROM verified_deed_transfers WHERE operation=?",(operation,)).fetchone()
        if prior[key] is not None and prior[key]!=signature:
            raise ValueError("Another wallet reply was retained")
        db.execute(f"UPDATE verified_deed_transfers SET {key}=? WHERE operation=? AND sealed IS NULL",(signature,operation))
    row=saved_transfer(store,grant_hash,session,operation,owner=snapshot["ownerPublicKey"])
    if row["sealed"] or not (row["sender_signature"] and row["recipient_signature"]):
        return envelope(row)
    from solslot_puzzles.vault_driver import compact_signature_from_evm
    native,_=verified_deed_transfer(**args,recipient_signature=compact_signature_from_evm(row["recipient_signature"]))
    if native.spends[0]!=sender_spend:
        raise ValueError("The completed native transfer changed the Sage signing request")
    exact=ExactCompanyInput(service,scope.sponsor)
    coin=await exact._select_fee_coin(int(review["feeMojos"]),excluded_coin_ids={bytes(s.coin.name()) for s in native.spends},
                                      selection_purpose=None)
    funding,conditions=transfer_fee_spend(service,coin,review,native)
    sig=G2Element.from_bytes(await service.sign_saved_fee("TRANSFER", operation, coin, conditions))
    owner=validate_sender(native.spends[0],review["sourceOwner"],row["sender_signature"])
    bundle=SpendBundle([*native.spends,funding],AugSchemeMPL.aggregate([owner,sig]))
    quote=await runtime.provider.get_fee_estimate(cost=TRANSFER_COST_LIMIT,target_times=[300],require_primary=True)
    height,_,_,_=primary_admission_state(quote)
    verified=admission_conditions(bundle,height,"testnet11")
    if (verified.cost>TRANSFER_COST_LIMIT or verified.removal_amount-verified.addition_amount!=int(review["feeMojos"])
            or verified.reserve_fee!=int(review["feeMojos"]) or time()>=row["expires"] or not scope.live()):
        raise ValueError("The signed fee, cost or expiry differs from the approved scope")
    encoded=canonical(bundle.to_json_dict())
    with store._transaction() as db:
        sealed=db.execute("SELECT sealed FROM verified_deed_transfers WHERE operation=?",(operation,)).fetchone()[0]
        if sealed is not None and sealed!=encoded:
            raise ValueError("Another transaction is already sealed")
        db.execute("UPDATE verified_deed_transfers SET sealed=?,status='SEALED' WHERE operation=? AND sealed IS NULL",
                   (encoded,operation))
    return envelope(saved_transfer(store,grant_hash,session,operation,owner=snapshot["ownerPublicKey"]))


async def observe_transfer(*,store,runtime,scope,snapshot,operation,send=False):
    identity=digest(asdict(scope))
    session=snapshot["vaultSessionFingerprint"]
    row=saved_transfer(store,identity,session,operation,owner=snapshot["ownerPublicKey"])
    if row is None:
        raise ValueError("Transfer review was not found")
    if row["sealed"] is None:
        if send:
            raise ValueError("Both verified owners must sign")
        return envelope(row)
    public=envelope(row)
    review=public["review"]
    raw=json.loads(row["sealed"])
    bundle=SpendBundle.from_json_dict(raw)
    provider=runtime.provider
    if provider.config.network!="testnet11" or not provider.config.primary_required:
        raise ValueError("A Testnet11 primary is required")
    seen=await provider.observe_exact_protocol_bundle(raw)
    if seen is None:
        if not send or row["height"] is not None or not scope.live() or time()>=row["expires"]:
            return envelope(row,stage="RECONCILIATION_REQUIRED" if row["status"]!="SEALED" or time()>=row["expires"] else "SEALED")
        await _require_admission(provider,dict(spendBundle=raw,feeTargetSeconds=300,feeMojos=review["feeMojos"]),bundle,row["expires"])
        if time()>=row["expires"] or not scope.live():
            raise ValueError("The approved transfer window closed")
        seen=await provider.push_tx_confirmed_in_primary_mempool(raw,required_coin_id=review["feeCoinId"],
            required_spend_bundle_id=hx(bundle.name()),timeout_seconds=10,poll_seconds=1)
    stage=seen["status"]
    if stage not in ("MEMPOOL","CONFIRMED"):
        raise ValueError("Unexpected primary transfer evidence")
    height=None
    if stage=="CONFIRMED":
        child,=(c for c in bundle.additions() if hx(c.parent_coin_info)==review["deedCoinId"] and c.amount==1)
        height=await execution_confirmation_height(provider,bundle,hx(child.name()))
        if height is None or height!=seen.get("confirmed_height"):
            raise ValueError("The exact recipient deed and four inputs await confirmation")
    with store._transaction() as db:
        db.execute("UPDATE verified_deed_transfers SET status=?,height=? WHERE operation=? AND (height IS NULL OR ? IS NOT NULL)",
                   (stage,height,operation,height))
    return envelope(saved_transfer(store,identity,session,operation,owner=snapshot["ownerPublicKey"]),stage=stage)
