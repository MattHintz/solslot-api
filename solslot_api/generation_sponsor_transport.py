"""Public coordinator client and private saved-ID check for a scoped Testnet fee signer."""
from dataclasses import dataclass
from types import SimpleNamespace
import asyncio
import re
from time import time

from chia.types.blockchain_format.program import Program
from chia.types.condition_opcodes import ConditionOpcode as Op
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import puzzle_for_synthetic_public_key
from chia_rs import AugSchemeMPL, Coin, G2Element
from chia_rs.sized_bytes import bytes32

from .faucet import AGG_SIG_ME_DATA
from .generation_deed_swap_scope import CompanySwapGrant, HASH
from .sols_swap_funding import digest,hx


@dataclass(frozen=True)
class ApprovedFeeSpend:
    kind: str
    operation: str
    coin: Coin
    conditions: Program
    expires: int
    fee: int
    backing: int
    protocol_inputs: tuple[bytes32, ...]

    def verify(self,grant,now):
        if (self.kind not in ("SWAP","TRANSFER") or not re.fullmatch(HASH,self.operation)
                or not isinstance(grant,CompanySwapGrant) or self.expires<=now or self.fee<=0
                or self.fee>grant.maximum_fee or self.backing<0 or self.backing>grant.maximum_backing
                or self.kind=="TRANSFER" and self.backing!=0
                or hx(self.coin.name())!=grant.coin or hx(self.coin.puzzle_hash)!=grant.puzzle
                or self.coin.amount!=grant.coin_amount):
            raise ValueError("Company authority or input differs")
        items=list(self.conditions.as_iter())
        parsed={}
        for item in items:
            opcode=Op(item.first().as_atom())
            fields=list(item.rest().as_iter())
            if opcode not in (Op.RESERVE_FEE,Op.CREATE_COIN,Op.ASSERT_BEFORE_SECONDS_ABSOLUTE,Op.ASSERT_CONCURRENT_SPEND,
                             Op.ASSERT_COIN_ANNOUNCEMENT,Op.ASSERT_PUZZLE_ANNOUNCEMENT):
                raise ValueError("Unexpected delegated fee condition")
            parsed.setdefault(opcode,[]).append(fields)
        expected_inputs=3 if self.kind=="TRANSFER" else 8
        concurrent=parsed.get(Op.ASSERT_CONCURRENT_SPEND,[])
        if (len(self.protocol_inputs)!=expected_inputs or len(set(self.protocol_inputs))!=expected_inputs
                or self.coin.name() in self.protocol_inputs or len(concurrent)!=expected_inputs
                or any(len(line)!=1 for line in concurrent)
                or {line[0].as_atom() for line in concurrent}!=set(self.protocol_inputs)):
            raise ValueError("The treasury signature must bind every reviewed native input")
        if parsed.get(Op.RESERVE_FEE)!=[[Program.to(self.fee)]] or parsed.get(Op.ASSERT_BEFORE_SECONDS_ABSOLUTE)!=[[Program.to(self.expires)]]:
            raise ValueError("The company fee or expiry changed")
        change=int(self.coin.amount)-self.fee-self.backing
        expected_change=[] if change==0 else [[Program.to(self.coin.puzzle_hash),Program.to(change)]]
        if change<0 or parsed.get(Op.CREATE_COIN,[])!=expected_change:
            raise ValueError("All unused company funds must return to the approved puzzle")
        if self.kind=="TRANSFER" and set(parsed)-{Op.RESERVE_FEE,Op.ASSERT_BEFORE_SECONDS_ABSOLUTE,Op.CREATE_COIN,Op.ASSERT_CONCURRENT_SPEND}:
            raise ValueError("Different verified transfer conditions")
        for assertion in (Op.ASSERT_COIN_ANNOUNCEMENT,Op.ASSERT_PUZZLE_ANNOUNCEMENT):
            if any(len(value)!=1 or len(value[0].as_atom())!=32 for value in parsed.get(assertion,[])):
                raise ValueError("Invalid protocol announcement")
        return digest(dict(kind=self.kind,operation=self.operation,coin=hx(self.coin.name()),
                           conditions=hx(bytes(self.conditions)),expires=self.expires))


class CompanyFeeClient:
    """The web process receives a public key and a private peer's saved-ID transport."""
    def __init__(self,*,provider,public_key,policy,request_signature,grants,ends,requests):
        if (provider.config.network!="testnet11" or not provider.config.primary_required or not policy.enabled
                or policy.target_seconds!=300 or set(grants)!={"TRANSFER","SWAP"}
                or grants["TRANSFER"].coin==grants["SWAP"].coin or grants["TRANSFER"].maximum_backing!=0):
            raise ValueError("The signer needs two distinct reviewed Testnet inputs")
        puzzle=puzzle_for_synthetic_public_key(public_key)
        if any(grant.puzzle!=hx(puzzle.get_tree_hash()) for grant in grants.values()):
            raise ValueError("The company signing identity differs")
        self.provider,self.policy,self.signing_public_key=provider,policy,public_key
        self.funding_guard=asyncio.Lock()
        self._request,self._grants,self.ends,self.requests=request_signature,grants,ends,requests
        self.faucet=SimpleNamespace(network="testnet11",address_hex=hx(puzzle.get_tree_hash()),
                                    address_puzzle_hash=puzzle.get_tree_hash(),key=SimpleNamespace(puzzle=puzzle))

    async def sign_saved_fee(self,kind,operation,coin,conditions):
        grant=self._grants[kind]
        if time()>=self.ends or not re.fullmatch(HASH,operation) or hx(coin.name())!=grant.coin or hx(coin.puzzle_hash)!=grant.puzzle:
            raise ValueError("The saved fee is outside the current company authority")
        self.requests.prepare(kind,operation,coin,conditions)
        signature=G2Element.from_bytes(await self._request(kind,operation))
        message=Program.to((1,conditions)).get_tree_hash()+coin.name()+AGG_SIG_ME_DATA["testnet11"]
        if time()>=self.ends or not AugSchemeMPL.verify(self.signing_public_key,message,signature):
            raise ValueError("The private signer did not return this exact Testnet fee signature")
        return bytes(signature)


async def sign_reviewed_testnet_fee(kind,operation,*,grants,ends,reconstruct,record,sign):
    """Run only on the isolated signer. Reconstruct from its trusted native source before authorization."""
    if kind not in ("TRANSFER","SWAP") or not re.fullmatch(HASH,operation) or time()>=ends:
        raise ValueError("The private signer's grant is closed")
    packet=await reconstruct(kind,operation)
    if not isinstance(packet,ApprovedFeeSpend) or packet.operation!=operation or packet.kind!=kind or packet.expires>ends:
        raise ValueError("The trusted saved review differs")
    pin=packet.verify(grants[kind],time())
    prior=record.reserve(kind,operation,pin,packet)
    if prior is not None:
        return bytes(G2Element.from_bytes(prior))
    if time()>=min(ends,packet.expires):
        raise ValueError("The fee approval expired")
    signature=G2Element.from_bytes(sign(packet.coin,packet.conditions))
    record.seal(kind,operation,pin,bytes(signature))
    return bytes(signature)


class SponsorSigningJournal:
    """Durable sign-once decisions in the signer's private Testnet journal."""
    def __init__(self,store):
        self.store=store
        with store._transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS scoped_sponsor_decisions (
                coin TEXT PRIMARY KEY, kind TEXT NOT NULL, operation TEXT NOT NULL,
                pin TEXT NOT NULL, expiry INTEGER NOT NULL, signature BLOB)""")

    def reserve(self,kind,operation,pin,packet):
        coin=hx(packet.coin.name())
        with self.store._transaction() as db:
            previous=db.execute("SELECT kind,operation,pin,signature FROM scoped_sponsor_decisions WHERE coin=?",(coin,)).fetchone()
            if previous is not None:
                if (previous["kind"],previous["operation"],previous["pin"])!=(kind,operation,pin):
                    raise ValueError("The company input is retained for a different signed operation")
                return previous["signature"]
            db.execute("INSERT INTO scoped_sponsor_decisions VALUES (?,?,?,?,?,NULL)",(coin,kind,operation,pin,packet.expires))
        return None

    def seal(self,kind,operation,pin,signature):
        with self.store._transaction() as db:
            if db.execute("""UPDATE scoped_sponsor_decisions SET signature=?
                WHERE kind=? AND operation=? AND pin=? AND (signature IS NULL OR signature=?)""",
                (signature,kind,operation,pin,signature)).rowcount!=1:
                raise ValueError("The signer's durable decision changed")


class FeeRequests:
    """A bounded public packet readable by the private signer. Its contents grant no authority."""
    def __init__(self,store):
        self.store=store
        with store._transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS sponsored_field_fee_requests
                (operation TEXT NOT NULL,kind TEXT NOT NULL,coin TEXT NOT NULL,fee INTEGER NOT NULL,
                 expires INTEGER NOT NULL, condition_digest TEXT NOT NULL, PRIMARY KEY(operation,kind))""")

    def prepare(self,kind,operation,coin,conditions):
        by_fee=[c for c in conditions.as_iter() if c.first().as_atom()==Op.RESERVE_FEE]
        by_end=[c for c in conditions.as_iter() if c.first().as_atom()==Op.ASSERT_BEFORE_SECONDS_ABSOLUTE]
        if len(by_fee)!=1 or len(by_end)!=1:
            raise ValueError("A saved fee request needs one fee and one expiry")
        fee=by_fee[0].rest().first().as_int()
        expires=by_end[0].rest().first().as_int()
        args=(operation,kind,hx(coin.name()),fee,expires,hx(conditions.get_tree_hash()))
        with self.store._transaction() as db:
            row=db.execute("SELECT * FROM sponsored_field_fee_requests WHERE operation=? AND kind=?",args[:2]).fetchone()
            if row:
                if tuple(row)!=args:
                    raise ValueError("A different fee request exists for this operation")
                return
            if db.execute("SELECT COUNT(*) FROM sponsored_field_fee_requests").fetchone()[0]>=128:
                raise ValueError("The field test fee journal is full")
            db.execute("INSERT INTO sponsored_field_fee_requests VALUES (?,?,?,?,?,?)",args)

    def read(self,kind,operation):
        with self.store._connect() as db:
            row=db.execute("SELECT * FROM sponsored_field_fee_requests WHERE kind=? AND operation=?",(kind,operation)).fetchone()
        if row is None:
            raise ValueError("No saved field fee request")
        return dict(row)


async def reconstruct_field_fee(kind,operation,*,proposed,store,runtime,company,transfer_scope,swap_scope):
    """Independently rebuild the requested native fee from confirmed custody, then compare its commitment."""
    from dataclasses import asdict
    from solslot_puzzles.generation_vault_migration import verified_deed_transfer
    from solslot_puzzles.vault_driver import compact_signature_from_evm
    from .evm_auth import recover_evm_signer
    from .generation_coin_evidence import read_confirmed_coin
    from .generation_deed_swap_reader import read_native_deposit
    from .generation_verified_deed_transfer import read_transfer_inputs,validate_sender,transfer_fee_spend
    from .sols_swap_funding import funding_conditions,require_live_fee

    request=proposed.read(kind,operation)
    fee,expires=request["fee"],request["expires"]
    scope=transfer_scope if kind=="TRANSFER" else swap_scope
    grant=scope.sponsor
    if (kind not in ("TRANSFER","SWAP") or time()>=min(scope.ends,expires) or not scope.begins<=time()
            or grant is None or request["coin"]!=grant.coin or runtime.settings.network!="testnet11"
            or runtime.settings.deployment_generation_id!=scope.generation):
        raise ValueError("The fee request differs from the private field grant")
    provider=runtime.provider
    coin=read_confirmed_coin(await provider.get_coin_record_by_name_primary(grant.coin),bytes32.from_hexstr(grant.coin)).coin
    await require_live_fee(SimpleNamespace(provider=provider),coin)
    if kind=="TRANSFER":
        with store._connect() as db:
            row=db.execute("SELECT * FROM verified_deed_transfers WHERE operation=? AND grant_hash=?",
                           (operation,digest(asdict(scope)))).fetchone()
        if row is None or not row["sender_signature"] or not row["recipient_signature"]:
            raise ValueError("The company transfer fee requires both saved owner signatures")
        import json
        review=json.loads(row["review"])
        if (review["operationHash"]!=operation or review["feeMojos"]!=str(fee) or review["expiresAt"]!=expires
                or review["recipientVaultLauncherId"]!=scope.recipient or review["sourceVaultLauncherId"]!=scope.source
                or review["deedLauncherId"]!=scope.deed or review["deedCoinId"]!=scope.custody_coin
                or review["feeCoinId"]!=grant.coin or review["recipientOwner"]!=grant.owner):
            raise ValueError("The saved transfer and dedicated fee source disagree")
        snap=runtime.current_vault_snapshot(scope.source)
        native_inputs=await read_transfer_inputs(runtime,scope,snap)
        native,typed=verified_deed_transfer(**native_inputs,timestamp=review["timestamp"],
                                            recipient_signature=compact_signature_from_evm(row["recipient_signature"]))
        if (typed["recipient"]!=review["recipientTypedData"]
                or recover_evm_signer(typed["recipient"],row["recipient_signature"]).address.lower()!=grant.owner):
            raise ValueError("The receiving owner differs")
        validate_sender(native.spends[0],snap["ownerPublicKey"],row["sender_signature"])
        _,conditions=transfer_fee_spend(company,coin,review,native)
        inputs=tuple(s.coin.name() for s in native.spends)
        backing=0
    else:
        row=store.get(operation)
        if (row is None or row.operation_hash!=operation or row.direction!="DEED_TO_SOLS"
                or row.vault_launcher_id!=scope.vault or row.deed_launcher_id!=scope.deed or row.quote_expires_at!=expires):
            raise ValueError("The saved exchange differs from the private grant")
        snap=runtime.current_vault_snapshot(scope.vault)
        if (snap["authType"]!="evm" or snap["owner"].lower()!=grant.owner or snap["vault"]["identityVerified"] is not True):
            raise ValueError("The approved recipient must own this verified EVM vault")
        receipt,candidate=await read_native_deposit(runtime,snap,bytes32.from_hexstr(scope.deed),quote_expires_at=expires)
        scope.check_candidate(candidate)
        if (hx(receipt.operation_hash)!=operation or receipt.quote_expires_at!=expires
                or hx(receipt.vault_launcher_id)!=scope.vault or hx(receipt.record.deed_launcher_id)!=scope.deed):
            raise ValueError("The native exchange no longer matches the private funding review")
        inputs=tuple(s.coin.name() for s in candidate.coin_spends)
        backing=candidate.required_backing_mojos
        conditions=funding_conditions(candidate,coin,fee,coin.puzzle_hash,expires)
    packet=ApprovedFeeSpend(kind,operation,coin,conditions,expires,fee,backing,inputs)
    packet.verify(grant,time())
    if hx(conditions.get_tree_hash())!=request["condition_digest"]:
        raise ValueError("The fee requested by checkout does not match the independent native review")
    return packet
