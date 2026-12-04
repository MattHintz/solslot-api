"""One Testnet card order's pending-spend observation on the private node."""
import asyncio
import json
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from .vault_card_window import V3_RECOVERY_GRACE_SECONDS
from .coinset_client import CoinsetClient
from .generation_primary_reader import HEX32, PrimaryReadClient, decode_request

SCOPE_FILE = Path("/etc/solslot-validator/vault-card-pending-read.json")
SCHEMA = "solslot.vault-card-pending-read.v1"
BANK_SCHEMA = "solslot.vault-bank-pending-read.v1"
ROUTE = "/v1/generation/chain/vault-card/pending"


async def native_coin_pending(primary, coin_id):
    if not isinstance(coin_id, str) or not HEX32.fullmatch(coin_id):
        raise ValueError("Invalid named coin")
    reply = await primary._post("/get_mempool_items_by_coin_name", {"coin_name": coin_id})
    if (type(reply) is not dict or reply.get("success") is not True
            or type(reply.get("mempool_items")) is not list):
        raise ValueError("Primary pending observation unavailable")
    return bool(reply["mempool_items"])


@dataclass(frozen=True)
class ReadLease:
    releaseId: str
    purchaseId: str
    validFrom: int
    admissionEnds: int
    readUntil: int
    signerIndices: list[int]
    bankCoinIds: list[str] | None = None
    bankReceiptParentId: str | None = None

    def check(self):
        if (not all(isinstance(v, str) and HEX32.fullmatch(v) for v in (self.releaseId, self.purchaseId))
                or any(type(v) is not int for v in (self.validFrom, self.admissionEnds, self.readUntil))
                or self.validFrom <= 0
                or self.signerIndices != [0, 1] or any(type(i) is not int for i in self.signerIndices)):
            raise ValueError("Invalid private Testnet card read lease")
        if self.bankCoinIds is None and self.bankReceiptParentId is None:
            if self.admissionEnds - self.validFrom != 7200 or not self.admissionEnds < self.readUntil <= self.validFrom + 86400:
                raise ValueError("Invalid private Testnet card read window")
            return self
        from .vault_bank_policy import BANK_COVERAGE_SECONDS, BANK_RECOVERY_SECONDS, CHECKOUT_WINDOW_SECONDS
        if (not isinstance(self.bankCoinIds, list) or len(self.bankCoinIds) != 5
                or any(not isinstance(v,str) or not HEX32.fullmatch(v) or int(v,16)==0
                       for v in [*self.bankCoinIds,self.bankReceiptParentId])
                or sorted(set(self.bankCoinIds)) != self.bankCoinIds or self.bankReceiptParentId in self.bankCoinIds
                or not BANK_COVERAGE_SECONDS < self.admissionEnds - self.validFrom <= BANK_COVERAGE_SECONDS + CHECKOUT_WINDOW_SECONDS
                or self.readUntil != self.admissionEnds + BANK_RECOVERY_SECONDS):
            raise ValueError("Invalid private Testnet bank order read lease")
        return self


def _private_reader(primary):
    # The original validator passes its own already-initialized provider to the isolated release package.
    from solslot_api.generation_primary_reader import PrimaryReadClient as OriginalPrimaryReadClient
    return isinstance(primary,(PrimaryReadClient,OriginalPrimaryReadClient))

def installed_lease():
    for parent in SCOPE_FILE.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Unprotected private reader policy directory")
    with os.fdopen(os.open(SCOPE_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or not 0 < info.st_size <= 1024):
            raise ValueError("Unprotected private reader policy")
        return ReadLease(**json.loads(f.read(1025))).check()


def register(app, provider, slots, *, lease=None, clock=time.time):
    lease = installed_lease if lease is None else lease
    @app.post(ROUTE)
    async def card_coin_pending(request: Request):
        host = request.client.host if request.client else None
        if host not in ("10.77.0.10", "10.77.0.11"):
            raise HTTPException(403, "Named card reader not enrolled")
        try:
            policy = lease()
            if not isinstance(policy, ReadLease):
                raise ValueError
            policy.check()
            if host not in {f"10.77.0.{10+i}" for i in policy.signerIndices} or not policy.validFrom <= clock() < policy.readUntil:
                raise ValueError
        except (OSError, ValueError, TypeError, KeyError):
            raise HTTPException(403, "Card read lease unavailable") from None
        try:
            raw = bytearray()
            async with asyncio.timeout(10):
                async for chunk in request.stream():
                    if len(raw) + len(chunk) > 512:
                        raise ValueError
                    raw.extend(chunk)
            body = decode_request(bytes(raw))
            if (type(body) is not dict or set(body) != {"releaseId", "purchaseId", "coinId"}
                    or body["releaseId"] != policy.releaseId or body["purchaseId"] != policy.purchaseId
                    or not isinstance(body["coinId"], str) or not HEX32.fullmatch(body["coinId"])):
                raise ValueError
        except (TypeError, ValueError, TimeoutError):
            raise HTTPException(400, "Invalid named card read") from None
        try:
            async with asyncio.timeout(12), slots:
                network, state = await asyncio.gather(provider.get_network_info_primary(), provider.get_blockchain_state_primary())
                if network.get("network_name") != "testnet11" or state["blockchain_state"]["sync"]["synced"] is not True:
                    raise ValueError
                if policy.bankCoinIds is not None and body["coinId"] not in policy.bankCoinIds:
                    from chia_rs.sized_bytes import bytes32
                    from .generation_coin_evidence import read_confirmed_coin
                    record = await provider.get_coin_record_by_name_primary(body["coinId"])
                    child = read_confirmed_coin(record,bytes32.from_hexstr(body["coinId"])).coin
                    if child.amount != 2 or child.parent_coin_info != bytes32.from_hexstr(policy.bankReceiptParentId):
                        raise ValueError("Named coin is outside the protected bank order")
                # Read the native envelope before any adapter can normalize missing data into an empty list.
                pending = await native_coin_pending(provider.primary, body["coinId"])
            if lease().check() != policy or not policy.validFrom <= clock() < policy.readUntil:
                raise ValueError
            bank = ({"bankCoinIds":policy.bankCoinIds,"bankReceiptParentId":policy.bankReceiptParentId}
                    if policy.bankCoinIds is not None else {})
            return JSONResponse({"schema": BANK_SCHEMA if bank else SCHEMA, **body, **bank, "pending": pending,
                                 "readUntil": policy.readUntil}, headers={"Cache-Control": "no-store"})
        except Exception:
            raise HTTPException(503, "Primary card observation unavailable") from None


async def direct_card_coin_pending(primary, coin_id):
    if _private_reader(primary):
        raise ValueError("A direct primary is required for the protected sponsor")
    if isinstance(primary, CoinsetClient):
        return await native_coin_pending(primary, coin_id)
    rows = await primary.get_mempool_items_by_coin_name(coin_id)
    if type(rows) is not list:
        raise ValueError("Primary pending observation unavailable")
    return bool(rows)


async def private_observation(primary, order, coin_id):
    if not _private_reader(primary):
        raise ValueError("The order's enrolled private reader is required")
    request = {"releaseId": order.release_id, "purchaseId": order.purchase_id, "coinId": coin_id}
    response = await primary.card_pending_read(request)
    bank = bool(getattr(order,"bank_payment_configuration",None))
    extra = {"bankCoinIds","bankReceiptParentId"} if bank else set()
    if (type(response) is not dict or set(response) != {"schema", *request, "pending", "readUntil", *extra}
            or response["schema"] != (BANK_SCHEMA if bank else SCHEMA) or any(response[k] != v for k, v in request.items())
            or type(response["pending"]) is not bool or type(response["readUntil"]) is not int
            or response["readUntil"] <= max(order.expires_at, time.time())):
        raise ValueError("Invalid private card pending observation")
    if getattr(order,"payment_expires_at",None) is not None and response["readUntil"] != order.expires_at + V3_RECOVERY_GRACE_SECONDS:
        raise ValueError("Private read lease differs from original card recovery window")
    if bank:
        from .vault_bank_policy import BANK_RECOVERY_SECONDS
        ids = sorted([order.vault_coin_id, *order.original_coin_ids,*order.reserved_coin_ids])
        parent = response["bankReceiptParentId"]
        if (response["bankCoinIds"] != ids or len(set(ids))!=5 or parent in ids
                or not isinstance(parent,str) or not HEX32.fullmatch(parent) or int(parent,16)==0
                or response["readUntil"] != order.expires_at + BANK_RECOVERY_SECONDS):
            raise ValueError("Private bank reader differs from this order or its recovery window")
    return response


async def card_coin_pending(primary, order, coin_id):
    if not _private_reader(primary):
        return await direct_card_coin_pending(primary, coin_id)
    return (await private_observation(primary,order,coin_id))["pending"]
