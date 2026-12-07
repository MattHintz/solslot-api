"""Native founder identities and CHIP-0002 sign-in messages. No transaction signing."""
from __future__ import annotations
from dataclasses import dataclass
import json
import re
from chia.types.blockchain_format.program import Program
from chia_rs import AugSchemeMPL, G1Element, G2Element

PREFIX = "chia_bls:"
KEY = re.compile(r"0x[0-9a-f]{96}\Z")
SIG = re.compile(r"0x[0-9a-fA-F]{192}\Z")
NONZERO_COMMITMENT = re.compile(r"0x[0-9a-f]{64}\Z")


def is_native(wallet):
    return isinstance(wallet,str) and wallet.startswith(PREFIX)


def native_key(wallet):
    if not is_native(wallet) or not KEY.fullmatch(wallet[len(PREFIX):]):
        raise ValueError("Expected the complete lowercase Chia founder public key")
    raw = bytes.fromhex(wallet[len(PREFIX)+2:])
    pk = G1Element.from_bytes(raw)
    if pk == G1Element() or bytes(pk) != raw:
        raise ValueError("Invalid Chia founder public key")
    return pk


def normalize(wallet, network):
    from .evm_auth import normalize_evm_address
    if is_native(wallet) and network == "mainnet":
        native_key(wallet)
        return wallet
    return normalize_evm_address(wallet,"wallet").lower()


def checked_digest(value):
    if not isinstance(value,str) or not NONZERO_COMMITMENT.fullmatch(value) or not int(value[2:],16):
        raise ValueError("Expected a nonzero protocol commitment")
    return value


def message(purpose, *, wallet, generation, slot, commitment, fields):
    native_key(wallet)
    if purpose not in ("enroll","founder-sign-in","admin-sign-in","receive-founding-sgt","authorize-mainnet-genesis"):
        raise ValueError("Unknown founder message purpose")
    if type(slot) is not int or slot not in (1,2,3):
        raise ValueError("Invalid founder slot")
    body={"protocol":"Solslot","schema":1,"purpose":purpose,"origin":"https://solslot.com","network":"mainnet",
          "slot":slot,"generation":checked_digest(generation),"commitment":checked_digest(commitment),"signer":wallet,"details":fields}
    content="Solslot administrator | Chia mainnet | "+purpose+"\n"+json.dumps(body,sort_keys=True,separators=(",",":"),ensure_ascii=True)
    return {"signerType":"chia_bls","wallet":wallet,"message":content,"messageHex":"0x"+content.encode().hex(),"typedData":None}


def response_fields(review):
    return review if review.get("signerType") == "chia_bls" else {"typedData":review}


@dataclass(frozen=True)
class NativeSigner:
    address: str
    compressed_pubkey_hex: str


def verified(review,signature):
    if review.get("signerType") != "chia_bls":
        from .evm_auth import recover_evm_signer
        return recover_evm_signer(review,signature)
    wallet=review["wallet"]
    pk=native_key(wallet)
    if not isinstance(signature,str) or not SIG.fullmatch(signature):
        raise ValueError("Malformed Chia administrator signature")
    raw=review["message"].encode()
    if review["messageHex"] != "0x"+raw.hex():
        raise ValueError("Chia administrator message mismatch")
    sig=G2Element.from_bytes(bytes.fromhex(signature[2:]))
    digest=bytes(Program.to(("Chia Signed Message",raw)).get_tree_hash())
    if sig == G2Element() or not AugSchemeMPL.verify(pk,digest,sig):
        raise ValueError("Signature does not match the selected Chia administrator")
    return NativeSigner(wallet,"0x"+bytes(pk).hex())


async def check_primary_network(provider, network):
    info = await provider.get_network_info_primary()
    if network not in ("mainnet", "testnet11") or info.get("network_name") != network:
        raise ValueError("The node is on a different Chia network")
    if network == "mainnet":
        from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE
        sync=(await provider.get_blockchain_state_primary()).get("blockchain_state",{}).get("sync",{})
        if sync.get("synced") is not True or sync.get("sync_mode") is not False:
            raise ValueError("The mainnet primary node is not synced")
        challenge = info.get("genesis_challenge")
        if (info.get("network_prefix") != "xch" or not isinstance(challenge, str)
                or challenge.removeprefix("0x").lower() != MAINNET_GENESIS_CHALLENGE.hex()):
            raise ValueError("The node did not prove Chia mainnet genesis")
