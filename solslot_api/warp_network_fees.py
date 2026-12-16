"""Network fee policy for verified vault transfers. No signer or HTTP surface.

Inputs come from a verified route, owner session and chain readers. Never use a
client's gas estimate, transaction value or balance delta as a sponsor amount.
Token quantities use thousandths on Chia and millionths on the EVM side.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import re

from .vault_token_support import canonical

MAX_ACTIONS = 1_000
MAX_ACTION_MOJOS = 2_500_000_000
MAX_TOTAL_MOJOS = 2_500_000_000_000
WARP_BPS = 30
WARP_WEI = 10_000_000_000_000
WARP_MOJOS = 1_000_000_000
# Chain, token address and wrapped Chia asset. Symbols alone are ambiguous.
ROUTES = {
    (8453, "USDC"): (
        "833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        "fa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",
    ),
    (1, "USDC"): (
        "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        "bbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e",
    ),
    (1, "USDT"): (
        "dac17f958d2ee523a2206206994597c13d831ec7",
        "634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c",
    ),
}


def ensure(ok, message="Invalid vault transfer"):
    if not ok:
        raise ValueError(message)


def positive(value, limit=2**63 - 1):
    return type(value) is int and 0 < value <= limit


def hex_id(value, length=64):
    return (type(value) is str and len(value) == length
            and re.fullmatch("[0-9a-f]+", value) is not None and int(value, 16) != 0)


def fingerprint(value):
    return sha256(canonical(value).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Transfer:
    generation: str
    vault: str
    owner: str  # digest of the verified owner identity, never a session token
    source: str  # stable verified source event or input-set commitment
    direction: str
    chain_id: int
    token: str
    contract: str
    asset_id: str
    recipient: str
    units: int
    expires_at: int


@dataclass(frozen=True)
class NetworkQuote:
    sent_micro: int
    warp_fee_micro: int
    received_micro: int
    customer_toll_wei: int
    customer_toll_mojos: int
    customer_backing_mojos: int
    sponsor_network_mojos: int
    customer_pays_evm_gas: bool = True


def quote(tx: Transfer, *, network_mojos: int, toll: int, tip_bps: int) -> NetworkQuote:
    """Quote one exact route. A zero network fee consumes no sponsor budget."""
    ensure(all(hex_id(k) for k in (tx.generation, tx.vault, tx.owner, tx.source)))
    ensure(tx.direction in ("deposit", "withdraw") and type(tx.chain_id) is int)
    ensure(type(tx.token) is str and ROUTES.get((tx.chain_id, tx.token)) == (tx.contract, tx.asset_id))
    inbound = tx.direction == "deposit"
    ensure(hex_id(tx.recipient, 64 if inbound else 40))
    ensure(positive(tx.units, 2**53 - 1) and tx.units >= 2 and positive(tx.expires_at))
    ensure(type(tip_bps) is int and tip_bps == WARP_BPS, "Warp fee changed")
    ensure(type(toll) is int and toll == (WARP_WEI if inbound else WARP_MOJOS), "Warp toll changed")
    ensure(type(network_mojos) is int and 0 <= network_mojos <= MAX_ACTION_MOJOS,
           "Chia network fee outside campaign limits")
    sent = tx.units * 1_000
    # Warp rounds the deduction in units of the destination chain.
    tip = (max(1, tx.units * tip_bps // 10_000) * 1_000 if inbound
           else sent * tip_bps // 10_000)
    return NetworkQuote(sent, tip, sent - tip, toll if inbound else 0,
                        0 if inbound else toll, tx.units - tip // 1_000 if inbound else 0,
                        network_mojos)


def commitment(tx: Transfer, terms: NetworkQuote) -> str:
    expected = quote(tx, network_mojos=terms.sponsor_network_mojos,
                     toll=WARP_WEI if tx.direction == "deposit" else WARP_MOJOS,
                     tip_bps=WARP_BPS)
    ensure(canonical(asdict(terms)) == canonical(asdict(expected)), "Transfer terms changed")
    return fingerprint(["solslot/warp/chia-network/v1", asdict(tx), asdict(terms)])
