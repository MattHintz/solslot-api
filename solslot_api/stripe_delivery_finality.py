"""Canonical Chia evidence for a paid Stripe delivery."""
from dataclasses import asdict, dataclass
import re

from chia_rs import Coin


@dataclass(frozen=True)
class DeliveryFinality:
    network: str
    height: int
    header_hash: str
    peak_height: int
    peak_hash: str
    required_confirmations: int

    def __post_init__(self):
        if (self.network not in {"testnet11", "mainnet"}
                or type(self.height) is not int or type(self.peak_height) is not int
                or not 0 < self.height <= self.peak_height
                or type(self.required_confirmations) is not int or self.required_confirmations < 3
                or any(not isinstance(v, str) or not re.fullmatch(r"0x[0-9a-f]{64}", v)
                       for v in (self.header_hash, self.peak_hash))
                or (self.height == self.peak_height and self.header_hash != self.peak_hash)):
            raise ValueError("Invalid Chia delivery finality evidence")

    @property
    def mature(self):
        return self.peak_height - self.height + 1 >= self.required_confirmations

    def document(self):
        return asdict(self)


def required_confirmations(settings):
    if settings.network == "testnet11":
        depth = settings.stripe_testnet_delivery_confirmations
    elif settings.network == "mainnet":
        depth = settings.stripe_mainnet_delivery_confirmations
    else:
        depth = None
    if type(depth) is not int or depth < 3:
        raise ValueError("Stripe delivery confirmation depth is unavailable for this network")
    return depth


async def canonical_header(node, height):
    response = await node.get_block_record_by_height(height)
    header = response["block_record"]
    if response.get("success") is not True or type(header.get("height")) is not int or header["height"] != height:
        raise ValueError("Canonical Chia delivery block is unavailable")
    header_hash = "0x" + header["header_hash"].removeprefix("0x").lower()
    if not re.fullmatch(r"0x[0-9a-f]{64}", header_hash):
        raise ValueError("Invalid canonical Chia block hash")
    return header_hash


async def block_for_delivery(node, height, peak, network, depth, output_ids, input_ids):
    """The local full node resolves the canonical height and the exact block's coin changes."""
    header_hash = await canonical_header(node, height)
    proof = DeliveryFinality(network, height, header_hash, peak[0], peak[1], depth)
    changes = await node.get_additions_and_removals(header_hash)
    if changes.get("success") is not True:
        raise ValueError("Canonical Chia delivery coin changes are unavailable")
    for field, required, index in (("additions", output_ids, "confirmed_block_index"),
                                   ("removals", input_ids, "spent_block_index")):
        rows = changes[field]
        if not isinstance(rows, list):
            raise ValueError("Incomplete Chia block coin changes")
        present = {"0x" + Coin.from_json_dict(row["coin"]).name().hex() for row in rows
                   if type(row.get(index)) is int and row[index] == height}
        if not required or not set(required).issubset(present):
            raise ValueError("Canonical block is missing an expected delivery coin")
    return proof
