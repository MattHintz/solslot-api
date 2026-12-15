"""Private issuance host integration. No routes, publishing, signing or network calls.

The authenticated host provides immutable independent approval pins and a read-only
snapshot of its latest anonymous HTTPS observation. The callback runs in the short
seat transaction and must not do I/O. Neither input comes from the browser.
"""
from dataclasses import dataclass, replace
from hashlib import sha256
from typing import Callable

from solslot_api.generation_chain_evidence import public_bill
from . import mint_preflight as p
from .dual_media import CheckedReader
from .edition_check import Acceptance
from .operator import IssuanceOperator
from .voter_packet import PublicObservation, packet_path, verify_packet, _decode
from . import issuer_review as ir


@dataclass(frozen=True, repr=False)
class Delivery:
    url: str
    status: int
    mime: str
    redirected: bool
    body: bytes
    checked_at: int
    expires_at: int
    anonymous: bool


@dataclass(frozen=True, repr=False)
class PacketPermit:
    """Extra condition on the original permit, never independent authority."""
    pins: Acceptance
    packet_sha256: str
    observed: Callable[[], Delivery]
    supplement: Callable[[], PublicObservation]
    clock: Callable[[], float]
    permitted: Callable[[str, str, str], bool]

    def check(self, source: str, bill: str) -> Delivery:
        pins = self.pins
        p.require(type(pins) is Acceptance and pins.source_sha256 == source and pins.bill_hash == bill,
                  "Different publication source or bill")
        p.digest(source)
        p.digest(bill)
        p.digest(self.packet_sha256)
        item = self.observed()
        approval = self.supplement()
        now = int(self.clock())
        p.require(type(approval) is PublicObservation, "Public clearance missing")
        approval.validate(pins, now)
        p.require(type(item) is Delivery and type(item.status) is int and item.status == 200
                  and type(item.mime) is str and item.mime.split(';')[0].strip().lower() == 'application/json'
                  and item.redirected is False and item.anonymous is True
                  and item.url == 'https://solslot.com' + packet_path(pins.edition_hash)
                  and type(item.checked_at) is type(item.expires_at) is int
                  and item.checked_at <= now < item.expires_at <= item.checked_at + 30
                  and type(item.body) is bytes and 0 < len(item.body) <= 65536
                  and p.h(sha256(item.body).digest()) == self.packet_sha256,
                  "Public edition is unavailable or changed")

        return item

    def __call__(self, source: str, bill: str, key: str) -> bool:
        p.digest(key)
        self.check(source, bill)
        p.require(self.permitted(source, bill, key) is True, "Publication not authorized")
        self.check(source, bill)
        return True


def bind(operator: IssuanceOperator, book, permitted, packet_sha256: str, observed):
    """Bind a separately approved package digest and delivery observer to both seats.

    Existing controls recheck the chain and edition. The packet is checked in full
    here against the independent pins, then by digest at each transaction boundary.
    Construction requires a current public read. No database creation or writes.
    """
    from solslot_api.sunnymeade_seats import Book, Publication

    p.require(type(operator) is IssuanceOperator and type(operator.read_edition) is CheckedReader
              and type(book) is Book and callable(permitted) and callable(observed),
              "Missing independent source, delivery observer or release authority")
    reader = operator.read_edition
    pins = reader.accepted
    p.require(type(pins) is Acceptance and book.source == pins.source_sha256,
              "Different seat book")
    gate = PacketPermit(pins, packet_sha256, observed, reader.read_supplement, operator.host.clock, permitted)
    item = gate.check(book.source, pins.bill_hash)
    try:
        edition = _decode(ir._read(item.body)["edition"])
        bill = public_bill(edition.bill())
        p.require(bill["billHash"] == pins.bill_hash and
                  verify_packet(item.body, bill) == packet_path(pins.edition_hash)
                  and p.h(edition.metadata_root) == pins.root, "Packet does not match the approved edition")
    except (KeyError, IndexError, TypeError, ValueError, OverflowError):
        raise p.InvalidReview("Inconsistent voter packet") from None
    gate.check(book.source, pins.bill_hash)
    return Publication(operator, book, gate)


def start_publication(service, anchor, provider):
    """Validate a host-supplied binding before exposing either administrator seat.

    A caller cannot enable publication with an unverified callback. Rebuild the
    permit from the independent source, enforce the live desk dependencies and
    require an existing protected receipt book. This function never opens a vote.
    """
    from solslot_api.sunnymeade_seats import Publication
    from .operator import OperatorHost

    p.require(type(service) is Publication and type(service.permitted) is PacketPermit,
              "Verified voter delivery required")
    operator, gate = service.operator, service.permitted
    p.require(type(operator) is IssuanceOperator and type(operator.host) is OperatorHost
              and anchor is not None and operator.host.anchor is anchor
              and provider is not None and operator.host.provider is provider
              and gate.clock is operator.host.clock and callable(gate.clock),
              "Different publication host")
    reader = operator.read_edition
    p.require(type(reader) is CheckedReader and callable(reader.original)
              and reader.accepted is gate.pins and reader.read_supplement is gate.supplement,
              "Different publication reader")
    def original():
        return checked_edition(operator)

    anchored = replace(operator, read_edition=replace(reader, original=original))
    verified = bind(anchored, service.book, gate.permitted, gate.packet_sha256, gate.observed)
    verified.book.status()
    # Check the trusted operator's actual data path, including the sealed XCH
    # receipt, even when the browser packet alone is internally consistent.
    anchored._edition()
    return verified


def checked_edition(operator):
    """Bind every live seat review to the price identities enrolled at launch."""
    from solslot_puzzles.payment_artifacts_v2 import oracle_operator_set_root
    from solslot_puzzles.generation_mint import GenerationMint
    from .operator_auth import Edition

    host = operator.host
    item = operator.read_edition.original()
    p.require(type(item) is Edition, "Missing host edition")
    mint, = (part for part in host.anchor.economic_components if isinstance(part, GenerationMint))
    fields = tuple(mint.primary_batch_bindings.as_iter())
    p.require(mint.inventory_version == 6 and len(fields) == 8
              and p.h(mint.generation) == p.GENERATION, "Unexpected issuer")
    enrolled = tuple(key.as_atom() for key in fields[7].as_iter())
    configured = tuple(bytes.fromhex(k.removeprefix("0x"))
                       for k in item.settings.payment_oracle_operator_pubkeys)
    p.require(configured == enrolled and len(set(enrolled)) == 3
              and p.h(oracle_operator_set_root(enrolled)) ==
              "0x9ce27000a6fb6027cc983e13cee251ce797ecec61dae875d68ddf632e92992c2",
              "Different XCH price operators")
    # The general verifier must use the same frozen configuration as this
    # enrollment check even if the surrounding host refreshes its settings.
    from types import SimpleNamespace
    settings = SimpleNamespace(network=item.settings.network,
                               deployment_generation_id=item.settings.deployment_generation_id,
                               payment_oracle_operator_pubkeys=tuple(p.h(key) for key in configured))
    return replace(item, settings=settings)
