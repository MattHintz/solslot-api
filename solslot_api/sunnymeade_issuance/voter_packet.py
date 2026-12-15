"""Private generation of an immutable, read-only Sunnymeade public voter packet."""

import json
import re
from dataclasses import dataclass, replace

from chia_rs.sized_bytes import bytes32
from .dual_media import CheckedReader
from solslot_api.generation_chain_evidence import public_bill
from solslot_api.property_metadata import PropertyDossierV1
from solslot_api.sunnymeade_issuance import (
    dossier,
    edition_check,
    finalize,
    operator_auth,
    workflow,
)
from solslot_api.sunnymeade_issuance import issuer_review as ir
from solslot_api.sunnymeade_issuance import mint_preflight as preflight
from solslot_api.sunnymeade_issuance.mint_preflight import (
    COLLECTION,
    GENERATION,
    h,
    require,
)
from solslot_api.sunnymeade_issuance.operator import IssuanceOperator, _guard
from solslot_puzzles.generation_mint import MainnetMintEdition, MintRow
from solslot_puzzles.holdings import quorum
from solslot_puzzles.property_metadata import canonicalize_json
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute

SCHEMA = "solslot.sunnymeade.voter.v1"


def _atom(value):
    if type(value) is int:
        return str(value)
    if type(value) is bytes32:
        return h(value)
    if type(value) is list:
        return [_atom(v) for v in value]
    require(type(value) is bytes and value in (b"MAINNET", b"US-TN"), "Invalid edition atom")
    return value.decode("ascii")


def _encode(edition, metadata, bill):
    require(type(edition) is MainnetMintEdition and type(metadata) is bytes, "Invalid voter source")
    require(canonicalize_json(public_bill(edition.bill())) == canonicalize_json(bill), "Unexpected public bill")
    doc = PropertyDossierV1.model_validate_json(metadata)
    cm = doc.commitment()
    require(
        metadata == cm.canonical_json and cm.metadata_root == edition.metadata_root,
        "Metadata commitment mismatch",
    )
    program = _atom(edition.program())
    require(
        len(program) == 12
        and program[:3] == ["MAINNET", GENERATION, COLLECTION]
        and program[7:10] == ["100", "1", "US-TN"]
        and len(program[10]) == 100,
        "Unexpected edition",
    )
    return canonicalize_json(dict(schema=SCHEMA, edition=program, dossier=json.loads(metadata)))


def packet_path(edition_hash: str) -> str:
    from solslot_api.sunnymeade_issuance.mint_preflight import digest

    require(type(edition_hash) is str and h(digest(edition_hash)) == edition_hash, "Invalid edition hash")
    return "/assets/governance/sunnymeade/" + edition_hash + ".json"


def _valid_public(doc):
    # The sealed public model must be exact. No draft, asset bytes, observation
    # receipts, internal review, arbitrary extension fields or injected links.
    from urllib.parse import urlsplit

    dossier.document_pins(doc)
    from .voter_profile import reviewer_profile
    reviewer_profile(doc)
    require(len(doc.media) == 2 and [a.role for a in doc.media] == ["hero", "site"], "Missing images")
    for a in [*doc.documents, *doc.media]:
        link = a.uris[0]
        u = urlsplit(link)
        require(
            u.scheme == "https"
            and u.netloc in ("solslot.com", "www.solslot.com")
            and u.path.startswith("/")
            and not re.search(r"[%\\\s?#]|\.\.", link)
            and a.uris == [link, "ipfs://" + a.cid]
            and re.fullmatch("b[a-z2-7]{40,120}", a.cid),
            "Invalid media location",
        )
    for source in doc.data_sources:
        if source.url:
            u = urlsplit(source.url)
            require(
                u.scheme == "https"
                and u.hostname
                and u.username is None
                and u.password is None
                and not u.query
                and not u.fragment,
                "Invalid source URL",
            )
    require(
        not re.search(rb"<\s*(?:[A-Za-z/!?])", doc.commitment().canonical_json), "HTML is not voter metadata"
    )


def _decode(value):
    require(
        type(value) is list
        and len(value) == 12
        and value[:3] == ["MAINNET", GENERATION, COLLECTION]
        and value[7:10] == ["100", "1", "US-TN"]
        and type(value[10]) is list
        and len(value[10]) == 100
        and value[11] == [COLLECTION, *map(str, ir.MARK[1:])],
        "Wrong Sunnymeade edition",
    )
    rows = []
    for row in value[10]:
        require(type(row) is list and len(row) == 4 and row[1:3] == ["10000", "75000"], "Wrong row")
        rows.append(MintRow(preflight.digest(row[0]), 10000, 75000, preflight.amount(row[3])))
    require(len(set(value[3:7])) == 4, "Commitment reuse")
    return MainnetMintEdition(
        *[preflight.digest(v) for v in value[1:7]],
        100,
        1,
        b"US-TN",
        tuple(rows),
        CollectionStatute(preflight.digest(COLLECTION), *ir.MARK[1:]),
    )


def verify_packet(blob: bytes, expected_bill: dict) -> str:
    """Offline consistency only. Caller supplies an independently resolved public bill.
    Never establishes whether that bill was approved or is currently open.
    """
    try:
        require(type(blob) is bytes and 0 < len(blob) <= 65536, "Invalid voter packet size")
        data = ir._read(blob)
        require(
            set(data) == {"schema", "edition", "dossier"}
            and data["schema"] == SCHEMA
            and type(data["dossier"]) is dict
            and type(expected_bill) is dict,
            "Wrong voter packet",
        )
        edition = _decode(data["edition"])
        metadata = canonicalize_json(data["dossier"])
        require(_encode(edition, metadata, expected_bill) == blob, "Noncanonical voter packet")
        doc = PropertyDossierV1.model_validate_json(metadata)
        _valid_public(doc)
        require(
            doc.collection_id == "1212-sunnymeade"
            and len(doc.deed_allocation) == 100
            and doc.offering.target_raise_minor == "7500000"
            and doc.offering.minimum_investment_minor == "75000"
            and doc.offering.par_value_mojos == str(sum(item.sealed_par_mojos for item in edition.rows))
            and doc.offering.jurisdiction == "US-TN"
            and doc.offering.asset_class == "RWA-RE-RES"
            and doc.offering.royalty_bps == "100"
            and doc.offering.royalty_puzhash == edition_check.TREASURY,
            "Wrong public offer",
        )
        valuation = doc.sols_swap_valuation
        require(
            [
                valuation.nav_micro_usd,
                valuation.allocation_ceiling_micro_usd,
                str(valuation.nav_version),
                str(valuation.valid_after),
                str(valuation.valid_until),
            ]
            == data["edition"][11][1:6],
            "Wrong public valuation",
        )
        for i, (row, deed) in enumerate(zip(edition.rows, doc.deed_allocation, strict=True)):
            require(
                deed.deed_id == "deed." + str(i)
                and deed.share_ppm == row.share_ppm
                and deed.par_value_mojos == str(row.sealed_par_mojos)
                and deed.proposal_id is None
                and deed.deed_launcher_id is None,
                "Wrong public allocation",
            )
        return packet_path(h(edition.commitment))
    except Exception:
        raise preflight.InvalidReview("Voter packet failed verification") from None


@dataclass(frozen=True, repr=False)
class PublicObservation:
    """Trusted host-only, fresh observation of both media files and four documents.

    The four PDF observations and the sealed public bytes come from the matching
    Edition. The host attests permission to disclose that exact canonical root.
    This iterator preserves the existing three-item CheckedReader interface.
    """

    draft: bytes
    eligible_sgt: int
    covers: tuple
    metadata_root: str
    pdf_receipts_sha256: str
    checked_at: int
    valid_until: int
    public_release_approved: bool

    def __iter__(self):
        return iter((self.draft, self.eligible_sgt, self.covers))

    def validate(self, pins, now):
        require(
            type(self.checked_at) is int
            and type(self.valid_until) is int
            and type(now) is int
            and self.checked_at <= now < self.valid_until <= self.checked_at + 30
            and self.public_release_approved is True
            and self.metadata_root == pins.root
            and self.pdf_receipts_sha256 == pins.receipts_sha256
            and type(self.eligible_sgt) is int
            and self.eligible_sgt > 0,
            "Public dossier observation unavailable",
        )


def _material(operator):
    reader = operator.read_edition
    require(
        type(operator) is IssuanceOperator and type(reader) is CheckedReader,
        "Independent two-media reader required",
    )
    observed = reader.read_supplement()
    require(type(observed) is PublicObservation, "Fresh host observation required")
    host = operator.host
    observed.validate(reader.accepted, int(host.clock()))
    candidate = replace(reader, read_supplement=lambda: observed)()
    raw, current = candidate.verify(host.anchor, host.provider, host.clock)
    observed.validate(candidate.pins, int(host.clock()))
    metadata = candidate.bound.metadata
    require(
        h(current.seal.edition.pricing_round) not in edition_check.SIMULATION
        and b"/synthetic/" not in metadata
        and b"example.invalid" not in metadata,
        "Simulation inputs refused",
    )
    return raw, current, metadata, observed


def _active(chain, head, now, host, intent, proposal_id, eligible):
    ir._authority(head, now)
    g = head.governance
    vote = g.active
    bill = host.seal.edition.bill()
    finalize._vote(vote, bill, preflight.digest(proposal_id))
    require(
        intent.proposal == vote.proposal_id
        and intent.source_sha256 == host.seal.source_sha256
        and intent.edition == host.seal.edition.commitment
        and intent.bill == bill.get_tree_hash()
        and intent.holdings_root == vote.snapshot.hash
        and intent.ledger_sequence == vote.ledger_sequence
        and intent.mint_coin == chain.economic_components[head.mint.component_id].current.coin.name()
        and g.nonce == 2
        and intent.proposal not in g.closed.keys
        and g.action_key(intent.proposal, bill) not in g.approved.keys
        and type(vote.opened_at) is int
        and 0 < vote.opened_at <= now < vote.voting_closes_at < ir.MARK[5]
        and vote.voting_closes_at == vote.opened_at + finalize.DURATION
        and vote.snapshot.eligible == eligible
        and vote.required_votes == quorum(eligible),
        "Ballot changed",
    )
    (opening,) = [
        v
        for v in chain.governance.transitions
        if v.action == "OPEN" and v.after.active.proposal_id == intent.proposal
    ]
    require(
        h(opening.before.inner().get_tree_hash()) == ir.GOV
        and opening.successor.parent_coin_info == intent.governance_coin
        and opening.publication_issued_at == intent.issued_at
        and opening.publication_expires_at == intent.issued_at + 86400
        and intent.issued_at <= vote.opened_at < opening.publication_expires_at
        and opening.before.proposal_commitment(bill, vote.snapshot, finalize.DURATION) == intent.proposal,
        "Confirmed opening differs from the retained review",
    )


@_guard
async def _prepare(operator, expected_bill, proposal_id):
    # Pin the call arguments before the first asynchronous boundary. No calls
    # to the seat journal, action construction, transport writes or signing.
    wanted = canonicalize_json(expected_bill)
    raw, host, metadata, first = _material(operator)
    edition = host.seal.edition
    require(canonicalize_json(public_bill(edition.bill())) == wanted, "Different reviewed bill")
    active = proposal_id is not None
    opening = None
    node = host.provider.primary
    if active:
        opening = operator.read_progress()
        require(
            type(opening) is operator_auth.Opening
            and type(opening.intent) is workflow.Intent
            and h(opening.intent.proposal) == proposal_id,
            "Retained opening required",
        )
        await operator_auth.confirmed_opening(host, opening)

    def guard(chain, head, now):
        first.validate(operator.read_edition.accepted, now)
        if active:
            _active(chain, head, now, host, opening.intent, proposal_id, first.eligible_sgt)
        else:
            ir._current(head, now)
            require(chain.holdings.state[0].root.eligible == first.eligible_sgt, "Eligible supply changed")

    review, chain, head = await workflow._observe(raw, host, guard)
    require(
        canonicalize_json(review["bill"]) == wanted and review["sourceSha256"] == h(host.seal.source_sha256),
        "Fresh review does not match requested ballot",
    )
    point = await finalize._point(host.provider, node, int(host.clock()))
    require(point[0] >= head.height, "Primary height regressed")
    if active:
        vote = head.governance.active
        require(
            vote.opened_at <= point[3] < vote.voting_closes_at and operator.read_progress() == opening,
            "Voting window or opening changed",
        )
    raw2, current, metadata2, last = _material(operator)
    require(
        raw == raw2
        and metadata == metadata2
        and current.seal == host.seal
        and first.eligible_sgt == last.eligible_sgt,
        "Source drift during voter comparison",
    )
    packet = _encode(edition, metadata, review["bill"])
    verify_packet(packet, review["bill"])
    parents = tuple(row.launcher_parent for row in edition.rows)
    require(
        await workflow.observer._funding(host.provider, parents) == head.funding,
        "Funding changed during publication checks",
    )
    await finalize._recheck(chain, host.provider, node, host.clock, head.checked_at, point)
    await workflow._final_checks(host, node, head)
    now = int(host.clock())
    guard(chain, head, now)
    last.validate(operator.read_edition.accepted, now)
    require(
        canonicalize_json(expected_bill) == wanted and (not active or operator.read_progress() == opening),
        "Review or opening changed",
    )
    return packet


async def review_candidate(operator: IssuanceOperator, expected_bill: dict) -> bytes:
    """A pre-opening comparison only. Cannot assert an open proposal."""
    return await _prepare(operator, expected_bill, None)


async def active_packet(operator: IssuanceOperator, expected_bill: dict, proposal_id: str) -> bytes:
    """Require a confirmed, anchored and still-open exact issuance ballot."""
    preflight.digest(proposal_id)
    return await _prepare(operator, expected_bill, proposal_id)
