"""Offline comparison of an unsigned Sunnymeade Admin worksheet.

Only the worksheet is browser input. The host independently authenticates
acceptance, publication observations, exclusions, the seal time and ordered
funding parents. A match proves consistency only, never authority to issue,
coin availability, publication liveness or adoption of the valuation.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from urllib.parse import urlsplit

from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_mint import MainnetMintEdition, MintRow
from solslot_puzzles.property_metadata import MAX_CANONICAL_METADATA_BYTES, commit_metadata
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute

from ..collection_display_units import allocate_par_mojos, usd_minor_to_asset_units
from ..config import Settings
from ..payment_quotes import PaymentQuoteError, parse_authorized_oracle_round
from ..property_metadata import PropertyDossierV1
from ..sunnymeade_value import COUNT, DEED_MINOR, SHARE
from .issuer_review import MARK
from .mint_preflight import BILL, COLLECTION, GENERATION, InvalidReview, digest, h, require

ISSUER = "0x12637c965c50e9f2d668087c84e955d30af373e48171366d04f629eb8ef4d51e"
TREASURY = "0x4e2d44046837387d48c2b1b1883e4f928605ddc06eb4989722da4c7330a89a1b"
DOCS = ("sunnymeade-payment-guide", "sunnymeade-holder-terms",
        "sunnymeade-dac", "sunnymeade-certificate")
LABEL = "Sunnymeade holder terms · "
UNACCEPTED = re.compile(
    r"(?:^|[^a-z0-9])(?:draft|test(?:net[0-9]*)?|rehearsal|simulation|review[-_ ]only)(?:$|[^a-z0-9])", re.I
)
SIMULATION = frozenset(
    h(sha256(("R1 SIMULATION ONLY/" + key).encode()).digest())
    for key in ("metadataRoot", "previewHash", "propertyId", "pricingRound",
                "approvedTermsDigest", *map(str, range(1, COUNT + 1)))
)


@dataclass(frozen=True, repr=False)
class Acceptance:
    source_sha256: str
    edition_hash: str
    bill_hash: str
    root: str
    preview: str
    property_id: str
    price_round: str
    xch_price_minor: str
    issuer_name: str
    terms_version: str
    terms_digest: str
    descriptor_digests: tuple[str, ...]
    receipts_sha256: str


@dataclass(frozen=True, repr=False)
class Observation:
    receipt: dict
    accepted: bytes
    https: bytes
    ipfs: bytes


@dataclass(frozen=True)
class Comparison:
    source_sha256: str
    edition_hash: str
    bill_hash: str
    total_par_mojos: int


def _json(value, *, sort=True):
    return json.dumps(value, sort_keys=sort, separators=(",", ":"), allow_nan=False).encode()


def _publication(doc, observations, pins, excluded):
    require(type(observations) is tuple and len(observations) == len(DOCS)
            and tuple(d.asset_id for d in doc.documents) == DOCS
            and len({d.sha256 for d in doc.documents}) == len(DOCS)
            and len({d.cid for d in doc.documents}) == len(DOCS)
            and len({d.uris[0] for d in doc.documents}) == len(DOCS),
            "four distinct public documents required")
    receipts = []
    for d, obs, expected in zip(doc.documents, observations, pins.descriptor_digests, strict=True):
        descriptor = commit_metadata(d.model_dump(mode="json", by_alias=True))
        url = urlsplit(d.uris[0])
        require(type(obs) is Observation and h(descriptor.metadata_root) == expected
                and not any(UNACCEPTED.search(v) for v in (d.title, d.category, url.path))
                and url.scheme == "https" and url.netloc in ("solslot.com", "www.solslot.com")
                and url.path.startswith("/") and not re.search(r"[%\\\s?#]|\.\.", d.uris[0])
                and d.mime_type == "application/pdf" and 0 < d.byte_size <= 50 * 1024**2
                and re.fullmatch(r"b[a-z2-7]{40,120}", d.cid)
                and d.uris == [d.uris[0], "ipfs://" + d.cid]
                and digest("0x" + d.sha256) and "0x" + d.sha256 not in excluded,
                "document descriptor mismatch")
        receipt = dict(assetId=d.asset_id, kind="DOCUMENT", visibility="PUBLIC", state="PINNED",
                       malwareStatus="CLEAN", availabilityStatus="HEALTHY", actualMimeType=d.mime_type,
                       verifiedHttpsUrl=d.uris[0], ipfsCid=d.cid, actualSha256=d.sha256,
                       actualByteSize=d.byte_size, title=d.title, category=d.category)
        require(type(obs.receipt) is dict and _json(obs.receipt) == _json(receipt)
                and all(type(b) is bytes and len(b) == d.byte_size for b in (obs.accepted, obs.https, obs.ipfs))
                and obs.accepted == obs.https == obs.ipfs and obs.accepted.startswith(b"%PDF-")
                and sha256(obs.accepted).hexdigest() == d.sha256, "publication observation mismatch")
        receipts.append(receipt)
    require(h(sha256(_json(receipts)).digest()) == pins.receipts_sha256, "receipt set mismatch")


def _metadata(metadata, pins):
    require(type(metadata) is bytes and 0 < len(metadata) <= MAX_CANONICAL_METADATA_BYTES,
            "canonical metadata required")
    doc = PropertyDossierV1.model_validate(json.loads(metadata.decode()))
    commit = doc.commitment()
    address, offering, valuation = doc.property.address, doc.offering, doc.sols_swap_valuation
    require(commit.canonical_json == metadata and h(commit.metadata_root) == pins.root
            and not UNACCEPTED.search(doc.title)
            and doc.collection_id == "1212-sunnymeade" and len(doc.deed_allocation) == COUNT
            and doc.legal.issuer_legal_name == pins.issuer_name and pins.issuer_name.strip()
            and address.line1.rstrip(".").casefold() in ("1212 sunnymeade dr", "1212 sunnymeade drive")
            and address.city.casefold() == "nashville"
            and (address.region, address.postal_code, address.country) == ("TN", "37216", "US"),
            "accepted dossier mismatch")
    require(valuation and [int(valuation.nav_micro_usd), int(valuation.allocation_ceiling_micro_usd),
                           valuation.nav_version, valuation.valid_after, valuation.valid_until] == MARK[1:6]
            and (offering.currency, offering.target_raise_minor, offering.jurisdiction, offering.asset_class,
                 offering.royalty_bps, offering.royalty_puzhash)
            == ("USD", str(COUNT * DEED_MINOR), "US-TN", "RWA-RE-RES", "100", TREASURY),
            "valuation or offering mismatch")
    version = pins.terms_version
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", version)
            and not re.search(r"test|draft|review|rehearsal|simulation", version, re.I)
            and [s for s in doc.disclosures if s.strip().casefold().startswith("sunnymeade holder terms")]
            == [f"{LABEL}{version} · SHA-256 {pins.terms_digest}"], "terms disclosure mismatch")
    return doc


def compare_edition(worksheet: bytes, *, metadata: bytes, pins: Acceptance,
                    observations: tuple[Observation, ...], excluded: frozenset[str],
                    parents: tuple[str, ...], settings: Settings, price_evidence: dict,
                    sealed_at: int) -> Comparison:
    """Require independent host inputs. All digest pins are lowercase 0x-prefixed."""
    try:
        require(type(worksheet) is bytes and 0 < len(worksheet) <= 48_000, "raw worksheet required")
        source = json.loads(worksheet.decode("ascii"))
        # Every allowed token is ASCII with no spaces. Reject duplicate fields and lossy numbers.
        require(type(source) is dict and re.sub(rb"[ \t\r\n]+", b"", worksheet) == _json(source, sort=False),
                "ambiguous worksheet")
        require(type(pins) is Acceptance and type(pins.descriptor_digests) is tuple
                and len(pins.descriptor_digests) == 4 and type(excluded) is frozenset
                and excluded and all(digest(v) for v in excluded), "independent review required")
        require(type(parents) is tuple and len(parents) == len(set(parents)) == COUNT,
                "100 distinct parents required")
        excluded = excluded | SIMULATION
        fields = (pins.root, pins.preview, pins.property_id, pins.price_round, pins.terms_digest)
        hashes = (*fields, *parents, *pins.descriptor_digests, pins.source_sha256,
                  pins.receipts_sha256, pins.edition_hash, pins.bill_hash)
        require(len(set(fields)) == 5 and all(digest(v) and v not in excluded for v in hashes),
                "reserved or invalid commitment")
        doc = _metadata(metadata, pins)
        _publication(doc, observations, pins, excluded)
        price = parse_authorized_oracle_round(settings, price_evidence).round
        require(settings.network == price.network == "mainnet" and settings.deployment_generation_id == GENERATION
                and price.asset_id == bytes32.zeros and price.asset_decimals == 12 and type(sealed_at) is int
                and h(price.round_hash) == pins.price_round
                and str(price.price_usd_minor_per_asset) == pins.xch_price_minor, "sealed XCH round mismatch")
        price.assert_live(sealed_at)
        total = usd_minor_to_asset_units(COUNT * DEED_MINOR, asset_decimals=12,
                                         price_usd_minor_per_asset=price.price_usd_minor_per_asset)
        require(doc.offering.par_value_mojos == str(total), "collection par mismatch")
        par = allocate_par_mojos(total, {f"deed.{i}": SHARE for i in range(COUNT)})
        funding, rows = [], []
        for i, (parent, deed) in enumerate(zip(parents, doc.deed_allocation, strict=True)):
            amount = par[f"deed.{i}"]
            require(deed.share_ppm == SHARE and deed.par_value_mojos == str(amount)
                    and deed.proposal_id is None and deed.deed_launcher_id is None, "allocation mismatch")
            funding.append(dict(ordinal=i+1, launcherParent=parent, sharePpm=SHARE,
                                baseUsdMinor=DEED_MINOR, sealedParMojos=str(amount)))
            rows.append(MintRow(digest(parent), SHARE, DEED_MINOR, amount))
        expected = dict(network="mainnet", generation=GENERATION, collection=COLLECTION, issuer=ISSUER,
                        treasury=TREASURY, valuationBill=BILL, technologyFeeBps=100, jurisdiction="US-TN",
                        assetClass=1, metadataRoot=pins.root, previewHash=pins.preview, propertyId=pins.property_id,
                        pricingRound=pins.price_round, xchPriceMinor=pins.xch_price_minor,
                        approvedTermsDigest=pins.terms_digest, funding=funding)
        canonical = _json(expected)
        require(_json(source) == canonical and h(sha256(canonical).digest()) == pins.source_sha256,
                "worksheet or accepted source mismatch")
        edition = MainnetMintEdition(digest(GENERATION), digest(COLLECTION), *(digest(v) for v in fields[:4]),
                                     100, 1, b"US-TN", tuple(rows), CollectionStatute(digest(COLLECTION), *MARK[1:]))
        result = Comparison(pins.source_sha256, h(edition.commitment), h(edition.bill().get_tree_hash()), total)
        require((result.edition_hash, result.bill_hash) == (pins.edition_hash, pins.bill_hash),
                "native commitment mismatch")
        return result
    except InvalidReview:
        raise
    except (PaymentQuoteError, ValueError, TypeError, AttributeError, KeyError, IndexError, OverflowError, RecursionError):
        raise InvalidReview("invalid edition evidence") from None
