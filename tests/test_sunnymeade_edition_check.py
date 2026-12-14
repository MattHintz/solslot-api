"""Synthetic unsigned Portal inputs. No real documents, credentials or chain access."""
from dataclasses import replace
from hashlib import sha256
import json
from types import SimpleNamespace

from chia.types.blockchain_format.program import Program
from secrets import token_bytes
from chia_rs import AugSchemeMPL, G2Element
from chia_rs.sized_bytes import bytes32
import pytest
from solslot_puzzles.payment_artifacts_v2 import (
    OracleObservationV1, build_oracle_round, oracle_operator_set_root, oracle_round_to_json, oracle_round_signature_message,
)
from solslot_puzzles.property_metadata import commit_metadata

from solslot_api.property_metadata import PropertyDossierV1
from solslot_api.sunnymeade_issuance import edition_check as check
from solslot_api.sunnymeade_issuance.mint_preflight import BILL, COLLECTION, GENERATION, InvalidReview, digest, h


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def pin(label):
    return h(sha256(str(label).encode()).digest())


def oracle(network="mainnet", asset=bytes32.zeros, decimals=12, rate=1035):
    # Ephemeral test operators for an expired, synthetic round. No external keys.
    operators = [AugSchemeMPL.key_gen(token_bytes(32)) for _ in range(3)]
    keys = tuple(bytes(op.get_g1()) for op in operators)
    observations = tuple(OracleObservationV1(digest(pin(i)), asset, decimals, rate, 1000, 1100,
                                             digest(pin(i + 1000))) for i in range(200, 203))
    price = build_oracle_round(network=network, sequence=1, asset_id=asset, asset_decimals=decimals,
                               operator_set_root=oracle_operator_set_root(keys), observations=observations)
    settings = SimpleNamespace(network="mainnet", deployment_generation_id=GENERATION,
                               payment_oracle_operator_pubkeys=tuple(map(h, keys)))
    message = oracle_round_signature_message(price.round_hash)
    evidence = dict(round=oracle_round_to_json(price), signatures=[
        dict(signerIndex=i, signature=h(bytes(AugSchemeMPL.sign(operators[i], message)))) for i in (0, 1)])
    return settings, evidence


def make_inputs():
    settings, evidence = oracle()
    docs, observations = [], []
    for asset, letter in zip(check.DOCS, "abcd", strict=True):
        body = b"%PDF-synthetic-" + letter.encode()
        cid, url = "b" + letter * 50, "https://solslot.com/synthetic/" + asset
        sha = sha256(body).hexdigest()
        docs.append(dict(assetId=asset, title=letter, category="synthetic", cid=cid, sha256=sha,
                         byteSize=len(body), mimeType="application/pdf", uris=[url, "ipfs://" + cid]))
        receipt = dict(assetId=asset, kind="DOCUMENT", state="PINNED", visibility="PUBLIC", malwareStatus="CLEAN",
                       availabilityStatus="HEALTHY", actualMimeType="application/pdf", verifiedHttpsUrl=url,
                       ipfsCid=cid, actualSha256=sha, actualByteSize=len(body), title=letter, category="synthetic")
        observations.append(check.Observation(receipt, body, body, body))
    # Independent vector, ceiling then lexical remainder to deed.0, deed.1, deed.10.
    par = [str(72463768115942 + int(i in (0, 1, 10))) for i in range(100)]
    address = dict(line1="1212 Sunnymeade Drive", city="Nashville", region="TN", postalCode="37216", country="US")
    metadata = dict(
        schemaVersion="solslot.property-dossier.v1", collectionId="1212-sunnymeade", revision=1,
        title="Synthetic", summary="Synthetic", property=dict(address=address, propertyType="duplex"),
        media=[dict(assetId="picture", role="hero", alt="Synthetic", uris=["https://example.invalid/image.jpg", "ipfs://bafyheader"],
                    sha256="11"*32, cid="bafyheader", byteSize=100, mimeType="image/jpeg")],
        valuation=dict(asOfDate="2026-01-01", marketValueMinor="8700000", currency="USD",
                       method="independent-appraisal", source="Synthetic"),
        solsSwapValuation=dict(navMicroUsd="87000000000", allocationCeilingMicroUsd="87000000000",
                               navVersion=1, validAfter=1797519600, validUntil=1797606000),
        offering=dict(royaltyBps="100", jurisdiction="US-TN", targetRaiseMinor="7500000", royaltyPuzhash=check.TREASURY,
                      parValueMojos="7246376811594203", currency="USD", assetClass="RWA-RE-RES", governanceQuorum="5000"),
        operations=dict(occupancyStatus="leased", monthlyGrossRentMinor="0", annualOperatingExpenseMinor="0", currency="USD"),
        capital=dict(debtBalanceMinor="0", debtRateBps="0", currency="USD"),
        legal=dict(issuerLegalName="Synthetic", securityStructure="entity_ucc", collateralSummary="Synthetic",
                   filingStatus="recorded", transferPolicy="Synthetic"),
        risks=[dict(riskId="liquidity", title="Synthetic", severity="high", detail="Synthetic")], documents=docs,
        disclosures=["Sunnymeade holder terms · v3 · SHA-256 " + pin("terms")],
        dataSources=[dict(name="Synthetic", asOfDate="2026-01-01", url="https://example.invalid/source")],
        deedAllocation=[dict(deedId=f"deed.{i}", sharePpm=10000, parValueMojos=p) for i, p in enumerate(par)])
    commit = PropertyDossierV1.model_validate(metadata).commitment()
    parents = tuple(pin(i) for i in range(100))
    source = dict(network="mainnet", generation=GENERATION, collection=COLLECTION, issuer=check.ISSUER,
                  treasury=check.TREASURY, valuationBill=BILL, technologyFeeBps=100, jurisdiction="US-TN", assetClass=1,
                  metadataRoot=h(commit.metadata_root), previewHash=pin("preview"), propertyId=pin("property"),
                  pricingRound=evidence["round"]["roundHash"], xchPriceMinor="1035", approvedTermsDigest=pin("terms"),
                  funding=[dict(ordinal=i+1, launcherParent=parent, sealedParMojos=par[i], sharePpm=10000,
                                baseUsdMinor=75000) for i, parent in enumerate(parents)])
    # Construct the tree directly, independently of MainnetMintEdition.
    coll = digest(COLLECTION)
    body = [b"MAINNET", digest(GENERATION), coll, commit.metadata_root, digest(pin("preview")), digest(pin("property")),
            digest(source["pricingRound"]), 100, 1, b"US-TN",
            [[digest(parent), 10000, 75000, int(par[i])] for i, parent in enumerate(parents)],
            [coll, 87000000000, 87000000000, 1, 1797519600, 1797606000, 1]]
    edition = Program.to([b"SOLSLOT_MAINNET_EDITION_V1", body]).get_tree_hash()
    bill = Program.to([b"MINT_MAINNET_EDITION", coll, edition, 100]).get_tree_hash()
    descriptors = tuple(h(commit_metadata(d).metadata_root) for d in docs)
    pins = check.Acceptance(h(sha256(canonical(source)).digest()), h(edition), h(bill), h(commit.metadata_root),
                            pin("preview"), pin("property"), source["pricingRound"], "1035", "Synthetic", "v3",
                            pin("terms"), descriptors, h(sha256(canonical([o.receipt for o in observations])).digest()))
    return dict(worksheet=json.dumps(source, indent=2).encode(), metadata=commit.canonical_json, pins=pins,
                observations=tuple(observations), excluded=frozenset({pin("excluded")}), parents=parents,
                settings=settings, price_evidence=evidence, sealed_at=1000)


@pytest.fixture
def inputs():
    return make_inputs()


def test_worksheet(inputs):
    pins = inputs["pins"]
    assert check.compare_edition(**inputs) == check.Comparison(
        pins.source_sha256, pins.edition_hash, pins.bill_hash, 7246376811594203)


def test_real_verifier_rejects_dummy_elements(inputs):
    inputs["price_evidence"]["signatures"][1]["signature"] = h(bytes(G2Element.generator()))
    with pytest.raises(InvalidReview, match="invalid edition evidence"):
        check.compare_edition(**inputs)


def reject(inputs, match=None):
    with pytest.raises(InvalidReview, match=match):
        check.compare_edition(**inputs)


@pytest.mark.parametrize("field", ["source_sha256", "edition_hash", "bill_hash", "root", "preview",
                                    "property_id", "price_round", "receipts_sha256", "issuer_name"])
def test_unmatched_approval(inputs, field):
    inputs["pins"] = replace(inputs["pins"], **{field: pin("different")})
    reject(inputs)


def test_terms_cannot_be_substituted_even_with_recomputed_source(inputs):
    # This detached field is not in the native program. The metadata must commit to it.
    source = json.loads(inputs["worksheet"])
    source["approvedTermsDigest"] = pin("different")
    inputs["worksheet"] = canonical(source)
    inputs["pins"] = replace(inputs["pins"], terms_digest=pin("different"),
                             source_sha256=h(sha256(inputs["worksheet"]).digest()))
    reject(inputs, "terms disclosure")


@pytest.mark.parametrize("version", ["v4", "v3-REVIEW", "draft", "testnet11", "simulation", ""])
def test_terms_version(inputs, version):
    inputs["pins"] = replace(inputs["pins"], terms_version=version)
    reject(inputs, "terms disclosure")


@pytest.mark.parametrize("key,value", [
    ("network", "testnet11"), ("technologyFeeBps", 100.0), ("assetClass", True), ("issuer", pin("other")),
    ("xchPriceMinor", "1036"), ("xchPriceMinor", 1035), ("xchPriceMinor", "01035"), ("pricingRound", None),
    ("metadataRoot", None), ("extra", True), ("treasury", pin("other")), ("valuationBill", pin("other"))])
def test_wrong_source(inputs, key, value):
    inputs["worksheet"] = canonical({**json.loads(inputs["worksheet"]), key: value})
    reject(inputs)


@pytest.mark.parametrize("key,value", [
    ("ordinal", 10), ("launcherParent", None), ("launcherParent", pin(9999)), ("baseUsdMinor", 75001),
    ("sharePpm", 9999), ("sealedParMojos", None), ("sealedParMojos", "72463768115942")])
def test_wrong_row(inputs, key, value):
    source = json.loads(inputs["worksheet"])
    source["funding"][10][key] = value
    inputs["worksheet"] = canonical(source)
    reject(inputs)


def test_invalid_input_forms(inputs):
    original = inputs["worksheet"]
    for raw in (b"", b"{}", b"{", b" " * 48001, b"[" * 4000 + b"]" * 4000,
                b'{"network":"mainnet",' + original[1:], b'{"schema":"SIMULATION","source":' + original + b"}"):
        reject(dict(inputs, worksheet=raw))
    reject(dict(inputs, metadata=inputs["metadata"] + b" "))


def test_accepted_parents_and_exclusions(inputs):
    parents = inputs["parents"]
    for values in (parents[:-1], parents[::-1], parents[:1] + parents[:-1]):
        reject(dict(inputs, parents=values))
    reserved = pin("R1 SIMULATION ONLY/1")
    reject(dict(inputs, parents=(reserved, *parents[1:])), "reserved")
    reject(dict(inputs, excluded=frozenset()))
    reject(dict(inputs, excluded=frozenset({parents[0]})), "reserved")
    reject(dict(inputs, excluded=frozenset({"0x" + inputs["observations"][0].receipt["actualSha256"]})),
           "descriptor")


@pytest.mark.parametrize("index", range(4))
def test_each_publication(inputs, index):
    data = inputs["observations"]
    obs = data[index]
    bad = dict(obs.receipt, availabilityStatus="UNKNOWN")
    for item in (replace(obs, receipt=bad), replace(obs, accepted=b""), replace(obs, https=b""),
                 replace(obs, ipfs=obs.ipfs[:-1] + b"x")):
        reject(dict(inputs, observations=data[:index] + (item,) + data[index+1:]), "observation")
    pins = inputs["pins"]
    changed = list(pins.descriptor_digests)
    changed[index] = pin("different")
    reject(dict(inputs, pins=replace(pins, descriptor_digests=tuple(changed))), "descriptor")


def test_complete_publication_required(inputs):
    reject(dict(inputs, observations=inputs["observations"][:3]))
    reject(dict(inputs, observations=inputs["observations"][::-1]))


@pytest.mark.parametrize("changes", [
    dict(network="testnet11"), dict(asset=digest(pin("another asset"))), dict(decimals=3), dict(rate=1036)])
def test_different_price(inputs, changes):
    settings, evidence = oracle(**changes)
    # Even an independently matched round hash must be Mainnet XCH at the approved rate.
    pins = replace(inputs["pins"], price_round=evidence["round"]["roundHash"])
    reject(dict(inputs, pins=pins, settings=settings, price_evidence=evidence), "sealed XCH")


def test_price_clock_and_quorum(inputs):
    for instant in (True, 999, 1100):
        reject(dict(inputs, sealed_at=instant))
    evidence = inputs["price_evidence"]
    reject(dict(inputs, price_evidence=dict(evidence, signatures=evidence["signatures"][:1])))
    reject(dict(inputs, price_evidence=dict(evidence, signatures=evidence["signatures"][:1] * 2)))
    inputs["settings"].network = "testnet11"
    reject(inputs, "sealed XCH")


@pytest.mark.parametrize("field", ["disclosures", "royaltyPuzhash", "validUntil", "postalCode", "proposalId", "title"])
def test_recommitted_wrong_metadata(inputs, field):
    doc = json.loads(inputs["metadata"])
    if field == "title":
        doc[field] = "Sunnymeade REVIEW ONLY"
    elif field == "disclosures":
        doc[field].append(doc[field][0])
    elif field == "royaltyPuzhash":
        doc["offering"][field] = pin("different")
    elif field == "validUntil":
        doc["solsSwapValuation"][field] -= 1
    elif field == "postalCode":
        doc["property"]["address"][field] = "37217"
    else:
        doc["deedAllocation"][0][field] = pin("prior")
    commit = commit_metadata(doc)
    inputs["pins"] = replace(inputs["pins"], root=h(commit.metadata_root))
    inputs["metadata"] = commit.canonical_json
    reject(inputs, "terms disclosure|valuation or offering|accepted dossier|allocation mismatch|invalid edition")

def test_recommitted_review_descriptor(inputs):
    doc = json.loads(inputs["metadata"])
    doc["documents"][0]["title"] = "REVIEW ONLY"
    commit = commit_metadata(doc)
    pins = inputs["pins"]
    first = h(commit_metadata(doc["documents"][0]).metadata_root)
    inputs["pins"] = replace(pins, root=h(commit.metadata_root), descriptor_digests=(first, *pins.descriptor_digests[1:]))
    inputs["metadata"] = commit.canonical_json
    reject(inputs, "descriptor")
