"""R1 offline consistency checks for the first 100-unit Sunnymeade edition.
Only digest and count results leave this process. No network, signer or submission.
"""
from __future__ import annotations

import decimal
import hashlib
import json
import os
import re
from pathlib import Path
from types import SimpleNamespace

from chia.types.blockchain_format.program import Program
from chia_rs.sized_bytes import bytes32
from solslot_api.generation_execution import StatuteIntent
from solslot_api.generation_index import load_generation_read_anchor
from solslot_api.generation_chain_evidence import public_bill
from solslot_puzzles.generation_statutes import GenerationStatutes
from solslot_puzzles.generation_mint import GenerationMint, MainnetMintEdition, MintRow, MintValuationWitness
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.property_registry_driver import canonicalise_property_id

GENERATION = '0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63'
COLLECTION = '0xe05f47b45c4cab9220e839ae07befe34e076cd8a21949f8414a0cd31530aef39'
BILL = '0xd2140bb5bde8ac01be5ba803f7bdc96eee45b52d6f78a6dee185abafb6d1558c'
PINS = {
    'anchor.json': '55477cb6bff7cc559bcf00cb424c7ce45a405452fa27cad498e02f4c9dc54fca',
    'preparation.json': '2a1d884d76b8eeb903269cb0fc2191f2aa442f8f7f6e332a9a689a1ebc076029',
    'valuation-review.json': 'd70623373edcdbbe0976c541068c354697bed903629bf8b0f74294d5d03ed27b',
    'listing': '30057b5b0ae5c927da610d905a7a27095e456f86b1d8f028ca8457659daeccea',
}

class InvalidReview(ValueError):
    pass

def require(truth, code):
    if not truth:
        raise InvalidReview(code)

def h(b):
    return '0x' + b.hex()

def unique(fields):
    require(len(fields) == len(dict(fields)), 'duplicate JSON field')
    return dict(fields)

def checked(path, pin):
    raw = Path(path).read_bytes()
    require(len(raw) <= 500_000 and hashlib.sha256(raw).hexdigest() == pin, 'input digest mismatch')
    return json.loads(raw, object_pairs_hook=unique, parse_float=decimal.Decimal)

def context():
    folder = Path(os.environ['INPUTS'])
    data = {k:checked(folder / k, v) for k,v in PINS.items() if k != 'listing'}
    preview = checked(os.environ['LISTING'], PINS['listing'])
    terms = preview['terms']
    review = data['valuation-review.json']
    require(preview['progressCollectionId'] == review['collection'] == '1212-sunnymeade'
            and h(canonicalise_property_id(review['collection'])) == COLLECTION
            and terms['deedCount'] == 100 and terms['pricePerDeedCents'] == 75000
            and terms['multiple'] == decimal.Decimal('1.16'), 'public listing mismatch')
    opts = SimpleNamespace(network='mainnet', deployment_generation_id=GENERATION,
        generation_preparation_path=str(folder/'preparation.json'),
        generation_preparation_hash=data['anchor.json']['preparationManifest'],
        generation_chain_anchor_path=str(folder/'anchor.json'),
        generation_chain_anchor_hash='0x' + PINS['anchor.json'])
    anchor = load_generation_read_anchor(opts, include_mainnet=True)
    def single(kind):
        item, = [x for x in anchor.economic_components if isinstance(x, kind)]
        return item
    mint, statutes, pool = map(single, (GenerationMint, GenerationStatutes, GenerationPool))
    require(h(mint.generation) == GENERATION == review['request']['generationId']
            and mint.generation == pool.generation == statutes.generation
            and mint.inventory_version == 6 and pool.config().pool_puzzle_version == 10
            and mint.pool_id == pool.launcher_id and mint.issued_count == 0
            and mint.component() in anchor.registry.components and anchor.governance.kernel_revision == 4,
            'wrong launch authority')
    intent = StatuteIntent.model_validate(review['request']['statutes'])
    record = intent.replacement()
    require(h(intent.bill(statutes).get_tree_hash()) == BILL == review['billHash']
            and h(record.collection_id) == COLLECTION and record.status == 1
            and (record.nav_micro_usd,record.allocation_ceiling_micro_usd) == (87_000_000_000,)*2
            and record.valid_until - record.valid_after == 86400, 'wrong valuation')
    _, projected, rows = statutes.record_change('COLLECTION', (), record)
    return SimpleNamespace(mint=mint, pool=pool, record=record,
        witness=MintValuationWitness(projected, rows), governance=anchor.governance)

def digest(value):
    require(isinstance(value,str) and re.fullmatch(r'0x[0-9a-f]{64}', value)
            and value != h(bytes32.zeros), 'nonzero lowercase digest required')
    return bytes32.from_hexstr(value)

def amount(value):
    require(isinstance(value,str) and re.fullmatch(r'[1-9][0-9]{0,19}', value)
            and int(value) < 2**64, 'invalid atomic amount')
    return int(value)

def calculate_par(rate):
    from solslot_api.collection_display_units import allocate_par_mojos, usd_minor_to_asset_units
    total = usd_minor_to_asset_units(7_500_000, price_usd_minor_per_asset=amount(rate), asset_decimals=12)
    allocation = allocate_par_mojos(total, {f'deed.{i}':10000 for i in range(100)})
    return [str(allocation[f'deed.{i}']) for i in range(100)]

def template(c):
    return dict(network='mainnet', generation=GENERATION, collection=COLLECTION,
        issuer=h(c.mint.launcher_id), treasury=h(c.mint.treasury_puzzle_hash),
        valuationBill=BILL, technologyFeeBps=100, jurisdiction='US-TN', assetClass=1,
        metadataRoot=None, previewHash=None, propertyId=None, pricingRound=None,
        xchPriceMinor=None, approvedTermsDigest=None, funding=[
            dict(ordinal=i+1, sharePpm=10000, baseUsdMinor=75000, sealedParMojos=None,
                 launcherParent=None) for i in range(100)])

def placeholder(name):
    return h(hashlib.sha256(('R1 SIMULATION ONLY/'+name).encode()).digest())

def simulation(c):
    entry = template(c)
    for k in ('metadataRoot','previewHash','propertyId','pricingRound','approvedTermsDigest'):
        entry[k] = placeholder(k)
    # Deliberately use an illustrative rate with rounding across individual shares.
    entry['xchPriceMinor'] = '1234'
    for row,par in zip(entry['funding'],calculate_par(entry['xchPriceMinor']),strict=True):
        row.update(sealedParMojos=par, launcherParent=placeholder(str(row['ordinal'])))
    return entry

def edition_for(c, entry, *, simulated=False):
    expected = template(c)
    require(isinstance(entry,dict) and set(entry) == set(expected), 'wrong review fields')
    for key,v in expected.items():
        if key != 'funding' and v is not None:
            require(type(entry[key]) is type(v) and entry[key] == v, 'fixed term changed')
    require(type(entry['funding']) is list and len(entry['funding']) == 100, 'need 100 rows')
    names = ('metadataRoot','previewHash','propertyId','pricingRound','approvedTermsDigest')
    commitments = [digest(entry[k]) for k in names]
    require(len(set(commitments)) == len(commitments), 'commitment reuse')
    par = calculate_par(entry['xchPriceMinor'])
    rows = []
    for i,source in enumerate(entry['funding']):
        ref = expected['funding'][i]
        require(isinstance(source,dict) and set(source) == set(ref)
            and all(type(source[k]) is int and source[k] == ref[k]
                    for k in ('ordinal','sharePpm','baseUsdMinor'))
            and source['sealedParMojos'] == par[i], 'allocation, ordinal or sealed par mismatch')
        rows.append(MintRow(digest(source['launcherParent']),10000,75000,amount(par[i])))
    if not simulated:
        reserved = {placeholder(k) for k in names} | {placeholder(str(i)) for i in range(1,101)}
        require(not reserved.intersection(h(x) for x in commitments + [r.launcher_parent for r in rows]),
                'simulation values in review')
    ed = MainnetMintEdition(c.mint.generation, digest(COLLECTION), *commitments[:4], 100, 1, b'US-TN',
                            tuple(rows), c.record)
    from solslot_api.sunnymeade_sols import eligible_edition
    require(eligible_edition(ed,c.pool), 'edition fails order admission')
    c.mint.minted(ed)
    c.witness.program(c.mint,ed)
    return ed
