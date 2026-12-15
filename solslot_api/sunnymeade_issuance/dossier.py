"""Server-only binding for the first edition. No web uploads or document publication.

The independent approver supplies the entire record, including the exact digests of
the cleared public document descriptors. A receipt or a raw PDF alone is insufficient.
Uses the V1 disclosure array so existing V1 canonical readers see the same commitment.
"""
from dataclasses import dataclass
from hashlib import sha256
import re
from urllib.parse import urlsplit
from solslot_puzzles.property_metadata import commit_metadata
from ..property_metadata import PropertyDossierV1
from . import mint_preflight as p, issuer_review as ir, workflow, evidence, finalize

DOCS=('sunnymeade-payment-guide','sunnymeade-holder-terms','sunnymeade-dac','sunnymeade-certificate')
LABEL='Sunnymeade holder terms · '
# Known review and public listing digests cannot be promoted by relabelling them.
REVIEW_ONLY=frozenset((
    # Review 6 is an internal draft and has no publication approval.
    "e8efd62ed206ed0cb9a7fa0ae796463fd4f962146a9588d5d47852d9c51dbc8d",
    "36f79f67987c3ae1c44d7e6bbb92a1068f8aa4881c35f10b7a4c4a791c418996",
    "8591e53a3c35526bbe0f6c0645973889d0b4feef7eb74973f237675e598f9b50",
    "07d65b802d7d9200477b35ecaf600b66105de88ecf873af22a8524526664fed6",
    # These four specific Review 5 files are unsigned and restricted to private review.
    "767548754c5e2695b892a9971654afd11599630a8699c8707bc84aacb0fc8e30",
    "af445ddbea7c5e2ede00702bc0aa97deb35bdc0ea00595ed4e42bc02fb655f75",
    "c212d8178de6833878b00b1dd784ca675ff5f981804cb3fe15ce968818a9f698",
    "bae27a63d159c2e11495c37f5cfc9ae8b2e15262f09b52e1fd45fa9b54c053a0",
    # Sunnymeade private Review 4, including its worksheet fingerprint.
    "e4c5499e5cbec530969665236df897d4bb4ece1e8ef57bc94a6fd6a72ccd574d",
    "1466b43e29104a175ffdabc80267740a681b2c6be4452baa066fda635380b49d",
    "6a0508641f812afe7a54f6689038c9b90ec8a40e878bc127396a634c00060288",
    "5aa9cd27bbff90baf25f40d288e0553bd467b17d5458bcb3cb708aa09f4307f7",
    "f9fb5093e046fef6f89655f2bfcacf8f5e2ec48afef7cd933a762fbd955d7c64",
    "9442730a522df55e717a652cead650ffe6bdd4de7e2678cb8faa577321131e7e",
    "f18acde92f5ae4c4fe54d95bc724bb5175476feb57d773b637119eb18730bf9d",
    "a9736bfc44b199368326347305c845a4bf2c9e7954e28c09ce5cd213183a7b08",
    "30057b5b0ae5c927da610d905a7a27095e456f86b1d8f028ca8457659daeccea",
    "73f90e4e45b636d261346a6901357993c6cd83bb1ce92fca7e7d236ae4db77c4",
    "b3e211a8530c9ebe9d9508b0db33ed705b01acc944da5c762f4541f501b3b255",
    "27e494c81bb6104eaee7bc662c513369f4c70a93901b6cc77cda6b290bef05c0",
    "be216e7353b36c1274ceb2df39f574d96bc08f187bdef7c53eadf3c5ce57eb37",
))

@dataclass(frozen=True)
class Publication:
    # Pinned by the independent public-document reviewer. Never taken from the browser.
    receipts_sha256: str
    read: object


def verify_publication(metadata,publication):
    '''Check the independent receipt set and all three byte sources in memory only.'''
    p.require(type(publication) is Publication and callable(publication.read),'public document evidence missing')
    doc=PropertyDossierV1.model_validate(ir._read(metadata))
    document_pins(doc)
    resources=publication.read()
    p.require(type(resources) is tuple and len(resources)==len(DOCS),'four public receipts required')
    receipts=[]
    for item,d in zip(resources,doc.documents,strict=True):
        p.require(type(item) is tuple and len(item)==4,'missing document observation')
        rec,accepted,https,ipfs=item
        expected=dict(assetId=d.asset_id,kind='DOCUMENT',visibility='PUBLIC',state='PINNED',
            malwareStatus='CLEAN',availabilityStatus='HEALTHY',actualMimeType=d.mime_type,
            verifiedHttpsUrl=d.uris[0],ipfsCid=d.cid,actualSha256=d.sha256,actualByteSize=d.byte_size,
            title=d.title,category=d.category)
        p.require(type(rec) is dict and ir.canonical(rec)==ir.canonical(expected),
                  'public document receipt mismatch')
        p.require(all(type(b) is bytes and len(b)==d.byte_size for b in (accepted,https,ipfs))
                  and accepted==https==ipfs and accepted.startswith(b'%PDF-')
                  and sha256(accepted).hexdigest()==d.sha256,'document bytes do not match')
        receipts.append(expected)
    p.require(sha256(ir.canonical(receipts)).digest()==p.digest(publication.receipts_sha256),
              'untrusted publication receipts')


@dataclass(frozen=True)
class Approval:
    """Independent host input after approval and document validation, never request data."""
    source: str
    root: str
    acceptance_version: str
    approved_terms: str
    descriptor_digests: tuple[str,...]
    issuer_name: str
    property_id: str
    preview: str
    price_round: str
    xch_price_minor: str


def disclosure(version,terms):
    p.require(type(version) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}',version)
              and not re.search(r'test|draft|review|rehearsal|simulation',version,re.I),'unaccepted terms version')
    p.digest(terms)
    return f'{LABEL}{version} · SHA-256 {terms}'


def document_pins(dossier):
    docs=dossier.documents
    p.require(tuple(d.asset_id for d in docs)==DOCS and len({d.sha256 for d in docs})==4,
              'wrong set of public documents')
    for d in docs:
        url=urlsplit(d.uris[0])
        p.require(url.scheme=='https' and url.netloc in ('solslot.com','www.solslot.com')
                  and url.path.startswith('/') and not url.query and not url.fragment
                  and not re.search(r'[%\\\s]|\.\.',d.uris[0])
                  and d.sha256 not in REVIEW_ONLY and d.mime_type=='application/pdf' and 0<d.byte_size<=50*1024**2
                  and re.fullmatch(r'b[a-z2-7]{40,120}',d.cid)
                  and d.uris==[d.uris[0],'ipfs://'+d.cid] and p.digest('0x'+d.sha256),'invalid document')
    return tuple(p.h(commit_metadata(d.model_dump(mode='json',by_alias=True)).metadata_root) for d in docs)


def assemble(context,metadata,approval,parents):
    """Rebuild all 100 rows. Compare to a separately approved source, do not create its approval."""
    p.require(type(approval) is Approval and type(metadata) is bytes and 0<len(metadata)<=24576,
              'missing canonical metadata or independent approval')
    doc=PropertyDossierV1.model_validate(ir._read(metadata))
    commit=doc.commitment()
    p.require(commit.canonical_json==metadata and p.h(commit.metadata_root)==approval.root
              and doc.collection_id=='1212-sunnymeade' and doc.legal.issuer_legal_name==approval.issuer_name
              and doc.property.address.region=='TN' and doc.property.address.country=='US'
              and document_pins(doc)==approval.descriptor_digests,'wrong dossier or document pins')
    p.require(all(p.digest(value).hex() not in REVIEW_ONLY for value in (approval.root,
              approval.approved_terms,approval.property_id,approval.preview,approval.price_round,
              approval.source)),'rehearsal or listing material cannot authorize issuance')
    address=doc.property.address
    p.require(address.line1.rstrip('.').casefold() in ('1212 sunnymeade dr','1212 sunnymeade drive')
              and address.city.casefold()=='nashville' and address.postal_code=='37216',
              'property differs from the pinned listing')
    labels=[s for s in doc.disclosures if s.startswith(LABEL)]
    p.require(labels==[disclosure(approval.acceptance_version,approval.approved_terms)],
              'terms are not committed in the canonical dossier')
    entry=p.template(context)
    valuation=doc.sols_swap_valuation
    p.require(valuation and [int(valuation.nav_micro_usd),int(valuation.allocation_ceiling_micro_usd),
              valuation.nav_version,valuation.valid_after,valuation.valid_until]==ir.MARK[1:6],
              'valuation differs from the pinned bill')
    o=doc.offering
    p.require((o.currency,o.target_raise_minor,o.jurisdiction,o.asset_class,o.royalty_bps,o.royalty_puzhash)
              ==('USD','7500000','US-TN','RWA-RE-RES','100',entry['treasury']),'offering mismatch')
    p.require(type(parents) is tuple and len(parents)==len(doc.deed_allocation)==100
              and len(set(parents))==100,'need 100 unique parents')
    entry.update(metadataRoot=approval.root,approvedTermsDigest=approval.approved_terms,
                 previewHash=approval.preview,propertyId=approval.property_id,
                 pricingRound=approval.price_round,xchPriceMinor=approval.xch_price_minor)
    for row,par,coin,allocation in zip(entry['funding'],p.calculate_par(approval.xch_price_minor),
            parents,doc.deed_allocation,strict=True):
        p.require(allocation.share_ppm==10000 and allocation.par_value_mojos==par
                  and allocation.proposal_id is None and allocation.deed_launcher_id is None,
                  'wrong allocation or prior issuance')
        row.update(launcherParent=coin,sealedParMojos=par)
    raw=ir.canonical(entry)
    p.require(sha256(raw).digest()==p.digest(approval.source),'source differs from independent approval')
    edition=p.edition_for(context,entry)
    return raw,edition


def roster_for(receipt,plan,host):
    """Bind exactly the original launcher and initial coin, independent of subsequent sales."""
    units=evidence._check_plan(plan,host)
    expected=[dict(launcherId=p.h(u.launcher_spend.coin.name()),coinId=p.h(u.coin.name())) for u in units]
    p.require(receipt['schema']==workflow.SCHEMA and receipt['stage']=='ISSUANCE_CONFIRMED'
              and receipt['generationId']==p.GENERATION and receipt['network']=='mainnet'
              and receipt['editionHash']==p.h(plan.intent.edition) and receipt['sourceSha256']==p.h(plan.intent.source_sha256)
              and receipt['protocolCommitment']==p.h(plan.commitment) and receipt['proposalId']==p.h(plan.intent.proposal)
              and receipt['deedCount']==len(expected)==100 and receipt['inventory']==expected
              and type(receipt['confirmedHeight']) is int and type(receipt['observedHeight']) is int
              and 0<receipt['confirmedHeight']<=receipt['observedHeight'] and p.digest(receipt['observedPeak']),
              'missing or mismatched confirmation')
    pairs=sorted([r['launcherId'],r['coinId']] for r in expected)
    p.require(all(len({r[k] for r in pairs})==100 for k in (0,1)),'duplicate inventory')
    return ir.canonical(dict(generation=p.GENERATION,collection=p.COLLECTION,pairs=pairs))


@dataclass(frozen=True)
class BoundEdition:
    """Internal review adapter. Its data must come only from a trusted independent approver."""
    host: workflow.Host
    approval: Approval
    metadata: bytes
    parents: tuple[str,...]
    publication: Publication

    def source(self):
        raw,edition=assemble(p.context(),self.metadata,self.approval,self.parents)
        p.require(edition==self.host.seal.edition and p.h(self.host.seal.source_sha256)==self.approval.source,
                  'changed independent seal')
        verify_publication(self.metadata,self.publication)
        return raw

    async def review(self):
        return await workflow.review(self.source(),host=self.host)

    async def consent(self):
        return await workflow.consent(self.source(),host=self.host,coadministrator_slot=1)

    async def opening(self,*,consent_record,admin_signatures,sponsors):
        return await workflow.opening(self.source(),host=self.host,consent_record=consent_record,
                                      admin_signatures=admin_signatures,sponsors=sponsors)

    async def anchor(self,intent):
        return await finalize.anchor_issuance(self.source(),host=self.host,intent=intent)

    async def finish(self,intent):
        return await finalize.finish_issuance(self.source(),host=self.host,intent=intent)

    async def plan(self,*,intent,funding_spends):
        return await workflow.issuance(self.source(),host=self.host,intent=intent,funding_spends=funding_spends)

    async def confirmed_roster(self,*,plan,height):
        self.source()
        result=await evidence.receipt(host=self.host,plan=plan,confirmed_height=height)
        return result,roster_for(result,plan,self.host)
