"""Private candidate for a labelled illustration and a separate dated site photo.
Use only with independent, authenticated and fresh host evidence. No network, signer or permission.
The one-photo reader remains separate. There is no fallback to it for an artwork edition.
"""
from dataclasses import dataclass,replace
from datetime import date
from hashlib import sha256
import re
from typing import Callable
from urllib.parse import urlsplit
from solslot_api.property_metadata import PropertyDossierDraftV1
from solslot_api.collection_media import _detect_mime
from solslot_api.sunnymeade_issuance import dossier, edition_check, issuer_review as ir
from solslot_api.sunnymeade_issuance.operator_auth import Edition
from solslot_api.sunnymeade_issuance.mint_preflight import h, require, InvalidReview
from solslot_puzzles.property_metadata import commit_metadata
from .review_inputs import check_inputs

RETIRED={'09fb82f889fe514d908625cf3edef56fbe88b7901b057e81451f08777983f9cb',
         '06755f20add0cc717cba4b85ae28009cc8775a34a2ef7d4f35c565cb750e724e'}

@dataclass(frozen=True,repr=False)
class MediaEvidence:
    # Approved rights must extend to the exact public bytes on both HTTPS and IPFS.
    approved_descriptor: dict
    rights_cover_publication: bool
    captured_on: str
    observation: edition_check.Observation
    recomputed_cid: str

@dataclass(frozen=True, repr=False)
class Evidence:
    media: MediaEvidence
    purpose: str
    # Independently reviewed provenance for the exact file. Do not take this from a display label.
    provenance_sha256: str
    dated_on: str
    def verify(self,asset,purpose):
        m=self.media
        require(self.purpose==purpose and type(m) is MediaEvidence
            and type(self.dated_on) is str and date.fromisoformat(self.dated_on).isoformat()==self.dated_on
            and self.dated_on==m.captured_on and self.provenance_sha256==asset['sha256']
            and m.approved_descriptor==asset, 'missing independent file classification')
        art=purpose=='ILLUSTRATION'
        role='hero' if art else 'site'
        require(asset['role']==role and ((art and asset['alt'].startswith('Artist’s concept of the proposed renovation'))
                or (not art and asset['alt'].startswith('Site photograph') and asset['mimeType'] in ('image/jpeg','image/png','image/webp'))),
                'mislabelled or out-of-order file')
        verify_asset(asset,m.observation,m,role)

def verify(draft,metadata,pins,active_sgt,covers,pdf_observations):
    try:
        require(type(pins) is edition_check.Acceptance and type(covers) is tuple and len(covers)==2
                and all(type(x) is Evidence for x in covers),'two distinct media observations required')
        data=ir._read(draft)
        d=PropertyDossierDraftV1.model_validate(data)
        doc=d.to_sealed_dossier()
        require(doc.commitment().canonical_json==metadata
                and h(commit_metadata(d.model_dump(mode='json',by_alias=True,exclude_none=True)).metadata_root)==pins.preview,
                'preview or dossier changed')
        require(len(doc.media)==2 and len(doc.documents)==4,'wrong number of media or documents')
        check_inputs(data,eligible_sgt=active_sgt,approved_root=pins.root,approved_hero=covers[0].media.approved_descriptor)
        for evidence,asset,purpose in zip(covers,doc.media,('ILLUSTRATION','DATED_SITE_PHOTO'),strict=True):
            evidence.verify(asset.model_dump(mode='json',by_alias=True,exclude_none=True),purpose)
        hero,site=doc.media
        assets=[*doc.media,*doc.documents]
        require(all(len({getattr(a,k) for a in assets})==6 for k in ('asset_id','cid','sha256'))
                and len({a.uris[0] for a in assets})==6,'duplicate asset')
        entry,=[x for x in doc.diligence if x.key=='dated-site-media']
        require(entry.as_of_date==covers[1].dated_on and entry.evidence_asset_ids==[site.asset_id]
                and entry.value.strip() and entry.value!='December 2026 front exterior in the project gallery.',
                'current site evidence requires the separately verified photograph')
        require(all(hero.asset_id not in x.evidence_asset_ids for x in doc.diligence),
                'concept art is not site or diligence evidence')
        edition_check._metadata(metadata,pins)
        edition_check._publication(doc,pdf_observations,pins,frozenset('0x'+v for v in dossier.REVIEW_ONLY))
    except InvalidReview: raise
    except Exception: raise InvalidReview('incomplete or inconsistent media evidence') from None

def verify_asset(image, observed, evidence, role):
    require(type(evidence) is MediaEvidence and evidence.rights_cover_publication is True
            and evidence.approved_descriptor==image and type(observed) is edition_check.Observation,
            'missing cover authorization')
    require(type(evidence.captured_on) is str and date.fromisoformat(evidence.captured_on).isoformat()==evidence.captured_on,
            'date not confirmed')
    a=image
    require(a['role']==role and a['alt'].strip() and a['assetId']!='sunnymeade-front'
            and a['sha256'] not in RETIRED | set(dossier.REVIEW_ONLY)
            and a['mimeType'] in {'image/jpeg','image/png','image/webp','image/gif'}
            and len(a['uris'])==2 and a['uris'][1]=='ipfs://'+a['cid']
            and re.fullmatch('b[a-z2-7]{40,120}',a['cid']) and a['cid']==evidence.recomputed_cid,
            'unexpected cover file or CID')
    link=a['uris'][0]; u=urlsplit(link)
    require(u.scheme=='https' and u.netloc in ('solslot.com','www.solslot.com')
            and u.path.startswith('/') and not re.search(r'[%\\\s?#]|\.\.',link)
            and not u.path.endswith('/dec-2026-front.jpg') and not edition_check.UNACCEPTED.search(u.path),
            'unreviewed or superseded cover URL')
    require(all(type(b) is bytes and len(b)==a['byteSize'] for b in (observed.accepted,observed.https,observed.ipfs))
            and observed.accepted==observed.https==observed.ipfs and sha256(observed.accepted).hexdigest()==a['sha256']
            and _detect_mime(observed.accepted)==a['mimeType'],'cover does not match approved bytes')
    # Use a projection of the existing server receipt, never a client-supplied status.
    wanted=dict(assetId=a['assetId'],kind='MEDIA',role=role,alt=a['alt'],visibility='PUBLIC',
        state='PINNED',malwareStatus='CLEAN',availabilityStatus='HEALTHY',actualMimeType=a['mimeType'],
        actualSha256=a['sha256'],actualByteSize=a['byteSize'],verifiedHttpsUrl=link,ipfsCid=a['cid'])
    require(type(observed.receipt) is dict and ir.canonical(observed.receipt)==ir.canonical(wanted),
            'cover receipt mismatch')

@dataclass(frozen=True,repr=False)
class CheckedReader:
    """Use as the existing IssuanceOperator.read_edition callback. Never a signer or release permit."""
    accepted: edition_check.Acceptance
    original: Callable
    read_supplement: Callable
    def __call__(self):
        x=self.original()
        require(type(x) is Edition and x.pins==self.accepted,'independent edition drift')
        b=x.bound
        require(type(b) is dossier.BoundEdition and type(b.publication) is dossier.Publication,'missing host source')
        draft,holding_total,covers=self.read_supplement()
        evidence=b.publication.read()
        require(type(evidence) is tuple and len(evidence)==4,'incomplete public set')
        pdf=tuple(edition_check.Observation(*row) for row in evidence)
        verify(draft,b.metadata,x.pins,holding_total,covers,pdf)
        # The existing operator then performs its normal full source, price, parent and chain checks.
        return replace(x,bound=replace(b,publication=replace(b.publication,read=lambda:evidence)))
