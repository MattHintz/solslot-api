"""Private compatibility preflight for the specific #207 public viewer.

Read-only, local checks. Never establishes legal clearance, authority or availability.
"""
from datetime import date
from hashlib import sha256
import re
from solslot_api.sunnymeade_issuance import dossier
from solslot_api.sunnymeade_issuance.mint_preflight import require

def _plain(v):
    return isinstance(v, str) and v.strip() and not re.search('[\\x00-\\x1f\\u202a-\\u202e\\u2066-\\u2069]', v)

def reviewer_profile(doc):
    """Use after the strict V1 model and ordered document checks."""
    require(len(doc.media)==2 and len(doc.documents)==4, "Expected two images and four PDFs")
    art, site=doc.media
    require(art.role=='hero' and art.asset_id=='sunnymeade-edition-art' and site.role=='site',
            "Unexpected roles or missing edition artwork")
    assets=[*doc.media,*doc.documents]
    require(all(len({getattr(a,k) for a in assets})==6 for k in ('asset_id','cid','sha256'))
            and len({a.uris[0] for a in assets})==6, "Assets must be distinct")
    require(all(_plain(a.asset_id) and a.sha256!='0'*64 for a in assets), "Invalid asset label or hash")
    # Common formats between the existing two-media operator and verified-public-asset.service.ts.
    require(all(0<a.byte_size<=20*1024**2 and _plain(a.alt)
                and a.mime_type in ('image/jpeg','image/png','image/webp') for a in doc.media),
            "Image cannot be opened by both the viewer and operator")
    require(all(0<a.byte_size<=50*1024**2 and a.mime_type=='application/pdf'
                and _plain(a.title) for a in doc.documents), "Invalid PDF display data")
    require(art.alt.startswith('Artist’s concept of the proposed renovation') and site.alt.startswith('Site photograph'),
            "Identify the illustration separately from the photograph")
    dated=[item for item in doc.diligence if item.key=='dated-site-media']
    require(len(dated)==1 and dated[0].evidence_asset_ids==[site.asset_id]
            and isinstance(dated[0].as_of_date,str)
            and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',dated[0].as_of_date)
            and date.fromisoformat(dated[0].as_of_date).isoformat()==dated[0].as_of_date,
            "Missing dated site photograph")
    require(_plain(doc.legal.issuer_legal_name) and all(map(_plain,doc.disclosures)), "Unclear public text")
    labels=[x for x in doc.disclosures if x.strip().casefold().startswith('sunnymeade holder terms')]
    require(len(labels)==1, "Ambiguous holder terms")
    match=re.fullmatch(r'Sunnymeade holder terms · ([a-zA-Z0-9][a-zA-Z0-9._-]{0,63}) · SHA-256 (0x[0-9a-f]{64})',labels[0])
    require(match and labels[0]==dossier.disclosure(*match.groups()),"Missing terms version or digest")
    return match.groups()

def compare_terms_file(doc,*,approved_version,approved_digest,approved_bytes):
    """Only for a decision that the holder-terms PDF itself defines the accepted version.

    Do not silently turn a separate contractual package digest into a PDF hash.
    The version, exact bytes and digest must come from an independent approval.
    """
    dossier.document_pins(doc)
    version,digest=reviewer_profile(doc)
    item=doc.documents[1]
    require(type(approved_bytes) is bytes and approved_bytes.startswith(b'%PDF-')
            and item.byte_size==len(approved_bytes) and version==approved_version
            and approved_digest==digest=='0x'+item.sha256=='0x'+sha256(approved_bytes).hexdigest(),
            "Accepted terms differ from the holder PDF or committed disclosure")
