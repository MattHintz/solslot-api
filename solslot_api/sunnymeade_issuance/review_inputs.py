"""Supplementary private review for a Sunnymeade property draft. No signing, credentials or network.
Use the host's independent current holding snapshot. Never treat this review as a release decision.
This supplements dossier.assemble, edition_check.compare_edition and the production evidence checks.
"""
from solslot_puzzles.holdings import quorum
from solslot_api.property_metadata import PropertyDossierDraftV1
from solslot_api.sunnymeade_issuance import dossier, edition_check
from solslot_api.sunnymeade_issuance.mint_preflight import require, h
from solslot_puzzles.real_estate_profiles import required_diligence_keys
from solslot_puzzles.property_metadata import MAX_CANONICAL_METADATA_BYTES
from pydantic import ValidationError

def issues(draft):
    """Return all schema field locations while omitting supplied values and private records."""
    item=PropertyDossierDraftV1.model_validate(draft)
    try:
        item.to_sealed_dossier()
    except ValidationError as exc:
        return ['/'+'/'.join(map(str,e['loc'])) for e in exc.errors(include_url=False)]
    return []

def check_inputs(draft,*,eligible_sgt,approved_root,approved_hero):
    """Compare the exact revision to independently obtained inputs. No evidence is inferred."""
    doc=PropertyDossierDraftV1.model_validate(draft).to_sealed_dossier()
    require(doc.collection_id=='1212-sunnymeade' and doc.classification is not None
            and doc.project_team is not None and bool(doc.project_team.sponsor.legal_name.strip()),
            'confirm project team and classification')
    cat=doc.classification
    require((cat.asset_class,cat.property_subtype,cat.project_stage,cat.program_overlays)==
            ('RWA-RE-RES','single-family','renovation',[]),'unexpected residential profile')
    need=required_diligence_keys(asset_class=cat.asset_class,project_stage=cat.project_stage,overlays=[])
    require(need <= set(a.key for a in doc.diligence if a.value.strip()),'check property evidence')
    require(type(eligible_sgt) is int and doc.offering.governance_quorum==str(quorum(eligible_sgt)),
            'offering threshold and eligible SGT snapshot disagree')
    require((doc.offering.target_raise_minor,doc.offering.minimum_investment_minor,
             doc.offering.royalty_bps,doc.offering.royalty_puzhash,doc.offering.jurisdiction,
             doc.offering.asset_class,doc.offering.currency)==
            ('7500000','75000','100',edition_check.TREASURY,'US-TN','RWA-RE-RES','USD'),
            'review price, minimum, treasury, fee or jurisdiction')
    require(len(doc.deed_allocation)==100 and all(
        a.deed_id=='deed.'+str(i) and a.share_ppm==10000 and a.proposal_id is None and a.deed_launcher_id is None
        for i,a in enumerate(doc.deed_allocation)),'working order or issuance identifiers changed')
    require(int(doc.valuation.market_value_minor)>0 and all(str(i).strip() for i in
        [doc.valuation.method,doc.valuation.source,doc.operations.occupancy_status,doc.legal.issuer_legal_name,
         doc.legal.security_structure,doc.legal.filing_status,doc.legal.collateral_summary,doc.legal.transfer_policy]),
        'missing operating, valuation or legal facts')
    require(min(map(int,[doc.operations.monthly_gross_rent_minor,doc.operations.annual_operating_expense_minor,
                         doc.capital.debt_balance_minor,doc.capital.debt_rate_bps]))>=0,'check negative inputs')
    hero=[i for i in doc.media if i.role=='hero']
    require(len(hero)==1 and hero[0].model_dump(mode='json',by_alias=True,exclude_none=True)==approved_hero,
            'review the exact approved cover image')
    dossier.document_pins(doc)
    cm=doc.commitment()
    require(len(cm.canonical_json)<=MAX_CANONICAL_METADATA_BYTES and h(cm.metadata_root)==approved_root,
            'dossier size or revision mismatch')
    return len(cm.canonical_json)
