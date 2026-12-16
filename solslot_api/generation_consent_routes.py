"""Assigned generation consent actions; cached reads never invoke a builder."""
import sqlite3
import time
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import Field
from .admin_auth import AdminClaims, require_admin_jwt
from .config import Settings, get_settings
from .generation_consents import ConsentRequest, prepare_consent, sign_consent, prepare_scoped_pause, MintConsentTimeout
from .generation_collection_schedule import scheduled_governance
from .generation_execution import Model
from .generation_storage import GenerationRetentionFull
from .collection_store import get_collection_store, CollectionStoreError

router=APIRouter(prefix='/admin/generation/consents',tags=['generation-consents'],dependencies=[Depends(require_admin_jwt)])


def _services(request,settings,*,write=False):
    store=getattr(request.app.state,'generation_consents',None)
    index=getattr(request.app.state,'generation_index',None)
    provider=getattr(request.app.state,'coinset',None)
    if (store is None or settings.network not in ('testnet11','mainnet') or getattr(store,'network','testnet11')!=settings.network or store.generation_id!=settings.deployment_generation_id
            or (write and (index is None or index.anchor.administrator is None or provider is None))):
        raise HTTPException(503,detail={'code':'GENERATION_CONSENT_NOT_READY',
            'message':'The exact generation approval review is not configured yet.'})
    return store,index,provider


def _failure(exc):
    if isinstance(exc,MintConsentTimeout):
        return HTTPException(503,detail={'code':'GENERATION_MINT_PUBLICATION_TIMEOUT','stage':exc.stage,
            'message':'Your sealed batch is saved. The publication checks took too long. Recover the same review; do not prepare a replacement.'},headers={'Retry-After':'5'})
    if isinstance(exc,GenerationRetentionFull):
        return HTTPException(503,detail={'code':'GENERATION_RETAINED_STATE_FULL',
            'message':'Saved evidence is retained. An operator must review archive capacity before preparing another action.'})
    if isinstance(exc,(ValueError,CollectionStoreError)):
        return HTTPException(409,detail={'code':'GENERATION_CONSENT_REVIEW_CHANGED',
            'message':'The review, assigned wallet or confirmed inputs changed, or this review expired. Refresh and review again.'})
    return HTTPException(503,detail={'code':'GENERATION_CONSENT_UNAVAILABLE',
        'message':'We could not complete the approval check. Your saved review is retained; retry the same action.'})


@router.get('')
def list_consents(request:Request,settings:Annotated[Settings,Depends(get_settings)]):
    store,_,_=_services(request,settings)
    digest = settings.generation_valuation_request_digest if settings.network == 'mainnet' else None
    try:
        reviews = store.recent(int(time.time()), request_digest=digest)
        return {'generationId':store.generation_id,'network':settings.network,'reviews':reviews}
    except (ValueError,OSError,sqlite3.Error) as exc:raise _failure(exc) from exc


@router.post('/prepare')
async def prepare_review(body:ConsentRequest,request:Request,settings:Annotated[Settings,Depends(get_settings)]):
    if settings.network=='mainnet' and (settings.generation_valuation_request_digest or body.proposal_kind=='GRANT'):
        raise HTTPException(403,detail={'code':'USE_PINNED_VALUATION_REVIEW'})
    return await _prepare_saved(body,request,settings)


async def _prepare_saved(body,request,settings):
    store,index,provider=_services(request,settings,write=True)
    source={'settings':settings}
    if settings.network=='mainnet' and body.proposal_kind=='MINT_TEST_ONLY':
        raise HTTPException(403,detail={'code':'TEST_MINT_DISABLED_ON_MAINNET'})
    try:
        if body.proposal_kind=='MINT_TEST_ONLY':
            source={'settings':settings,'collections':get_collection_store(settings),
                'mint_reviews':getattr(request.app.state,'generation_mint_reviews',None),'index':index,
                'admission':getattr(request.app.state,'generation_admission',None)}
        return await prepare_consent(body,anchor=index.anchor,provider=provider,store=store,**source)
    except (ValueError,CollectionStoreError,OSError,TimeoutError,RuntimeError,sqlite3.Error) as exc:raise _failure(exc) from exc


@router.post('/collection-valuation/prepare')
async def prepare_collection_valuation(body:ConsentRequest,request:Request,
        claims:Annotated[AdminClaims,Depends(require_admin_jwt)],settings:Annotated[Settings,Depends(get_settings)]):
    exact_network = settings.network == 'testnet11' or (
        settings.network == 'mainnet' and getattr(settings, 'mainnet_confirmed_admin_only', False) is True
    )
    from . import committee_agenda as agenda
    if settings.network=='mainnet' and agenda.requested(body):
        if (not exact_network or settings.deployment_generation_id!=body.generation_id
                or settings.generation_valuation_request_digest!=body.digest
                or claims.generation_id!=body.generation_id or claims.authority_slot not in (0,body.coadministrator_slot)):
            raise HTTPException(403,detail={'code':'COMMITTEE_REVIEW_NOT_ENABLED'})
        try:
            agenda.publication(body)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise HTTPException(403,detail={'code':'COMMITTEE_REVIEW_NOT_ENABLED'}) from exc
        return await _prepare_saved(body,request,settings)
    if (not exact_network or body.kind!='PUBLICATION_APPROVAL' or body.generation_id!=settings.deployment_generation_id
            or body.digest!=settings.generation_valuation_request_digest or body.statutes is None
            or body.statutes.record_kind!='COLLECTION' or body.proposal_kind!='STATUTES'):
        raise HTTPException(403,detail={'code':'VALUATION_REVIEW_NOT_ENABLED'})
    if claims.generation_id!=body.generation_id or claims.authority_slot not in (0,body.coadministrator_slot):
        raise HTTPException(403,detail={'code':'VALUATION_ADMINISTRATOR_REQUIRED'})
    record=body.statutes.replacement()
    now = int(time.time())
    anchor = getattr(getattr(request.app.state, 'generation_index', None), 'anchor', None)
    governance = getattr(anchor, 'governance', None)
    future_record = record.valid_after > now
    if now >= record.valid_until or (future_record and
            (record.status != 1 or not scheduled_governance(governance))):
        raise HTTPException(409,detail={'code':'VALUATION_OUTSIDE_REVIEW_WINDOW'})
    return await _prepare_saved(body,request,settings)


class ConsentSignature(Model):
    signature:str=Field(pattern=r'^0x(?:[0-9a-fA-F]{128}(?:[0-9a-fA-F]{2})?|[0-9a-fA-F]{192})$')


@router.post('/{identity}/sign')
async def sign_review(body:ConsentSignature,request:Request,
        identity:Annotated[str,Path(pattern=r'^0x[0-9a-f]{64}$')],
        claims:Annotated[AdminClaims,Depends(require_admin_jwt)],settings:Annotated[Settings,Depends(get_settings)]):
    store,index,provider=_services(request,settings,write=True)
    try:
        document=store.document(identity)
        if (settings.network=='mainnet' and settings.generation_valuation_request_digest and
                document['review'].get('requestDigest')!=settings.generation_valuation_request_digest):
            raise HTTPException(403,detail={'code':'VALUATION_REVIEW_NOT_ENABLED'})
        challenge=next((c for c in document['challenges'] if c['slot']==claims.authority_slot),None)
        if (claims.generation_id!=store.generation_id or challenge is None
                or claims.auth_type!=challenge.get('signerType','evm')
                or (claims.auth_type=='chia_bls' and claims.sub!='chia_bls:'+challenge['publicKey'])
                or claims.compressed_pubkey!=challenge['publicKey']):
            raise ValueError('session is not the exact assigned current administrator wallet')
        return await sign_consent(identity,claims.authority_slot,bytes.fromhex(body.signature[2:]),
            anchor=index.anchor,provider=provider,store=store)
    except (ValueError,OSError,TimeoutError,RuntimeError,sqlite3.Error) as exc:raise _failure(exc) from exc


@router.post('/{identity}/prepare-pause')
async def prepare_pause(request:Request,identity:Annotated[str,Path(pattern=r'^0x[0-9a-f]{64}$')],
        settings:Annotated[Settings,Depends(get_settings)]):
    store,index,provider=_services(request,settings,write=True)
    journal=getattr(request.app.state,'generation_operations',None)
    if journal is None or journal.generation_id!=store.generation_id:
        raise HTTPException(503,detail={'code':'GENERATION_OPERATIONS_NOT_READY'})
    try:return await prepare_scoped_pause(identity,anchor=index.anchor,provider=provider,store=store,journal=journal)
    except (ValueError,OSError,TimeoutError,RuntimeError,sqlite3.Error) as exc:raise _failure(exc) from exc


@router.get('/{identity}')
def review_status(request:Request,identity:Annotated[str,Path(pattern=r'^0x[0-9a-f]{64}$')],
        settings:Annotated[Settings,Depends(get_settings)]):
    store,_,_=_services(request,settings)
    try:
        review = store.status(identity,int(time.time()))
        if (settings.network == 'mainnet' and settings.generation_valuation_request_digest
                and review['requestDigest'] != settings.generation_valuation_request_digest):
            raise HTTPException(403,detail={'code':'VALUATION_REVIEW_NOT_ENABLED'})
        return review
    except (ValueError,OSError,sqlite3.Error) as exc:raise _failure(exc) from exc
