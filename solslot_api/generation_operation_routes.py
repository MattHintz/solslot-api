"""Explicit prepare/submit actions, with strictly cached and side-effect-free GETs."""
import sqlite3
import time
from typing import Annotated,Literal
from fastapi import APIRouter,Depends,HTTPException,Path,Request
from .admin_auth import AdminClaims, require_admin_jwt
from .config import Settings,get_settings
from .generation_execution import Hash,Model,MaintenanceRequest,prepare_maintenance
from .generation_operations import submit_saved_operation
from .protocol_submission import ProtocolSubmissionError
from .generation_storage import GenerationRetentionFull
from pydantic import Field

router=APIRouter(prefix='/admin/generation/operations',tags=['generation-operations'],dependencies=[Depends(require_admin_jwt)])


def _journal(request,settings):
    journal=getattr(request.app.state,'generation_operations',None)
    if journal is not None and (settings.network!='testnet11' or journal.generation_id!=settings.deployment_generation_id):
        raise HTTPException(503,detail={'code':'GENERATION_OPERATION_BINDING_CHANGED',
            'message':'The saved operation history does not match this deployment.'})
    return journal


@router.get('')
def list_operations(request:Request,settings:Annotated[Settings,Depends(get_settings)],
                    claims:Annotated[AdminClaims,Depends(require_admin_jwt)],
                    view:Literal['committee']|None=None):
    journal=_journal(request,settings)
    try:
        operations=[]
        if journal is not None:
            operations=journal.recent(committee_only=True) if view=='committee' else journal.recent()
    except (OSError,ValueError,sqlite3.Error) as exc:
        raise HTTPException(503,detail={'code':'GENERATION_OPERATION_STORE_UNAVAILABLE',
            'message':'Saved progress is temporarily unavailable. Wait for the next check; do not repeat the transaction.'}) from exc
    result={'generationId':settings.deployment_generation_id,'network':settings.network,
        'available':journal is not None,'operations':operations,
        'executionEnabled':bool(getattr(settings,'generation_execution_enabled',False)),
        'maximumFeeMojos':str(getattr(getattr(getattr(request.app.state,'protocol_submitter',None),'policy',None),'maximum_mojos',0)),
        'pollAfterSeconds':5 if any(o['transactionId'] and o['stage']!='CONFIRMED' for o in operations) else 30}
    if view == 'committee' and journal is not None and getattr(settings, 'generation_fee_neutral_policy_path', None):
        from .generation_fee_neutral_desk import authority, decorate
        try:
            now = int(time.time())
            scope = authority(settings, request.app.state, claims, now)
            if scope:
                decorate(result, request.app.state, scope, now)
        except (AttributeError, KeyError, OSError, TypeError, ValueError, sqlite3.Error):
            pass  # Keep other committee records readable when this optional policy is unavailable.
    return result


@router.post('/prepare')
async def prepare_operation(body:MaintenanceRequest,request:Request,
                            claims:Annotated[AdminClaims,Depends(require_admin_jwt)],
                            settings:Annotated[Settings,Depends(get_settings)]):
    journal=_journal(request,settings)
    index=getattr(request.app.state,'generation_index',None)
    provider=getattr(request.app.state,'coinset',None)
    if journal is None or index is None or provider is None:
        raise HTTPException(503,detail={'code':'GENERATION_OPERATIONS_NOT_READY'})
    try:
        if getattr(settings, 'generation_fee_neutral_policy_path', None):
            from .generation_fee_neutral_desk import authority, read_authority, require_prepare
            policy = read_authority(settings)
            from .generation_fee_neutral_closeout import CloseoutAuthority, KINDS as CLOSEOUT_KINDS
            if isinstance(policy[1], CloseoutAuthority) and (
                    body.kind not in CLOSEOUT_KINDS or body.request_key not in policy[1].request_keys[2:]):
                raise HTTPException(403, detail={'code': 'CLOSEOUT_SCOPE_REQUIRED'})
            if body.request_key in policy[1].request_keys[1:]:
                now = int(time.time())
                scope = authority(settings, request.app.state, claims, now, policy)
                if scope is None:
                    raise HTTPException(403, detail={'code': 'ZERO_FEE_OWNER_REQUIRED'})
                require_prepare(body, request.app.state, scope, now)
        return await prepare_maintenance(body,anchor=index.anchor,provider=provider,journal=journal)
    except GenerationRetentionFull as exc:
        raise HTTPException(503,detail={'code':'GENERATION_RETAINED_STATE_FULL',
            'message':'Saved evidence is retained. Review archive capacity before preparing another action.'}) from exc
    except ValueError as exc:
        raise HTTPException(409,detail={'code':'GENERATION_REVIEW_CHANGED',
            'message':'The action is not available for these confirmed inputs. Refresh the chain state and review again.'}) from exc
    except (OSError,TimeoutError,RuntimeError,sqlite3.Error) as exc:
        raise HTTPException(503,detail={'code':'GENERATION_PREPARATION_UNAVAILABLE',
            'message':'We could not finish preparing this action. Retry this review to recover any saved progress.'}) from exc


class SubmitOperation(Model):
    generation_id:Hash=Field(alias='generationId')
    intent_hash:Hash=Field(alias='intentHash')
    fee_cap_mojos:int=Field(alias='feeCapMojos',strict=True,ge=0,le=1_000_000_000)


@router.post('/{identity}/submit')
async def submit_operation(body:SubmitOperation,request:Request,
                           identity:Annotated[str,Path(pattern=r'^0x[0-9a-f]{64}$')],
                           claims:Annotated[AdminClaims,Depends(require_admin_jwt)],
                           settings:Annotated[Settings,Depends(get_settings)]):
    journal=_journal(request,settings)
    if journal is not None and getattr(settings, 'generation_fee_neutral_policy_path', None):
        from .generation_fee_neutral import submit_fee_neutral
        from .generation_fee_neutral_desk import authority, requires_operation
        try:
            scope = authority(settings, request.app.state, claims, int(time.time()))
            if scope and requires_operation(scope, journal.status(identity)):
                return await submit_fee_neutral(request.app.state, identity, body, scope)
        except (KeyError, ValueError, TypeError) as exc:
            raise HTTPException(409, detail={'code':'ZERO_FEE_REVIEW_CHANGED',
                'message':'Refresh this saved vote to check its current terms and deadline.'}) from exc
        except (AttributeError, OSError, RuntimeError, TimeoutError, sqlite3.Error) as exc:
            raise HTTPException(503, detail={'code':'ZERO_FEE_NODE_NOT_READY',
                'message':'The node could not confirm a zero-fee submission. Check the saved transaction before retrying.'}) from exc
    if (journal is None or settings.network!='testnet11'
            or not getattr(settings,'generation_execution_enabled',False)):
        raise HTTPException(503,detail={'code':'GENERATION_EXECUTION_NOT_ENABLED',
            'message':'This generation is not enabled for chain submission.'})
    submitter=getattr(request.app.state,'protocol_submitter',None)
    if submitter is None:raise HTTPException(503,detail={'code':'GENERATION_SUBMITTER_UNAVAILABLE'})
    try:
        saved=journal.status(identity)
        if saved['kind'] in ('CREATE_RECIPIENT_VAULT','CREATE_CUSTOMER_VAULT','MINT_COLLECTION','INITIALIZE_GENERATION','PRIMARY_SOLS_BATCH'):
            raise ValueError('recipient/mint execution requires its exact source-scoped action')
        if (body.generation_id!=journal.generation_id or body.intent_hash!=saved['intentHash']
                or body.fee_cap_mojos!=int(saved['feeCapMojos'])):
            raise ValueError('submission differs from the reviewed saved action')
        return await submit_saved_operation(journal,identity,submitter,clock=time.time)
    except ValueError as exc:
        raise HTTPException(409,detail={'code':'GENERATION_SUBMISSION_REVIEW_CHANGED',
            'message':'The saved action or fee policy differs from this review. No replacement was authorized.'}) from exc
    except ProtocolSubmissionError as exc:
        saved=journal.status(identity)
        raise HTTPException(503,detail={'code':saved['errorCode'],
            'message':'The saved action needs reconciliation. Check its status before retrying.',
            'operation':saved}) from exc
    except (OSError,TimeoutError,sqlite3.Error) as exc:
        raise HTTPException(503,detail={'code':'GENERATION_SUBMISSION_UNAVAILABLE',
            'message':'Submission status is uncertain. Keep the saved operation and check confirmation; do not start another action.'}) from exc


@router.get('/{identity}')
def operation_status(request:Request,identity:Annotated[str,Path(pattern=r'^0x[0-9a-f]{64}$')],
                     settings:Annotated[Settings,Depends(get_settings)]):
    journal=_journal(request,settings)
    if journal is None:raise HTTPException(503,detail={'code':'GENERATION_OPERATIONS_NOT_READY'})
    try:return journal.status(identity)
    except ValueError as exc:raise HTTPException(404,detail={'code':'GENERATION_OPERATION_NOT_FOUND'}) from exc
    except (OSError,sqlite3.Error) as exc:
        raise HTTPException(503,detail={'code':'GENERATION_OPERATION_STORE_UNAVAILABLE'}) from exc
