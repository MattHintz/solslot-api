"""Owner-authorized holder review for the single selected Mainnet publication."""
import asyncio
import sqlite3
import time
from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response

from .admin_auth import AdminClaims, require_admin_jwt
from .config import Settings, get_settings
from .generation_ballot_routes import HolderSignature, holder_selection
from .generation_chain_evidence import resolve_generation_chain
from .generation_holder_ballots import (
    GenerationBallotStore, HolderBallotRequest, ballot_inputs_unchanged, h,
    prepare_holder_ballot, sign_holder_ballot,
)
from .generation_holder_evidence import preparation_custody_anchors
from .generation_storage import GenerationRetentionFull
from .mainnet_valuation_status import observed_valuation_status, pinned_publication

router = APIRouter(prefix='/admin/generation/consents/{publication}/holder-ballots', tags=['mainnet-valuation-holders'])
Identity = Annotated[str, Path(pattern=r'^0x[0-9a-f]{64}$')]
Headers = {'Cache-Control': 'private, no-store'}


def unavailable(status, code):
    return HTTPException(status, detail={'code': code}, headers=Headers)


@dataclass
class HolderDesk:
    publication: str
    consents: object
    anchor: object
    provider: object
    document: dict
    consent: object
    store: GenerationBallotStore
    preparation: object
    claims: AdminClaims

    @property
    def proposal(self):
        return self.document['review']['proposalId']

    def fee_for(self, kind):
        from . import mainnet_valuation_sponsorship as sponsor
        if kind == 'CAST_VOTE' and self.consent.digest == sponsor.PUBLICATION_DIGEST:
            return 0
        return self.consent.fee_cap_mojos

    def require_scope(self, ballot):
        if (ballot.proposal_id != self.proposal or ballot.generation_id != self.store.generation_id
                or ballot.fee_cap_mojos != self.fee_for(ballot.kind)
                or (ballot.kind == 'OPEN_PROPOSAL' and ballot.consent_package_id != self.publication)):
            raise unavailable(403, 'HOLDER_BALLOT_PUBLICATION_MISMATCH')

    def saved(self, ballot_id):
        document = self.store.document(ballot_id)
        self.require_scope(HolderBallotRequest.model_validate(document['request']))
        return document

    async def selection(self):
        chain = await resolve_generation_chain(self.anchor, provider=self.provider)
        status = await observed_valuation_status(self.consents, self.publication, self.consent,
            self.document, chain, self.provider)
        kind = {'READY_FOR_SPONSOR': 'OPEN_PROPOSAL', 'VOTING': 'CAST_VOTE'}.get(status['stage'])
        if kind is None:
            raise unavailable(409, 'HOLDER_BALLOT_STAGE_CHANGED')
        inputs = {key: h(getattr(chain, key).current.coin.name()) for key in ('registry', 'governance', 'holdings')}
        # Group requests are for opening only. During an open vote the backup desk
        # can prepare only the signed-in owner's own holding, before any display limit.
        own = None
        if kind == 'CAST_VOTE':
            founder = self.preparation.administrators[self.claims.authority_slot]
            if founder.custody_owner_public_key != self.claims.compressed_pubkey:
                raise unavailable(403, 'HOLDER_VAULT_OWNER_CHANGED')
            own = founder.custody.launcher_id
        selection = holder_selection(chain, self.preparation, self.store.generation_id, 'mainnet',
            status['checkedAt'], {**inputs, 'components': {}}, only_launcher=own)
        return {**selection, 'kind': kind, 'proposalId': self.proposal,
            'consentPackageId': self.publication if kind == 'OPEN_PROPOSAL' else None,
            'feeCapMojos': self.fee_for(kind)}

    async def require_current(self, ballot):
        self.require_scope(ballot)
        selection = await self.selection()
        eligible = {(coin['coinId'], coin['vaultLauncherId']) for coin in selection['holdings']}
        selected = {(row.coin_id, row.vault_launcher_id) for row in ballot.selected}
        if (selection['kind'] != ballot.kind or selection['expectedInputs'] != ballot.expected_inputs.model_dump()
                or not selected.issubset(eligible)):
            raise unavailable(409, 'HOLDER_BALLOT_INPUTS_CHANGED')


async def private_desk(request: Request, response: Response, publication: Identity,
        settings: Annotated[Settings, Depends(get_settings)], claims: Annotated[AdminClaims, Depends(require_admin_jwt)]):
    response.headers.update(Headers)
    if not getattr(settings, 'mainnet_valuation_holder_reviews_enabled', False):
        raise unavailable(503, 'HOLDER_BALLOT_DESK_UNAVAILABLE')
    state = request.app.state
    try:
        consents, anchor, provider, document, consent = pinned_publication(state, publication, settings, claims)
        ballots = getattr(state, 'generation_ballots', None)
        preparation = getattr(state, 'holder_preparation', None)
        if (ballots is None or ballots.network != 'mainnet' or ballots.generation_id != consent.generation_id
                or preparation is None or preparation.generation_id != consent.generation_id
                or preparation.network != 'mainnet' or anchor.network != 'mainnet'
                or bytes.fromhex(preparation.manifest_hash[2:]) != bytes(anchor.issuance.preparation_manifest_hash)
                or claims.authority_slot not in (0, 1, 2)):
            raise unavailable(503, 'HOLDER_BALLOT_DESK_UNAVAILABLE')
        async with asyncio.timeout(95):
            yield HolderDesk(publication, consents, anchor, provider, document, consent, ballots, preparation, claims)
    except GenerationRetentionFull as exc:
        raise unavailable(503, 'GENERATION_RETAINED_STATE_FULL') from exc
    except (ValueError, KeyError) as exc:
        raise unavailable(409, 'HOLDER_BALLOT_REVIEW_CHANGED') from exc
    except (OSError, sqlite3.Error, RuntimeError) as exc:
        raise unavailable(503, 'HOLDER_BALLOT_EVIDENCE_UNAVAILABLE') from exc


Desk = Annotated[HolderDesk, Depends(private_desk)]


@router.get('/holdings')
async def holdings(desk: Desk):
    return await desk.selection()


@router.post('/prepare')
async def prepare(body: HolderBallotRequest, desk: Desk):
    await desk.require_current(body)
    return await prepare_holder_ballot(body, anchor=desk.anchor, custodies=preparation_custody_anchors(desk.preparation),
        provider=desk.provider, store=desk.store, consents=desk.consents)


@router.get('/{ballot_id}')
def saved(ballot_id: Identity, desk: Desk):
    desk.saved(ballot_id)
    return desk.store.status(ballot_id, int(time.time()))


@router.post('/{ballot_id}/check-inputs')
async def check_inputs(ballot_id: Identity, desk: Desk):
    document = desk.saved(ballot_id)
    await desk.require_current(HolderBallotRequest.model_validate(document['request']))
    await ballot_inputs_unchanged(document, desk.provider)
    if int(time.time()) >= document['expiresAt']:
        raise unavailable(409, 'HOLDER_BALLOT_EXPIRED')
    return {'generationId': desk.store.generation_id, 'packageId': ballot_id, 'unchanged': True}


@router.post('/{ballot_id}/sign')
async def sign(ballot_id: Identity, body: HolderSignature, desk: Desk):
    document = desk.saved(ballot_id)
    row = next((row for row in document['holders'] if row['request']['sgtCoinId'] == body.coin_id), None)
    owner = row['context']['owner'] if row is not None else {}
    if (owner.get('publicKey') != desk.claims.compressed_pubkey
            or desk.claims.auth_type != {1: 'chia_bls', 3: 'evm'}.get(owner.get('authType'))):
        raise unavailable(403, 'HOLDER_BALLOT_REQUIRES_SELECTED_OWNER')
    await desk.require_current(HolderBallotRequest.model_validate(document['request']))
    return await sign_holder_ballot(ballot_id, body.coin_id, bytes.fromhex(body.signature[2:]),
        provider=desk.provider, store=desk.store)
