"""Save one founder's exact receiving-vault consent. No funding or submission routes."""
from pathlib import Path
import sqlite3
import time
from typing import Annotated

from eth_keys.exceptions import BadSignature
from pydantic import Field

from .native_admin_identity import response_fields
from fastapi import APIRouter, Depends, HTTPException, Response

from .config import Settings, get_settings
from .genesis import get_genesis_store
from .genesis_store import GenesisStore, GenesisStoreError
from .generation_preparation_routes import RecipientAcknowledgement
from .generation_preparation_store import MainnetFounderPreparationStore
from .generation_recipient_evidence import verify_single_recipient
from .launch_control import LaunchSession, require_launch_session
from .mainnet_founder_allocation_review import reviewed_allocation, read_selected_preparation
from .mainnet_founder_enrollment import selected_mainnet_founder_release

router = APIRouter(prefix="/admin/launch/recipient-review")


def consent_journal(settings, store, session):
    if not settings.mainnet_founder_enrollment_only:
        raise HTTPException(404)
    if session.setup or not session.wallet:
        raise HTTPException(403, detail="Sign in with your enrolled administrator wallet.")
    try:
        _, prep = reviewed_allocation(settings, store, session)
        if prep is None:
            raise ValueError("no reviewed preparation")
        return _open_journal(store, prep)
    except (GenesisStoreError, BadSignature, ValueError, TypeError) as exc:
        raise HTTPException(409, detail="The enrolled founders and the selected destinations must match.") from exc
    except (OSError, sqlite3.Error) as exc:
        raise HTTPException(503, detail="The saved recipient review is temporarily unavailable.") from exc


def _open_journal(store, prep):
    path = Path(store.path).with_name("mainnet-founder-recipients.sqlite3")
    if path.resolve() == Path(store.path).resolve():
        raise ValueError("recipient evidence requires its own database")
    return MainnetFounderPreparationStore(str(path), prep)


async def observe_configured_founder_custody(settings, enrollment, *, primary, slot):
    """Private worker entry point. Caller supplies its existing primary read provider.
    Neither the website nor a client can select the network, generation, receiving coin or block.
    """
    if not settings.mainnet_founder_enrollment_only:
        raise ValueError("this observer belongs to the mainnet founder profile only")
    selection, _ = selected_mainnet_founder_release(settings, enrollment)
    prep = read_selected_preparation(settings.mainnet_founder_allocation_path, settings.mainnet_founder_allocation_hash, selection)
    await observe_selected_custody(_open_journal(enrollment, prep),
        trusted_preparation_hash=settings.mainnet_founder_allocation_hash, slot=slot, primary=primary)


async def observe_selected_custody(journal, *, trusted_preparation_hash, slot, primary, clock=time.time):
    """For the private observer only. The website cannot import an operator-supplied coin or height."""
    if type(journal) is not MainnetFounderPreparationStore or journal.preparation.manifest_hash != trusted_preparation_hash:
        raise ValueError("custody observation needs the selected mainnet preparation")
    if type(slot) is not int or slot not in (1, 2, 3):
        raise ValueError("invalid administrator slot")
    started = int(clock())
    try:
        state = (await primary.get_blockchain_state_primary())["blockchain_state"]["sync"]
        if state.get("synced") is not True or state.get("sync_mode") is not False:
            raise RuntimeError("primary Chia node has not completed sync")
        receipt = await verify_single_recipient(journal.preparation, slot,
            trusted_preparation_hash=trusted_preparation_hash, provider=primary)
    except (KeyError, TypeError, ValueError):
        journal.record_error(slot, "RECIPIENT_NOT_CONFIRMED", started)
        raise
    except (OSError, TimeoutError, RuntimeError):
        journal.record_error(slot, "NODE_UNAVAILABLE", started)
        raise
    journal.record_confirmation(receipt, int(clock()))


def acknowledgement_result(journal, slot, now):
    review = journal.review(now)
    row = review["recipients"][slot - 1]
    signatures = journal.signatures()
    for signed_slot, signature in signatures.items():
        journal.preparation.verify_acknowledgement(signed_slot, signature)
    prep = journal.preparation
    # These four destinations, their amounts, and this same manifest digest are shown to all three signers.
    allocation = dict(recipients=[dict(slot=a.slot, receivingVault=a.custody.launcher_id,
                          recipientPuzzle=a.sgt_owner_puzzle_hash, amountSGT=a.initial_sgt)
                          for a in prep.administrators],
                      reserve=dict(recipientPuzzle=prep.reserve_owner_puzzle_hash, amountSGT=review["reserveSupply"]),
                      totalSGT=review["totalSupply"])
    return dict(preparationManifest=prep.manifest_hash, allocation=allocation, administratorSlot=slot,
                receivingVault=row["recipientVault"], recipientPuzzle=row["recipientPuzzle"], amountSGT=row["amount"],
                confirmedHeight=row["confirmedHeight"] if row["confirmed"] else None,
                acknowledgedAt=row["acknowledgedAt"], acknowledgedCount=len(signatures),
                allThreeAcknowledged=set(signatures) == {1, 2, 3}, genesisAuthorized=False)


SettingsDep = Annotated[Settings, Depends(get_settings)]
StoreDep = Annotated[GenesisStore, Depends(get_genesis_store)]
SessionDep = Annotated[LaunchSession, Depends(require_launch_session)]


@router.post("/prepare")
def prepare(response: Response, settings: SettingsDep, store: StoreDep, session: SessionDep):
    response.headers["Cache-Control"] = "private, no-store"
    journal = consent_journal(settings, store, session)
    now = int(time.time())
    try:
        status = acknowledgement_result(journal, session.slot, now)
        fresh = journal.review(now)["recipients"][session.slot - 1]["confirmationFresh"]
    except (TypeError, ValueError, BadSignature, sqlite3.Error) as exc:
        raise HTTPException(503, detail="Your saved recipient review could not be verified.") from exc
    if status["acknowledgedAt"] is not None:
        return {**status, "typedData": None}
    if not fresh:
        raise HTTPException(409, detail="Your receiving vault is waiting for a fresh mainnet confirmation.")
    return {**status, **response_fields(journal.preparation.acknowledgement(session.slot))}


class MainnetRecipientAcknowledgement(RecipientAcknowledgement):
    signature: str = Field(pattern=r"^0x(?:[0-9a-fA-F]{130}|[0-9a-fA-F]{192})$")


@router.post("/acknowledge")
def acknowledge(body: MainnetRecipientAcknowledgement, response: Response, settings: SettingsDep, store: StoreDep, session: SessionDep):
    response.headers["Cache-Control"] = "private, no-store"
    journal = consent_journal(settings, store, session)
    if body.preparation_manifest != journal.preparation.manifest_hash:
        raise HTTPException(409, detail="The reviewed group of destinations changed. Open the current review.")
    try:
        now = int(time.time())
        try:
            acknowledgement_result(journal, session.slot, now)
        except (TypeError, ValueError, BadSignature) as exc:
            raise HTTPException(503, detail="Your saved recipient review could not be verified.") from exc
        journal.acknowledge(session.slot, body.signature, now)
        return acknowledgement_result(journal, session.slot, now)
    except (TypeError, ValueError, BadSignature) as exc:
        raise HTTPException(409, detail="Your signature must match this receiving vault and the complete selected allocation.") from exc
    except sqlite3.Error as exc:
        raise HTTPException(503, detail="Check your saved review before retrying.") from exc
