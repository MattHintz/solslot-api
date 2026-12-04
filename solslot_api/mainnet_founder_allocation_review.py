"""Read a founder's separately pinned mainnet receiving-vault proposal.

This page cannot acknowledge a choice, issue SGT, or change a receiving vault.
Enrollment establishes the daily key only. Return only the signed-in founder's
own proposed destination. A proposal does not establish live custody or payment.
"""
from pathlib import Path

from solslot_puzzles.generation_sgt import ADMINISTRATOR_GRANT, INITIAL_RESERVE, TOTAL_SGT

from .generation_preparation import MainnetGenerationPreparation
from .genesis_store import GenesisConflict
from .mainnet_founder_enrollment import mainnet_invitation, selected_mainnet_founder_release


def reviewed_allocation(settings, store, session):
    if (not settings.mainnet_founder_enrollment_only or session.setup or type(session.slot) is not int
            or session.slot not in (1, 2, 3) or not session.wallet
            or session.ceremony_id != store.generation_id or session.generation_id != store.generation_id):
        raise GenesisConflict("Sign in with the enrolled wallet for this mainnet ceremony.")
    selection, release_hash = selected_mainnet_founder_release(settings, store)
    ceremony = store.get(session.ceremony_id)
    if (ceremony["ceremony_id"] != session.ceremony_id or
            any(ceremony["draft"].get(k) != v for k,v in selection.items())):
        raise GenesisConflict("The selected production release changed.")
    path = settings.mainnet_founder_allocation_path
    pin = settings.mainnet_founder_allocation_hash

    def verified_enrollment(slot):
        row = store.get_invitation(session.ceremony_id, slot)
        consumed = row["consumed_at"]
        if (row["ceremony_id"] != session.ceremony_id or row["slot"] != slot
                or type(consumed) is not int or not row["created_at"] <= consumed <= row["expires_at"]):
            raise GenesisConflict("The founder's enrollment receipt could not be verified.")
        wallet = row["wallet_address"]
        message = mainnet_invitation(settings, store, row, wallet)
        from .native_admin_identity import verified
        signer = verified(message, row["enrollment_signature"])
        if (signer.address.lower() != wallet or signer.compressed_pubkey_hex.lower() != row["compressed_pubkey"]):
            raise GenesisConflict("The founder's enrollment signature differs from the saved wallet.")
        return wallet

    wallet = verified_enrollment(session.slot)
    if wallet != session.wallet.lower():
        raise GenesisConflict("Sign in with the enrolled wallet for this mainnet ceremony.")
    result = dict(network="mainnet", generationId=store.generation_id, releaseHash=release_hash,
                  administratorSlot=session.slot, enrolledWallet=wallet, plannedAllocationSGT=ADMINISTRATOR_GRANT,
                  plannedReserveSGT=INITIAL_RESERVE, totalPlannedSGT=TOTAL_SGT, canSubmit=False)
    if not path and not pin:
        return {**result, "status":"awaiting_reviewed_destinations", "proposedReceivingVault":None}, None
    prep = read_selected_preparation(path, pin, selection)
    for admin in prep.administrators:
        if admin.wallet != (wallet if admin.slot == session.slot else verified_enrollment(admin.slot)):
            raise GenesisConflict("The proposal differs from the enrolled administrators.")
    admin = prep.administrators[session.slot-1]
    return {**result, "status":"proposed_destination", "preparationHash":pin,
            "proposedReceivingVault":admin.custody.launcher_id, "proposedRecipientPuzzle":admin.sgt_owner_puzzle_hash,
            "consentRecordedByThisRead":False}, prep


def own_allocation_review(settings, store, session):
    review, _ = reviewed_allocation(settings, store, session)
    return review


def read_selected_preparation(path, pin, selection):
    """Bind the actual local plan to the selected release before any custody reads."""
    if not path or not pin or not Path(path).is_absolute():
        raise GenesisConflict("The mainnet allocation review is incomplete.")
    try:
        with Path(path).open('rb') as f:
            content = f.read(131073)
        if len(content) > 131072:
            raise ValueError()
        prep = MainnetGenerationPreparation.model_validate_json(content)
    except (OSError, ValueError) as exc:
        raise GenesisConflict("The mainnet allocation review is unavailable.") from exc
    if (prep.manifest_hash != pin or prep.generation_id != selection["generationId"]
            or prep.source_commits != selection["sourceShas"]):
        raise GenesisConflict("The proposed vaults do not match the selected release and allocation review.")
    return prep
