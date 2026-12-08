"""Scheduled collection valuations use the confirmed vote length and separate NAV lifetime."""
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_registry import PauseScope
from solslot_puzzles.generation_statutes import GenerationStatutes
from solslot_puzzles.property_registry_driver import canonicalise_property_id
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute
from .generation_deed_swap import current_collections


def scheduled_governance(governance):
    # The existing kernel predates the optional revision field.
    revision = getattr(governance, 'kernel_revision', 1)
    if type(revision) is not int or revision not in (1, 2, 3, 4):
        raise ValueError('unsupported collection governance revision')
    return revision in (2, 3, 4)


def usable_window(record, statutes, *, now, voting_seconds):
    record.validate()
    if record.valid_until - record.valid_after > statutes.economic_parameters().nav_validity_seconds:
        raise ValueError('collection valuation exceeds the governed NAV lifetime')
    if now + voting_seconds >= record.valid_until:
        raise ValueError('collection valuation will have expired before the selected vote can finish')


def mint_valuation(chain, dossier, *, now, voting_seconds=None, before_vote):
    """Check the exact pre-applied record against the immutable dossier for a new edition."""
    gov = chain.governance.state
    if not scheduled_governance(gov):
        if getattr(dossier, "sols_swap_valuation", None) is not None:
            raise ValueError("this generation does not support a sealed swap schedule")
        return None
    schedule = dossier.sols_swap_valuation
    if schedule is None:
        raise ValueError('seal the collection swap valuation and dates before preparing its mint')
    if chain.registry.state.pause_mask & (PauseScope.MINT | PauseScope.NEW_OFFERS):
        raise ValueError('mint or collection exchange is paused')
    histories = [history for history in chain.economic_components.values()
                 if isinstance(history.state, GenerationStatutes)]
    if len(histories) != 1:
        raise ValueError('a single confirmed collection statutes authority is required')
    history, = histories
    statutes = history.state
    if (statutes.generation != bytes32.from_hexstr(dossier.generation_id)
            or statutes.governance_id != gov.sgt.governance_launcher_id
            or statutes.component() not in chain.registry.state.components):
        raise ValueError('collection statutes authority differs from the mint generation')
    record = CollectionStatute(canonicalise_property_id(dossier.collection_id), int(schedule.nav_micro_usd),
                               int(schedule.allocation_ceiling_micro_usd), schedule.nav_version,
                               schedule.valid_after, schedule.valid_until, 1).validate()
    if record not in current_collections(history):
        raise ValueError('sealed collection swap valuation differs from the confirmed approved record')
    duration = gov.proposal_duration(voting_seconds) if before_vote else 0
    usable_window(record, statutes, now=now, voting_seconds=duration)
    return record
