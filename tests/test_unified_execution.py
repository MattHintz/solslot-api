"""Local journal separation checks. No credentials, signers or network calls."""
from contextlib import closing, nullcontext
from itertools import combinations
import sqlite3
from types import SimpleNamespace

import pytest
from chia_rs.sized_bytes import bytes32

from solslot_api.generation_operations import GenerationOperationJournal, submit_saved_operation
from solslot_api.generation_storage import (
    GenerationStorageError, _payment_role, bind_generation, connect_generation_sqlite, generation_path,
)
from solslot_api.protocol_admission import admission_conditions
from solslot_api.protocol_funding_store import ProtocolFundingStore
from solslot_api.protocol_submission import ProtocolBundleSubmitter, ProtocolFeePolicy, ProtocolSubmissionError


GEN = "0x" + "a1" * 32
OTHER = "0x" + "b2" * 32
ROLES = [
    dict(founder_enrollment=True), dict(governance_ballot=True), dict(governance_consent=True),
    dict(allow_mainnet=True), dict(identity_role="validator"), dict(identity_role="stamp-fee"),
    *[dict(payment_role=r) for r in ("orders", "buyer-session", "kos-delivery", "fee-allocation")],
    *[dict(sols_batch_role=r) for r in ("orders", "settlements", "funding", "index", "validator")],
]


def test_mainnet_journals_keep_independent_markers():
    for role in ROLES:
        with closing(sqlite3.connect(":memory:")) as db:
            bind_generation(db, GEN, "mainnet", **role)
            before = list(db.iterdump())
            for other in ROLES:
                if other != role:
                    with pytest.raises(GenerationStorageError):
                        bind_generation(db, GEN, "mainnet", **other)
            bind_generation(db, GEN, "mainnet", **role)
            assert before == list(db.iterdump())


def test_journal_open_rejects_mixed_authority_before_migration():
    with closing(sqlite3.connect(":memory:")) as db:
        for a, b in combinations(ROLES, 2):
            if a.keys() != b.keys():
                with pytest.raises(GenerationStorageError):
                    bind_generation(db, GEN, "mainnet", **a, **b)
        assert not db.execute("SELECT 1 FROM sqlite_master").fetchall()


def test_card_context_cannot_relabel_worker_or_generation(tmp_path):
    path = str(tmp_path / "buyer.db")
    admission = SimpleNamespace(settings=SimpleNamespace(deployment_generation_id=GEN),
                                request_context=nullcontext)
    token = _payment_role.set(({path: "buyer-session"}, admission))
    try:
        for kwargs in (dict(generation_id=OTHER), dict(allow_mainnet=True),
                       dict(governance_ballot=True), dict(identity_role="validator"),
                       dict(sols_batch_role="orders")):
            with pytest.raises(GenerationStorageError):
                connect_generation_sqlite(path, **kwargs)
        with closing(connect_generation_sqlite(path, generation_id=GEN)) as db:
            bind_generation(db, GEN, "mainnet", payment_role="buyer-session")
    finally:
        _payment_role.reset(token)
    with pytest.raises(GenerationStorageError):
        connect_generation_sqlite(path, generation_id=GEN, generation_network="mainnet", allow_mainnet=True)


@pytest.mark.parametrize("batch", [True, False])
def test_restart_respects_generation_operation_and_funding_roles(tmp_path, batch):
    path = generation_path(str(tmp_path / "operations.db"), GEN)
    fees = generation_path(str(tmp_path / "fees.db"), GEN)
    customer = dict(generation_id=GEN, network="mainnet")
    sols = dict(mainnet_sols_generation=GEN)
    own, other = (sols, customer) if batch else (customer, sols)
    for _ in range(2):
        journal = GenerationOperationJournal(path, GEN, network="mainnet", sols_batch=batch)
        with pytest.raises(GenerationStorageError):
            GenerationOperationJournal(path, GEN, network="mainnet", sols_batch=not batch)
        with closing(ProtocolFundingStore(fees, **own)):
            with pytest.raises(GenerationStorageError):
                ProtocolFundingStore(fees, **other)
        for kind in ("PAUSE_NEW_OPERATIONS", "MINT_COLLECTION", "OPEN_PROPOSAL",
                     "CREATE_CUSTOMER_VAULT" if batch else "PRIMARY_SOLS_BATCH"):
            operation = SimpleNamespace(generation=bytes32.from_hexstr(GEN), kind=kind)
            with pytest.raises(ValueError, match="journal accepts only"):
                journal.prepare(operation, "fixture", 1, 10)
        assert journal.pending_ids() == []


def test_funding_profile_cannot_override_reviewed_network_or_journal():
    with pytest.raises(ValueError):
        ProtocolFundingStore(":memory:", generation_id=GEN, mainnet_sols_generation=GEN)
    with closing(ProtocolFundingStore(":memory:", mainnet_sols_generation=GEN)) as store:
        for batch, network in [(False, "mainnet"), (True, "testnet11")]:
            with pytest.raises(ValueError):
                ProtocolBundleSubmitter(provider=None, faucet=SimpleNamespace(network="mainnet"),
                    funding_store=store, mainnet_sols_batch=batch,
                    policy=ProtocolFeePolicy(enabled=True, native_admission_enabled=True,
                                              native_admission_network=network))
    for network, policy in [("testnet11", "testnet11"), ("mainnet", "testnet11")]:
        with pytest.raises(ProtocolSubmissionError):
            admission_conditions(None, 1, network, reviewed_network=policy, mainnet_sols_batch=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("batch", [False, True])
async def test_wrong_sender_is_rejected_before_selection(batch):
    kind = "PRIMARY_SOLS_BATCH" if batch else "CREATE_CUSTOMER_VAULT"
    status = dict(network="mainnet", kind=kind, stage="PREPARED")
    journal = SimpleNamespace(network="mainnet", sols_batch=batch, status=lambda _: status)
    sender = SimpleNamespace(mainnet_sols_batch=not batch, funding_store=None)
    with pytest.raises(ValueError, match="matching journal"):
        await submit_saved_operation(journal, "operation", sender, clock=lambda: 1,
                                     customer_network=None if batch else "mainnet")
