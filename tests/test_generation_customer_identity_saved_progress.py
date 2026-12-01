"""An authenticated receipt read may explain old progress but never authorize a spend."""
from dataclasses import dataclass
from hashlib import sha256
from types import SimpleNamespace

import pytest

from solslot_api.credential_ledger import CredentialLedger
from solslot_api.generation_customer_identity_context import CurrentCustomerIdentityProfile
from solslot_api.generation_customer_identity_routes import saved_stamp_recovery_available
from solslot_api.generation_customer_identity_runtime import CurrentCustomerIdentityRuntime
from tests.test_generation_customer_identity_context import profile


def h(digit):
    return '0x' + digit * 64


@dataclass
class SavedCheck:
    service: CurrentCustomerIdentityRuntime
    launcher: str
    owner: SimpleNamespace
    receipt: dict
    snapshot: dict
    previous: CurrentCustomerIdentityProfile
    now: int

    def read(self):
        return self.service.read_saved_progress(self.launcher, self.owner)


@pytest.fixture
def saved(tmp_path, monkeypatch):
    import solslot_api.credential_ledger as ledgers
    import solslot_api.generation_customer_context as context
    doc, bindings = profile()
    previous = CurrentCustomerIdentityProfile.model_validate(doc)
    file = tmp_path / 'prior.json'
    file.write_text(previous.model_dump_json(by_alias=True))
    doc['acceptedProofVersions'].append('0.22.0')
    current = CurrentCustomerIdentityProfile.model_validate(doc)
    now = 2_000_000
    settings = SimpleNamespace(network='testnet11', deployment_generation_id=current.generation_id,
        alpha_writes_enabled=False, zkpassport_base_evm_rpc_url='https://example.invalid',
        generation_customer_identity_previous_profile_path=str(file),
        generation_customer_identity_previous_profile_hash='0x' + sha256(file.read_bytes()).hexdigest())
    settings.model_copy = lambda *, update: SimpleNamespace(**{**vars(settings), **update})
    launcher, registration, bridge = h('1'), h('2'), previous.bridge_coins[0]
    owner = SimpleNamespace(owner_key='0x' + '11' * 20, auth_type='evm')
    snapshot = dict(generationId=current.generation_id, registrationId=registration, owner=owner.owner_key,
        authType=owner.auth_type, checkedAt=now, vault={'identityVerified': False})
    monkeypatch.setattr(context, 'current_customer_launch_bindings', lambda *a, **k: bindings)
    monkeypatch.setattr(ledgers, 'time', SimpleNamespace(time=lambda: now))
    service = CurrentCustomerIdentityRuntime.__new__(CurrentCustomerIdentityRuntime)
    service.settings = settings
    service.clock = lambda: now
    service.customers = SimpleNamespace(index=object(), current_vault_snapshot=lambda _: snapshot)
    service.profile = lambda: current
    service.ledger = CredentialLedger(':memory:')
    service.funding_store = service.fee_submitter = service.authority = None
    fields = dict(vaultLauncherId=launcher, network='testnet11', policyVersion=2, bridgePolicyHash=previous.bridge_policy_hash,
        bridgeParentId=bridge.parent_id, bridgeCoinId=bridge.coin_id, bridgeAmount=1)
    reserved = dict(**fields, createdAt=now, updatedAt=now, status='reserved',
        identityDeployment={'schema':'solslot.current-customer-enrollment-binding.v1', 'generationId':current.generation_id,
                            'registrationId':registration, 'identityProfileHash':previous.commitment})
    service.ledger.reserve_enrollment(record=reserved, owner_key=owner.owner_key)
    receipt = dict(**fields, generationId=current.generation_id, identityProfileHash=previous.commitment,
        proofTimestamp=now, evmTxHash=h('3'), scopedNullifier=h('4'), evmConfirmedBlockIndex=123,
        identityAttestRoot=h('5'), attestationLeafHash=h('6'), attestationProof={'bitpath':0,'siblings':[]})
    service.ledger.record_evm_event(record={**reserved, 'status':'evm_confirmed','receipt':receipt}, owner_key=owner.owner_key,
        transaction_hash=receipt['evmTxHash'], scoped_nullifier=receipt['scopedNullifier'], bridge_coin_id=bridge.coin_id, block_number=123)
    try:
        yield SavedCheck(service, launcher, owner, receipt, snapshot, previous, now)
    finally:
        service.ledger.close()


def test_pinned_progress_is_read_only_and_cannot_show_recovery_or_start_signing(saved):
    record = saved.read()
    assert record['stampRecoveryState'] == 'AWAITING_STAMP_AUTHORIZATION'
    assert record['status'] == 'evm_confirmed'
    saved.service.settings.generation_customer_identity_recovery_enabled = True
    assert not saved_stamp_recovery_available(saved.service, saved.service.settings, saved.launcher, record, saved.owner)
    with pytest.raises(ValueError, match='CURRENT_ID_PREVIOUS_IN_FLIGHT_REQUIRES_REVIEW'):
        saved.service.cached(saved.launcher)
    assert 'stampRecoveryState' not in saved.service.ledger.get_enrollment(saved.launcher)


@pytest.mark.parametrize('days,unpinned,expected', [(19,True,'FRESH_PROOF_REQUIRED'),
    (19,False,'FRESH_PROOF_REQUIRED'), (3,True,'PREVIOUS_IN_FLIGHT_REQUIRES_REVIEW')])
def test_expiration_is_an_owner_scoped_notice_and_never_reopens_an_enrollment(saved, days, unpinned, expected):
    if unpinned:
        record = saved.service.ledger.get_enrollment(saved.launcher)
        record['identityDeployment']['identityProfileHash'] = record['receipt']['identityProfileHash'] = h('a')
        saved.service.ledger.update_enrollment(record, expected_statuses={'evm_confirmed'})
    retained = saved.service.ledger.get_enrollment(saved.launcher)
    saved.service.clock = lambda: saved.now + days * 86400
    with pytest.raises(ValueError, match='CURRENT_ID_' + expected):
        saved.read()
    assert saved.service.ledger.get_enrollment(saved.launcher) == retained


@pytest.mark.parametrize('column,value', [('status','reserved'), ('network','foreign'), ('policy_version',3),
    ('owner_key',h('b')), ('bridge_coin_id',h('c'))])
def test_independent_reservation_metadata_must_match_even_with_a_matching_event(saved, column, value):
    saved.service.ledger._conn.execute(f'UPDATE enrollments SET {column}=? WHERE vault_launcher_id=?', (value, saved.launcher))
    with pytest.raises(ValueError, match='CURRENT_ID_PREVIOUS_IN_FLIGHT_REQUIRES_REVIEW'):
        saved.read()


@pytest.mark.parametrize('field,value', [('scopedNullifier',None),('bridgeCoinId',h('7')),
    ('proofTimestamp',2_000_001),('policyVersion',3),('evmConfirmedBlockIndex',True),
    ('evmTxHash',h('8')),('attestationLeafHash','malformed'),('genesisArtifactHash',h('9'))])
def test_malformed_or_foreign_saved_receipt_is_not_resumable(saved, field, value):
    record = saved.service.ledger.get_enrollment(saved.launcher)
    record['receipt'][field] = value
    saved.service.ledger.update_enrollment(record, expected_statuses={'evm_confirmed'})
    with pytest.raises(ValueError, match='CURRENT_ID_PREVIOUS_IN_FLIGHT_REQUIRES_REVIEW'):
        saved.read()


@pytest.mark.parametrize('field,value', [('registrationId',h('c')), ('generationId',h('d')), ('authType','chia_bls'),
    ('owner','0x'+'aa'*20)])
def test_changed_owner_session_or_registration_cannot_access_prior_progress(saved, field, value):
    saved.snapshot[field] = value
    with pytest.raises(ValueError, match='CURRENT_ID_PREVIOUS_IN_FLIGHT_REQUIRES_REVIEW'):
        saved.read()


def test_late_stamp_or_recently_indexed_event_blocks_restart_notice(saved):
    saved.service.clock = lambda: saved.now + 19 * 86400
    db = saved.service.ledger._conn
    db.execute('UPDATE evm_events SET recorded_at=?', (int(saved.service.clock()),))
    with pytest.raises(ValueError, match='CURRENT_ID_PREVIOUS_IN_FLIGHT_REQUIRES_REVIEW'):
        saved.read()
    db.execute('UPDATE evm_events SET recorded_at=?', (saved.now,))
    db.execute("""INSERT INTO enrollment_stamp_attempts(vault_launcher_id,claim_hash,claim_json,expected_coin_json,created_at,updated_at)
        VALUES(?,?,?,?,?,?)""", (saved.launcher,h('a'),'{}','{}',saved.now,saved.now))
    with pytest.raises(ValueError, match='CURRENT_ID_PREVIOUS_IN_FLIGHT_REQUIRES_REVIEW'):
        saved.read()


@pytest.mark.parametrize('status', ['stamp_pending', 'receipt_syncing'])
def test_saved_chia_progress_stays_read_only_even_after_proof_is_old(saved, status):
    record = saved.service.ledger.get_enrollment(saved.launcher)
    record['status'] = status
    saved.service.ledger.update_enrollment(record, expected_statuses={'evm_confirmed'})
    saved.service.clock = lambda: saved.now + 19 * 86400
    progress = saved.read()
    assert progress['stampRecoveryState'] == 'AWAITING_STAMP_RECONCILIATION'
    assert progress['status'] == status and progress['receipt'] == saved.receipt
