"""Offline regression coverage for coexisting Mainnet profiles. No keys or signer startup."""
from contextlib import closing
import sqlite3
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from solslot_api.generation_index import GenerationIndexStore
from solslot_api.generation_storage import GenerationStorageError, generation_path
from solslot_api.mainnet_confirmed_admin import allowed
from solslot_api.validator_app import _open_validator_ledger, create_validator_app
from solslot_api.validator_ledger import ValidatorLedger


GEN = '0x' + '12' * 32
ANCHOR = '0x' + '34' * 32


@pytest.mark.parametrize('identity,recovery,batch,expected', [
    (True, False, False, (422, 404, 404)),
    (True, True, False, (422, 422, 404)),
    (False, False, True, (404, 404, 422)),
    (True, False, True, (404, 404, 404)),
    (False, True, True, (404, 404, 404)),
    (False, False, False, (404, 404, 404)),
])
def test_mainnet_validator_scopes(identity, recovery, batch, expected):
    settings = SimpleNamespace(network='mainnet', generation_customer_identity_enabled=identity,
        generation_customer_identity_recovery_enabled=recovery, generation_sols_batch_enabled=batch)
    # Empty requests exercise the allowlist, stopping at validation before any handler runs.
    client = TestClient(create_validator_app(settings=settings))
    paths = ('identity/sign', 'identity/recover', 'primary-sols/sign')
    assert tuple(client.post('/v1/generation/' + p, json={}).status_code for p in paths) == expected
    assert client.post('/v1/generation/vault-card/settlement', json={}).status_code == 404


@pytest.mark.parametrize('batch', [True, False])
def test_mainnet_validator_journals_do_not_share_replay_state(tmp_path, batch):
    base = str(tmp_path / 'ledger.sqlite3')
    bound = generation_path(base, GEN)
    identity = SimpleNamespace(network='mainnet', ledger_db_path=base,
        deployment_generation_id=GEN, generation_sols_batch_enabled=False)
    orders = SimpleNamespace(network='mainnet', ledger_db_path=bound,
        deployment_generation_id=GEN, generation_sols_batch_enabled=True)
    first, other = (orders, identity) if batch else (identity, orders)
    with closing(_open_validator_ledger(first)) as ledger:
        assert ledger.path == bound and ledger.healthcheck()
    with pytest.raises(GenerationStorageError):
        _open_validator_ledger(other)
    with closing(_open_validator_ledger(first)) as retained:
        assert retained.healthcheck()


def test_explicit_connector_owns_binding_without_generation_overrides():
    with closing(ValidatorLedger(':memory:', _connector=sqlite3.connect)) as ledger:
        assert ledger.healthcheck()
    with pytest.raises(ValueError, match='single storage binding'):
        ValidatorLedger(':memory:', _connector=sqlite3.connect, network='mainnet', generation_id=GEN)


@pytest.mark.parametrize('batch', [True, False])
def test_mainnet_index_keeps_role_on_every_read_and_write(tmp_path, batch):
    path = str(tmp_path / 'index.sqlite3')
    store = GenerationIndexStore(path, GEN, ANCHOR, network='mainnet', sols_batch=batch)
    payload = dict(generationId=GEN, network='mainnet', checkedAt=100, active=False)
    store.save(payload, 100)
    with pytest.raises(GenerationStorageError):
        GenerationIndexStore(path, GEN, ANCHOR, network='mainnet', sols_batch=not batch)
    assert store.status(101, verified_in_process=True)['snapshot'] == payload
    with pytest.raises(ValueError):
        GenerationIndexStore(path, GEN, ANCHOR, network='testnet11', sols_batch=True)


def test_mainnet_admin_review_and_batch_routes():
    holder = '/admin/generation/consents/' + GEN + '/holder-ballots/prepare'
    orders = '/admin/generation/sols-batches/prepare'
    assert allowed('POST', holder) and not allowed('POST', holder, batch=True)
    assert allowed('POST', orders, batch=True) and not allowed('POST', orders)
    for batch in (False, True):
        assert allowed('GET', '/admin/generation/sunnymeade/readiness', batch=batch)
        assert not allowed('POST', '/admin/generation/sunnymeade/readiness', batch=batch)
