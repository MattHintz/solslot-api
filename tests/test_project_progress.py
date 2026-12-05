import time
import pytest
from pydantic import ValidationError
from fastapi import FastAPI
from fastapi.testclient import TestClient
from solslot_api.admin_auth import AdminClaims, require_admin_jwt
from solslot_api.collection_endpoints import router
from solslot_api.collection_store import CollectionStore, CollectionConflict, CollectionNotFound, get_collection_store
from solslot_api.config import Settings, get_settings
from solslot_api.project_progress import ProgressFeed


def post(id='permit', published=False):
    return dict(id=id, date='2026-12-02', title='Permit issued', detail='Residential addition permit issued.', status='completed', published=published)


@pytest.fixture
def store(tmp_path):
    obj = CollectionStore(tmp_path / 'progress.db')
    for id in ['SUNNY', 'OTHER']:
        obj.create(collection_id=id, title=id, owner_subject='0xowner', owner_auth_type='evm')
    yield obj
    obj.close()


def test_private_draft_publication_and_withdrawal(store):
    initial = store.get('SUNNY')
    saved = store.save_project_progress('SUNNY', dict(revision=0, entries=[post()]), '0xadmin')
    assert saved['revision'] == 1
    with pytest.raises(CollectionNotFound):
        store.project_progress('sunny', public=True)
    published = store.save_project_progress('SUNNY', dict(revision=1, entries=[post(published=True)]), '0xadmin')
    public = store.project_progress('sunny', public=True)
    assert public['entries'][0]['title'] == 'Permit issued'
    assert 'published' not in public['entries'][0]
    assert 'revision' not in public
    with pytest.raises(CollectionNotFound):
        store.project_progress('OTHER', public=True)
    assert store.get('SUNNY')['revision'] == initial['revision']
    assert store.get('SUNNY')['dossier'] == initial['dossier']
    store.save_project_progress('SUNNY', dict(revision=published['revision'], entries=[post()]), '0xadmin')
    with pytest.raises(CollectionNotFound):
        store.project_progress('SUNNY', public=True)
    audit = store._conn.execute("SELECT actor_subject, details_json FROM property_collection_audit_events WHERE action='PROJECT_PROGRESS_SAVED'").fetchall()
    assert len(audit) == 3
    assert audit[-1]['actor_subject'] == '0xadmin'
    assert 'previous' in audit[-1]['details_json']


def test_stale_save_conflict_and_idempotent_retry(store):
    body = dict(revision=0, entries=[post(published=True)])
    one = store.save_project_progress('SUNNY', body, '0xadmin')
    assert store.save_project_progress('SUNNY', body, '0xadmin') == one
    with pytest.raises(CollectionConflict):
        store.save_project_progress('SUNNY', dict(revision=0, entries=[post('different')]), '0xadmin')
    assert store.project_progress('SUNNY')['entries'] == one['entries']


def test_data_persists_after_reopen(store):
    store.save_project_progress('SUNNY', dict(revision=0, entries=[post(published=True)]), '0xadmin')
    other = CollectionStore(store.path)
    try:
        assert other.project_progress('SUNNY', public=True)['entries'][0]['id'] == 'permit'
    finally:
        other.close()


@pytest.mark.parametrize('entry', [post() | {'date':'bad'}, post() | {'title':'   '}, post() | {'detail':'x'*4001}, post() | {'status':'approved'}, post() | {'url':'https://unwanted.test'}])
def test_invalid_posts_rejected(entry):
    with pytest.raises(ValidationError):
        ProgressFeed.model_validate(dict(revision=0, entries=[entry]))


def test_duplicate_ids_rejected():
    with pytest.raises(ValidationError):
        ProgressFeed.model_validate(dict(revision=0, entries=[post(), post()]))


def test_http_auth_and_feature_gate(store, monkeypatch):
    monkeypatch.setattr("solslot_api.admin_auth._effective_admin_allowlist", lambda settings: {"0xadmin"})
    app = FastAPI(); app.include_router(router)
    settings = Settings(runtime_environment='test', collection_metadata_enabled=True, admin_db_path=str(store.path))
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_collection_store] = lambda: store
    with TestClient(app) as client:
        assert client.get('/admin/collections/SUNNY/progress').status_code == 401
        assert client.put('/admin/collections/SUNNY/progress', json=dict(revision=0,entries=[])).status_code == 401
        now = int(time.time())
        app.dependency_overrides[require_admin_jwt] = lambda: AdminClaims(sub='0xadmin', auth_type='evm', iat=now, exp=now+300)
        result = client.put('/admin/collections/SUNNY/progress', json=dict(revision=0,entries=[post(published=True)]))
        assert result.status_code == 200
        app.dependency_overrides.pop(require_admin_jwt)
        result = client.get('/public/project-progress/sunny')
        assert result.status_code == 200
        assert result.headers['cache-control'] == 'no-store'
        settings.collection_metadata_enabled = False
        assert client.get('/public/project-progress/sunny').status_code == 503
