"""Exercise the production app factory and EventSource transport entirely in-process."""
import asyncio
import base64
import json
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import community
import runtime
from catalog import project
from identity import CUSTOMER_URL, VALUATION_ADMIN_URL


SITE = "https://solslot.com"
GENERATION = "0x" + "33" * 32
HOUSE = "house-1"
OTHER = "house-2"
ENTRY = dict(id="site", date="Dec 9, 2026", title="Site visit",
             detail="Inspection scheduled.", status="in-progress")


@pytest.fixture
def files(tmp_path, monkeypatch):
    db = tmp_path / "forum.db"
    key = tmp_path / "synthetic-key"
    catalog = tmp_path / "catalog.json"
    key.write_bytes(bytes(range(32)))
    projects = [
        project(dict(progressCollectionId=HOUSE, name="House One", milestones=[
            ENTRY, dict(ENTRY, id="plan", title="Next inspection", date="Next", status="upcoming")])),
        project(dict(progressCollectionId=OTHER, name="House Two")),
    ]
    catalog.write_text(json.dumps(projects))
    monkeypatch.setenv("COMMUNITY_GENERATION", GENERATION)
    monkeypatch.setenv("COMMUNITY_DB", str(db))
    monkeypatch.setenv("COMMUNITY_CATALOG", str(catalog))
    monkeypatch.setenv("COMMUNITY_ALIAS_KEY_FILE", str(key))
    monkeypatch.setenv("COMMUNITY_DESK_SESSION_URL", VALUATION_ADMIN_URL)
    # No external transport can be used, including if a route unexpectedly tries to sign in.
    async def forbidden(*args, **kwargs):
        pytest.fail("The public and signed-out paths must never send a session request")

    monkeypatch.setattr("identity._read", forbidden)
    return SimpleNamespace(db=db, key=key, catalog=catalog, projects=projects)


def test_factory_loads_approved_catalog_and_fails_closed_when_signed_out(files):
    app = runtime.application()
    assert files.db.is_file()
    with TestClient(app, base_url=SITE) as api:
        state = api.get(f"{community.PUBLIC}/{HOUSE}").json()
        assert state["revision"] == state["news"] == 0
        assert [(r["id"], r["date"]) for r in state["entries"]] == [
            ("plan", "Next"), ("site", "2026-12-09")]
        assert api.get(f"{community.MEMBERS}/{HOUSE}").json() == {"viewer": None}
        assert api.get(f"{community.DESK}/projects").status_code == 401
        assert api.get(f"{community.PUBLIC}/unlisted/events").status_code == 404
        assert api.get(f"{community.PUBLIC}/{HOUSE}/events",
                       headers={"Origin": "https://other.invalid"}).status_code == 403


@pytest.mark.parametrize("bad", ["relative", "duplicate", "linked", "short_key", "wrong_desk",
                                  "wrong_generation", "no_catalog", "no_key"])
def test_bad_factory_settings_never_open_a_journal(files, monkeypatch, bad):
    if bad == "relative":
        monkeypatch.setenv("COMMUNITY_DB", "relative.db")
    elif bad == "duplicate":
        monkeypatch.setenv("COMMUNITY_DB", str(files.catalog))
    elif bad == "linked":
        alias = files.db.parent / "same-file"
        alias.symlink_to(files.key)
        monkeypatch.setenv("COMMUNITY_DB", str(alias))
    elif bad == "short_key":
        files.key.write_bytes(bytes(31))
    elif bad == "wrong_desk":
        monkeypatch.setenv("COMMUNITY_DESK_SESSION_URL", CUSTOMER_URL)
    elif bad == "wrong_generation":
        monkeypatch.setenv("COMMUNITY_GENERATION", "mainnet")
    elif bad == "no_catalog":
        monkeypatch.delenv("COMMUNITY_CATALOG")
    elif bad == "no_key":
        monkeypatch.delenv("COMMUNITY_ALIAS_KEY_FILE")
    with pytest.raises((ValueError, RuntimeError, KeyError)):
        runtime.application()
    assert not files.db.exists()
    assert json.loads(files.catalog.read_text()) == files.projects
    assert files.key.read_bytes() == (bytes(range(32)) if bad != "short_key" else bytes(31))


def test_catalog_requires_stable_thread_targets():
    with pytest.raises(ValueError, match="stable ids"):
        project(dict(progressCollectionId=HOUSE, name="House One", milestones=[dict(ENTRY, id="")]))


def test_factory_connects_actual_identity_adapter_to_private_posting(files, monkeypatch):
    from identity import VAULT_COOKIE

    launcher = "0x" + "55" * 32
    calls = []

    async def verify(url, credential):
        assert url == CUSTOMER_URL
        assert credential == {"Cookie": VAULT_COOKIE + "=mock.session.example"}
        calls.append(url)
        now = int(time.time())
        return dict(schema="solslot.current-customer-session.v1", network="mainnet",
                    generationId=GENERATION, checkedAt=now, sessionExpiresAt=now + 120,
                    authType="evm", owner="0x" + "ab" * 20,
                    vault=dict(network="mainnet", generationId=GENERATION, vaultLauncherId=launcher))

    monkeypatch.setattr("identity._read", verify)
    with TestClient(runtime.application(), base_url=SITE) as api:
        path = f"{community.MEMBERS}/{HOUSE}"
        api.cookies.set(VAULT_COOKIE, "mock.session.example")
        viewer = api.get(path).json()
        result = api.post(path, headers={"Origin": SITE, "X-Community-Session": viewer["token"]},
                          json={"action": "question", "updateId": "site", "body": "Has it passed?"})
        assert result.status_code == 200
        assert result.json()["posts"][0]["author"] == viewer["viewer"]
        assert launcher not in result.text and viewer["token"] not in result.text
    with TestClient(runtime.application(), base_url=SITE) as second:
        result = second.get(f"{community.PUBLIC}/{HOUSE}").json()
        assert result["posts"][0]["body"] == "Has it passed?"
        assert result["news"] == 0 and result["revision"] == 1
        assert len(calls) == 2


def test_desk_uses_configured_authority_and_rechecks_before_each_edit(files, monkeypatch):
    owner = "0x" + "11" * 20
    claims = dict(scope="admin", generation_id=GENERATION, sub=owner,
                  authority_slot=1, auth_type="evm", exp=int(time.time()) + 60)
    part = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    auth = "Bearer mock." + part + ".example"
    checks = []

    async def verify(url, credential):
        assert url == VALUATION_ADMIN_URL and credential == {"Authorization": auth}
        checks.append(url)
        if len(checks) > 1:
            raise HTTPException(403)
        return {"active": True, "owner": owner, "authority_slot": 1}

    monkeypatch.setattr("identity._read", verify)
    with TestClient(runtime.application(), base_url=SITE) as api:
        path = f"{community.DESK}/{HOUSE}"
        h = {"Origin": SITE, "Authorization": auth}
        change = dict(action="publish", revision=0, entry=dict(ENTRY, date="2026-12-11"))
        first = api.post(path, headers=h, json=change)
        assert first.status_code == 200 and first.json()["news"] == 1
        assert api.post(path, headers=h, json=dict(change, revision=1)).status_code == 403
        public = api.get(f"{community.PUBLIC}/{HOUSE}")
        assert public.json()["revision"] == 1
        assert owner not in public.text and auth not in public.text and len(checks) == 2


async def listen(app, *, count, last=None):
    # HTTP test clients tend to buffer an indefinite stream. Drive the ASGI
    # interface directly so the test also verifies headers and peer disconnect.
    path = f"{community.PUBLIC}/{HOUSE}/events"
    headers = [(b"host", b"solslot.com"), (b"accept", b"text/event-stream")]
    if last is not None:
        headers.append((b"last-event-id", str(last).encode()))
    scope = dict(type="http", asgi={"version": "3.0", "spec_version": "2.3"},
                 http_version="1.1", method="GET", scheme="https", path=path,
                 raw_path=path.encode(), root_path="", query_string=b"", headers=headers,
                 server=("solslot.com", 443), client=("127.0.0.1", 1))
    closed, started = asyncio.Event(), False
    received = []

    async def receive():
        nonlocal started
        if not started:
            started = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await closed.wait()
        return {"type": "http.disconnect"}

    async def send(event):
        if event["type"] == "http.response.start":
            assert event["status"] == 200
            response = dict(event["headers"])
            assert response[b"content-type"].startswith(b"text/event-stream")
            assert response[b"x-accel-buffering"] == b"no"
            assert b"no-store" in response[b"cache-control"]
        elif event.get("body"):
            received.append(event["body"].decode())
            if len(received) == count:
                closed.set()

    await asyncio.wait_for(app(scope, receive, send), timeout=4)
    assert closed.is_set()
    return received


def test_eventsource_revisions_heartbeat_disconnect_and_reconnect(files, monkeypatch):
    app = runtime.application()
    writer = community.Store(files.db, files.projects, files.key.read_bytes())
    ticks = 0

    async def tick(seconds):
        nonlocal ticks
        assert seconds == 1
        ticks += 1
        assert ticks < 30, "The stream did not react to the revision or client disconnect."
        if ticks == 1:
            writer.change(OTHER, "other", {"action": "rate", "stars": 2})
        if ticks == 16:
            writer.change(HOUSE, "test-seat", dict(action="publish", revision=0, entry=dict(
                ENTRY, date="2026-12-10", title="Inspected", status="completed")), admin=True)
        if ticks == 17:
            writer.change(HOUSE, "test-member", dict(action="feedback", updateId="site",
                                                     body="Thank you for the update."))
        await asyncio.sleep(0.005)

    # Keep the real revision queries, response transport, journal and app middleware.
    monkeypatch.setattr(community, "asyncio", SimpleNamespace(to_thread=asyncio.to_thread, sleep=tick))
    assert asyncio.run(listen(app, count=4)) == [
        "id: 0\ndata: 0\n\n", ": heartbeat\n\n", "id: 1\ndata: 1\n\n", "id: 2\ndata: 2\n\n"]
    assert writer.state(HOUSE)["news"] == 1
    assert writer.state(OTHER)["revision"] == 1
    # A disconnected viewer refreshes from the latest revision, without receiving old post bodies.
    assert asyncio.run(listen(runtime.application(), count=1, last=1)) == ["id: 2\ndata: 2\n\n"]


def journal_mode(monkeypatch):
    monkeypatch.setenv("COMMUNITY_ALIAS_MODE", "journal")
    monkeypatch.setenv("COMMUNITY_SESSION_MODE", "loopback")
    monkeypatch.delenv("COMMUNITY_ALIAS_KEY_FILE")
    monkeypatch.delenv("COMMUNITY_DESK_SESSION_URL")


def test_new_journal_opaque_aliases_and_creator_persist_but_action_nonce_rotates(files, monkeypatch):
    from identity import VAULT_COOKIE, LOOPBACK_ADMIN_URL, LOOPBACK_CUSTOMER_URL
    import sqlite3
    journal_mode(monkeypatch)
    launcher = "0x" + "55" * 32
    owner = "0x" + "13" * 20
    public_cookie = "mock.session.example"
    admin_claims = dict(scope="admin", generation_id=GENERATION, sub=owner,
                        authority_slot=2, auth_type="evm", exp=int(time.time()) + 120)
    part = base64.urlsafe_b64encode(json.dumps(admin_claims).encode()).decode().rstrip("=")
    token = "Bearer mock." + part + ".example"

    async def verify(url, credential):
        if url == LOOPBACK_ADMIN_URL:
            assert credential == {"Authorization": token}
            return {"active": True, "owner": owner, "authority_slot": 2}
        assert url == LOOPBACK_CUSTOMER_URL
        assert credential == {"Cookie": VAULT_COOKIE + "=" + public_cookie}
        now = int(time.time())
        return dict(schema="solslot.current-customer-session.v1", network="mainnet", generationId=GENERATION,
                    authType="evm", owner=owner, checkedAt=now, sessionExpiresAt=now + 120,
                    vault=dict(network="mainnet", generationId=GENERATION, vaultLauncherId=launcher))

    monkeypatch.setattr("identity._read", verify)
    member = f"{community.MEMBERS}/{HOUSE}"
    desk = {"Origin": SITE, "Authorization": token}
    page = dict(action="savePage", slug="townhouse", revision=None, publish=False,
                profile=dict(name="Townhouse", location="City", type="House", status="Draft",
                             summary="Current plans", gallery=[], facts=[], risks=[]))
    with TestClient(runtime.application(), base_url=SITE) as first:
        first.cookies.set(VAULT_COOKIE, public_cookie)
        before = first.get(member).json()
        assert before["viewer"] != first.get(f"{community.MEMBERS}/{OTHER}").json()["viewer"]
        h = {"Origin": SITE, "X-Community-Session": before["token"]}
        assert first.post(member, headers=h, json=dict(action="rate", stars=4)).status_code == 200
        assert first.post(f"{community.DESK}/projects", headers=desk, json=page).status_code == 200
    with TestClient(runtime.application(), base_url=SITE) as second:
        second.cookies.set(VAULT_COOKIE, public_cookie)
        after = second.get(member).json()
        assert after["viewer"] == before["viewer"] and after["stars"] == 4
        assert after["token"] != before["token"]
        assert second.post(member, headers=h, json=dict(action="rate", stars=1)).status_code == 403
        h["X-Community-Session"] = after["token"]
        assert second.post(member, headers=h, json=dict(action="rate", stars=5)).json()["rating"]["count"] == 1
        assert second.get(f"{community.DESK}/townhouse", headers=desk).json()["page"]["draft"]
        published = second.post(f"{community.DESK}/projects", headers=desk, json=dict(page, revision=1, publish=True))
        assert published.json()["page"]["published"]

    reopened = community.Store(files.db, files.projects, None, alias_mode="journal", generation=GENERATION)
    assert "page" not in reopened.state("townhouse", "different-operator")
    with pytest.raises(HTTPException) as denied:
        reopened.save_page("different-operator", dict(page, revision=2))
    assert denied.value.status_code == 403
    with sqlite3.connect(files.db) as db:
        contents = "\n".join(db.iterdump())
        assert all(value not in contents for value in
                   (token, owner, launcher, public_cookie, before["token"], after["token"], "different-operator"))
        assert db.execute("SELECT COUNT(*) FROM private_aliases").fetchone()[0] == 3


def test_journal_cannot_change_mode_key_or_generation(files, monkeypatch):
    runtime.application()
    with pytest.raises(ValueError):
        community.Store(files.db, files.projects, bytes(32))
    journal_mode(monkeypatch)
    with pytest.raises(ValueError):
        runtime.application()
    new = files.db.parent / "new.db"
    monkeypatch.setenv("COMMUNITY_DB", str(new))
    runtime.application()
    with pytest.raises(ValueError):
        community.Store(new, files.projects, bytes(32))
    monkeypatch.setenv("COMMUNITY_GENERATION", "0x" + "41" * 32)
    with pytest.raises(ValueError):
        runtime.application()


def test_journal_mode_refuses_unmarked_existing_database(files, monkeypatch):
    import sqlite3
    with sqlite3.connect(files.db) as db:
        db.execute("CREATE TABLE projects(slug TEXT PRIMARY KEY, rev INTEGER, news INTEGER)")
    journal_mode(monkeypatch)
    with pytest.raises(ValueError, match="pre-existing"):
        runtime.application()


@pytest.mark.parametrize("setting", ["COMMUNITY_ALIAS_MODE", "COMMUNITY_SESSION_MODE",
                                     "COMMUNITY_DESK_SESSION_URL", "COMMUNITY_ALIAS_KEY_FILE"])
def test_explicit_modes_reject_mixed_configuration(files, monkeypatch, setting):
    journal_mode(monkeypatch)
    monkeypatch.setenv(setting, "wrong")
    with pytest.raises(RuntimeError):
        runtime.application()
    assert not files.db.exists()
