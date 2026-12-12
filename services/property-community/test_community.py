"""Offline tests with local SQLite journals and stub authentication, never a real session."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import re

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

if __package__:
    from . import community as service
else:
    import community as service


ORIGIN = "https://solslot.com"
A, B = "first-place", "second-place"
BASE = {"origin": ORIGIN, "sec-fetch-site": "same-origin"}
DESK = {**BASE, "x-test-desk": "yes"}
LEGACY = "/protocol-api/public/project-progress"


def update(title, **extra):
    return dict(title=title, detail="Framing inspection recorded.", date="2026-12-10",
                status="completed", **extra)


CATALOG = [
    {"id": A, "name": "First Place", "entries": [update("First", id="a1"), update("Next", id="a2")]},
    {"id": B, "name": "Second Place", "entries": [update("Open", id="b1")]},
]


class Stub:
    async def vault(self, request):
        actor = request.headers.get("x-test-member")
        if actor == "offline":
            raise HTTPException(503)
        return actor

    async def admin(self, request):
        if request.headers.get("x-test-desk") != "yes":
            raise HTTPException(401)
        return "private-seat-id"


@pytest.fixture
def store(tmp_path):
    return service.Store(tmp_path / "community.db", CATALOG, bytes(range(32)))


@pytest.fixture
def client(store):
    with TestClient(service.create(store, Stub()), base_url=ORIGIN) as api:
        yield api


def public(client, slug=A):
    response = client.get(f"{service.PUBLIC}/{slug}")
    assert response.status_code == 200
    assert "no-store" in response.headers["cache-control"]
    assert response.headers["x-content-type-options"] == "nosniff"
    return response.json()


def viewer(client, actor="private-alpha", slug=A):
    response = client.get(f"{service.MEMBERS}/{slug}", headers={"x-test-member": actor})
    assert response.status_code == 200 and "no-store" in response.headers["cache-control"]
    return response.json()


def headers(client, actor="private-alpha", slug=A):
    return {**BASE, "x-test-member": actor, "x-community-session": viewer(client, actor, slug)["token"]}


def contribute(client, action, *, slug=A, actor="private-alpha", status=200, **fields):
    result = client.post(f"{service.MEMBERS}/{slug}", json=dict(action=action, **fields),
                         headers=headers(client, actor, slug))
    assert result.status_code == status, result.text
    return result.json()


def desk(client, action, *, slug=A, status=200, **fields):
    fields.setdefault("revision", public(client, slug)["revision"])
    result = client.post(f"{service.DESK}/{slug}", json=dict(action=action, **fields), headers=DESK)
    assert result.status_code == status, result.text
    return result.json()


def test_catalog_visibility_and_separate_permissions(client):
    assert client.get(service.DESK + "/projects").status_code == 401
    assert client.get(service.DESK + "/projects", headers=DESK).json()["projects"] == [
        dict(id=c["id"], name=c["name"], publicUrl="/beta/"+c["id"]) for c in CATALOG]
    assert client.get(f"{service.MEMBERS}/{A}").json() == {"viewer": None}
    assert client.get(f"{service.DESK}/{A}", headers=headers(client)).status_code == 401
    assert client.post(f"{service.DESK}/{A}", headers=headers(client),
                       json=dict(action="publish", revision=0, entry=update("Review"))).status_code == 401
    assert client.post(f"{service.MEMBERS}/{A}", headers=DESK,
                       json=dict(action="rate", stars=5)).status_code == 401
    assert client.get(f"{service.MEMBERS}/{A}", headers={"x-test-member": "offline"}).status_code == 503
    for base in (service.PUBLIC, service.MEMBERS, service.DESK, LEGACY):
        assert client.get(f"{base}/unlisted", headers=DESK).status_code == 404
    assert public(client)["revision"] == 0


def test_pseudonyms_and_actions_bound_to_member_and_property(client, store):
    john, other, bob = viewer(client), viewer(client, slug=B), viewer(client, "private-beta")
    assert re.fullmatch(r"Vault [0-9A-F]{8}", john["viewer"])
    assert len({x["viewer"] for x in (john, other, bob)}) == 3
    assert len({x["token"] for x in (john, other, bob)}) == 3
    for token in ("", "wrong", other["token"], bob["token"]):
        h = {**headers(client), "x-community-session": token}
        assert client.post(f"{service.MEMBERS}/{A}", headers=h,
                           json=dict(action="rate", stars=3)).status_code == 403
    post = contribute(client, "feedback", body="  Helpful photos.  ", updateId=None)["posts"][0]
    assert post["author"] == john["viewer"] and post["body"] == "Helpful photos."
    desk(client, "reply", postId=post["id"], body="Thank you.")
    assert viewer(client)["viewer"] == john["viewer"]
    for body in [public(client), client.get(f"{service.DESK}/{A}", headers=DESK).json()]:
        assert all(s not in str(body) for s in ("private-alpha", "private-seat-id", john["token"]))
    with store.tx() as db:
        journal = "\n".join(db.iterdump())
        assert "private-alpha" not in journal and "private-seat-id" not in journal


def test_session_rollover_and_expiry(client, monkeypatch):
    class Clock:
        now = 18000

        @staticmethod
        def time():
            return Clock.now

    monkeypatch.setattr(service, "time", Clock)
    old = headers(client)
    Clock.now += 1800
    rate = dict(action="rate", stars=4)
    assert client.post(f"{service.MEMBERS}/{A}", headers=old, json=rate).status_code == 200
    Clock.now += 1800
    assert client.post(f"{service.MEMBERS}/{A}", headers=old, json=rate).status_code == 403
    assert public(client)["revision"] == 1


@pytest.mark.parametrize("field,value", [
    ("origin", None), ("origin", "https://another.invalid"), ("sec-fetch-site", "cross-site"),
    ("sec-fetch-site", "same-site"), ("host", "other.invalid"), ("content-type", "text/plain"),
])
def test_write_origin_checks(client, field, value):
    for path, h in [(service.MEMBERS, headers(client)), (service.DESK, DESK.copy())]:
        if value is None:
            h.pop(field)
        else:
            h[field] = value
        assert client.post(f"{path}/{A}", headers=h, json={}).status_code == 403
    assert public(client)["revision"] == 0


@pytest.mark.parametrize("header", ["origin", "sec-fetch-site", "x-community-session"])
def test_reject_ambiguous_headers(client, header):
    h = list(headers(client).items()) + [(header, "different")]
    result = client.post(f"{service.MEMBERS}/{A}", headers=h, json=dict(action="rate", stars=3))
    assert result.status_code in (400, 403)
    assert public(client)["revision"] == 0


@pytest.mark.parametrize("body,code", [
    (b"{", 422), (b'{"action":"rate","stars":1,"stars":5}', 400), (b"null", 422),
    (b" " * 12289, 413),
])
def test_reject_invalid_or_oversized_body(client, body, code):
    h = {**headers(client), "content-type": "application/json"}
    assert client.post(f"{service.MEMBERS}/{A}", headers=h, content=body).status_code == code
    assert public(client)["revision"] == 0


def test_update_edit_keeps_thread_and_news_separate_from_activity(client, store):
    initial = public(client)
    assert [e["id"] for e in initial["entries"]] == ["a2", "a1"]
    published = desk(client, "publish", entry=update("Site visit"))
    entry = published["entries"][0]
    question = contribute(client, "question", updateId=entry["id"], body="Is the inspection final?")
    assert question["revision"] == 2 and question["news"] == 1
    stale = desk(client, "publish", entry=update("Out of date"), revision=1, status=409)
    assert "detail" in stale and public(client) == question
    edited = desk(client, "publish", entry={**entry, "title": "Visit completed"})
    assert edited["revision"] == edited["news"] == 3
    assert len(edited["entries"]) == 3 and edited["posts"][0]["updateId"] == entry["id"]
    snapshot = client.get(f"{LEGACY}/{A}").json()
    assert snapshot == dict(entries=edited["entries"], revision=3)
    assert public(client, B)["news"] == 0
    restarted = service.Store(store.path, CATALOG, bytes(range(32)))
    assert restarted.state(A) == public(client)
    with store.tx() as db:
        audit = db.execute("SELECT rev,action,subject FROM audit ORDER BY rev").fetchall()
        assert [tuple(r) for r in audit] == [(1, "publish", entry["id"]), (3, "publish", entry["id"])]


def test_reports_hiding_and_restoring_a_thread(client):
    first = contribute(client, "question", updateId="a1", body="When is the next visit?")["posts"][0]
    reply = contribute(client, "reply", actor="private-beta", postId=first["id"], body="Also interested.")["posts"][0]
    assert reply["parentId"] == first["id"] and reply["updateId"] == "a1"
    contribute(client, "reply", postId=reply["id"], body="Too deep", status=409)
    official = desk(client, "reply", postId=first["id"], body="We will post a date.")["posts"][0]
    assert official["author"] == "Solslot team" and official["kind"] == "official"
    contribute(client, "report", postId=first["id"], actor="private-beta")
    assert all("reported" not in post and "hidden" not in post for post in public(client)["posts"])
    hidden = desk(client, "hide", postId=first["id"])
    assert hidden["posts"][-1]["reported"] and hidden["posts"][-1]["hidden"]
    assert public(client)["posts"] == []
    contribute(client, "reply", postId=first["id"], body="Unavailable", status=404)
    contribute(client, "report", postId=reply["id"], status=404)
    desk(client, "hide", postId=reply["id"])
    desk(client, "restore", postId=first["id"])
    assert [p["id"] for p in public(client)["posts"]] == [official["id"], first["id"]]
    desk(client, "restore", postId=reply["id"])
    assert len(public(client)["posts"]) == 3


def test_cross_property_references_cannot_read_or_mutate(client):
    first = contribute(client, "question", updateId="a1", body="Next steps?")["posts"][0]
    contribute(client, "question", slug=B, updateId="a1", body="Elsewhere", status=404)
    contribute(client, "reply", slug=B, postId=first["id"], body="Other", status=404)
    contribute(client, "report", slug=B, postId=first["id"], status=404)
    desk(client, "hide", slug=B, postId=first["id"], status=404)
    desk(client, "publish", slug=B, entry=update("Wrong project", id="a1"), status=404)
    assert public(client, B)["revision"] == 0 and public(client, A)["posts"] == [first]


def test_parallel_edit_is_a_single_commit(client, store):
    begin = Barrier(2)

    def publish(title):
        with TestClient(service.create(store, Stub()), base_url=ORIGIN) as peer:
            begin.wait(timeout=5)
            return peer.post(f"{service.DESK}/{A}", headers=DESK,
                             json=dict(action="publish", revision=0, entry=update(title))).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(publish, ["North", "South"])) == [200, 409]
    state = public(client)
    assert state["revision"] == state["news"] == 1 and len(state["entries"]) == 3
    with store.tx() as db:
        assert db.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 1


def test_rating_changes_and_removal_are_per_vault_and_property(client):
    assert public(client)["rating"] == dict(count=0, average=None)
    contribute(client, "rate", stars=1)
    contribute(client, "rate", stars=5)
    contribute(client, "rate", actor="private-beta", stars=2)
    assert viewer(client)["stars"] == 5 and viewer(client, slug=B)["stars"] == 0
    assert public(client)["rating"] == dict(count=2, average=3.5)
    assert public(client, B)["rating"] == dict(count=0, average=None)
    contribute(client, "rate", stars=0)
    assert public(client)["rating"] == dict(count=1, average=2)
    assert public(client)["news"] == 0


def test_abuse_limits_are_per_actor_across_properties(client, monkeypatch):
    for i in range(12):
        contribute(client, "feedback", slug=A if i % 2 else B, body=f"Thought {i}", updateId=None)
    contribute(client, "rate", stars=2, status=429)
    assert public(client)["revision"] == 6
    contribute(client, "rate", actor="private-beta", stars=2)
    now = service.time.time()
    monkeypatch.setattr(service, "time", type("Clock", (), {"time": staticmethod(lambda: now + 61)}))
    contribute(client, "rate", stars=3)
    assert public(client)["rating"] == dict(count=2, average=2.5)


@pytest.mark.parametrize("payload", [
    *[dict(action="rate", stars=v) for v in (True, -1, 6, "2", 3.5, None)],
    dict(action="publish", entry=update("Unauthorized"), revision=0),
    dict(action="question", body="Member", author="Solslot team", updateId=None),
    dict(action="feedback", body=" ", updateId=None),
    dict(action="question", body="a" * 801, updateId=None),
    dict(action="question", body="a\u202eb", updateId=None),
    dict(action="question", body="a\x00b", updateId=None),
])
def test_invalid_actions_roll_back(client, payload):
    contribute(client, **payload, status=422)
    assert public(client)["revision"] == 0


@pytest.mark.parametrize("field,value", [
    ("date", "Next"), ("date", "2026-02-29"), ("date", "20261210"), ("title", ""),
    ("detail", "a" * 1501), ("status", "guaranteed"), ("id", "not allowed"),
])
def test_rejected_publications_leave_no_news(client, field, value):
    desk(client, "publish", entry={**update("Visit"), field: value}, status=422)
    assert public(client)["news"] == 0


@pytest.mark.parametrize("entries", [
    [update("No identifier")],
    [update("First", id="same"), update("Second", id="same")],
])
def test_require_distinct_seed_ids(tmp_path, entries):
    with pytest.raises(ValueError):
        service.Store(tmp_path / "bad.db", [dict(id=A, name="Test", entries=entries)], bytes(range(32)))


def test_reviewed_listing_text_only(tmp_path):
    from catalog import project
    original = dict(progressCollectionId=A, name="House", summary="A house", status="Planned",
                    facts=[dict(label="Bedrooms", value="3")], terms={"protected": True},
                    scope=[dict(title="Roof", detail="Repairs planned", galleryImage="roof.webp")])
    assert "details" not in project(original)
    catalog = [project(original, editable=True), CATALOG[1]]
    def reopen():
        return service.Store(tmp_path / "db", catalog, bytes(range(32)))
    with TestClient(service.create(reopen(), Stub()), base_url=ORIGIN) as api:
        path = service.DESK + "/" + A
        before = public(api)
        assert "details" not in before
        listing = api.get(path, headers=DESK).json()["details"]
        assert listing["scope"] == [{"title": "Roof", "detail": "Repairs planned"}]
        assert "terms" not in listing
        edited = dict(listing, status=" Work started ", summary="Scaffolding in place.")
        edited["facts"][0]["value"] = "4"
        edited["scope"][0]["detail"] = "Installing shingles."
        change = dict(action="editDetails", revision=0, details=edited)
        assert api.post(path, json=change, headers=BASE).status_code == 401
        assert api.post(service.MEMBERS + "/" + A, json=change, headers=headers(api)).status_code == 422
        assert api.post(service.DESK + "/" + B, json=change, headers=DESK).status_code == 403
        for override in [dict(terms={}), dict(location="Elsewhere"), dict(risks=[]), dict(gallery=[]),
                         dict(summary=" "), dict(status="a"*81), dict(facts=[]), dict(scope=None),
                         dict(scope=[dict(title="Other", detail="Changed")]),
                         dict(scope=[dict(title="Roof", detail="Text", galleryImage="x")])]:
            command = dict(change, details=dict(edited, **override))
            assert api.post(path, json=command, headers=DESK).status_code == 422
        assert public(api) == before
        assert api.post(path, json=change, headers=DESK).status_code == 200
        assert api.post(path, json=change, headers=DESK).status_code == 409
        after = public(api)
        assert after["details"] == dict(edited, status="Work started")
        assert after["revision"] == 1 and after["detailsUpdated"]
        assert after["news"] == before["news"] and after["entries"] == before["entries"]
        assert "details" not in public(api, B)
    store = reopen()
    assert store.state(A) == after
    store.change(A, "another-seat", dict(action="publish", revision=1, entry=update("New post")), True)
    assert store.state(A)["details"] == after["details"]
    assert store.state(A)["news"] == 2
