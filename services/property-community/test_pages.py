"""Offline integration checks for the authenticated property editor and public previews."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import base64
import json
import re
from threading import Barrier

from fastapi import HTTPException
from fastapi.testclient import TestClient
from PIL import Image
import pytest
import community

ORIGIN = "https://solslot.com"
SLUG = "green-street"
PAGE = "/property-community/pages/" + SLUG
POSTS = "/property-community/" + SLUG
LIST = "/desk-community/projects"
DESK = "/desk-community/" + SLUG
CREATOR = {"origin": ORIGIN, "x-test": "creator-example"}
OTHER = {"origin": ORIGIN, "x-test": "another-example"}
PROFILE = dict(name="Green Street", location="Nashville", type="Renovation",
               status="Preview", summary="A two-bedroom renovation.", gallery=[], facts=[], risks=[])
CATALOG = [dict(id="static-hill", name="Hill House")]


class Auth:
    async def vault(self, request):
        return "member-example"

    async def admin(self, request):
        if not request.headers.get("x-test"):
            raise HTTPException(401)
        return request.headers["x-test"]


@pytest.fixture
def store(tmp_path):
    return community.Store(tmp_path / "local.db", CATALOG, bytes(range(32)))


@pytest.fixture
def api(store):
    with TestClient(community.create(store, Auth()), base_url=ORIGIN) as client:
        yield client


def image(fmt="PNG", dimensions=(48, 32)):
    buf = BytesIO()
    exif = Image.Exif()
    exif[0x010E] = "private-metadata"
    exif[0x0112] = 6
    Image.new("RGB", dimensions, "blue").save(buf, fmt, exif=exif)
    return f"data:image/{fmt.lower()};base64," + base64.b64encode(buf.getvalue()).decode()


def photo(src):
    return dict(title="Front", src=src, alt="Blue front door", kind="Site photo")


def save(api, revision=None, publish=False, *, slug=SLUG, headers=CREATOR, code=200, **fields):
    payload = dict(action="savePage", slug=slug, revision=revision, publish=publish,
                   profile={**PROFILE, **fields})
    result = api.post(LIST, headers=headers, json=payload)
    assert result.status_code == code, result.text[:240]
    return result.json()


def test_draft_edit_publish_community_and_reopen(api, store):
    save(api, headers={}, code=401)
    save(api, headers={"x-test": CREATOR["x-test"]}, code=403)
    save(api, slug="static-hill", code=409)
    assert "page" not in api.get("/desk-community/static-hill", headers=CREATOR).json()
    assert api.get("/property-community/pages/static-hill").status_code == 404
    row = save(api)
    assert row["page"] == dict(profile=PROFILE, published=False, draft=True)
    assert row["revision"] == 1 and row["project"] == SLUG
    assert api.get(DESK, headers=CREATOR).json() == row
    initial = api.get(LIST, headers=CREATOR).json()["projects"]
    assert initial[0]["publicUrl"] == "/beta/static-hill"
    assert initial[1] == {"id": SLUG, "name": PROFILE["name"]}
    assert len(api.get(LIST, headers=OTHER).json()["projects"]) == 1
    save(api, code=409)
    save(api, 1, True, headers=OTHER, code=403)
    assert api.get(DESK, headers=OTHER).status_code == 404
    for path in (PAGE, POSTS, POSTS + "/events", community.MEMBERS + "/" + SLUG,
                 "/protocol-api/public/project-progress/" + SLUG):
        assert api.get(path).status_code == 404
    milestone = dict(title="Inspection", detail="Survey complete.", date="2026-12-10", status="completed")
    response = api.post(DESK, headers=CREATOR, json=dict(action="publish", revision=1, entry=milestone))
    assert response.status_code == 200 and response.json()["page"]["draft"]
    assert api.get(PAGE).status_code == 404
    save(api, 1, True, code=409)
    live = save(api, 2, True)
    assert live["page"]["published"] and not live["page"]["draft"]
    assert api.get(LIST, headers=CREATOR).json()["projects"][1]["publicUrl"] == "/properties/" + SLUG
    public = api.get(PAGE).json()
    assert public["progressCollectionId"] == SLUG and public["discussionTag"] == "solslotgreen_street"
    assert public["share"]["image"] == "" and public["updated"]
    assert set(public) == {*PROFILE, "updated", "share", "progressCollectionId", "discussionTag"}
    discussion = api.get(POSTS).json()
    assert discussion["entries"][0]["title"] == "Inspection"
    edit = save(api, 3, name="Private new name")
    assert edit["page"]["draft"] and edit["page"]["published"]
    assert api.get(PAGE).json() == public and api.get(POSTS).json() == discussion
    assert store.revision(SLUG) == 3
    assert "Private new name" not in api.get(DESK, headers=OTHER).text
    assert api.post(DESK, headers=OTHER, json=dict(action="publish", revision=4,
                                                  entry=milestone)).status_code == 403
    restarted = community.Store(store.path, CATALOG, bytes(range(32)))
    assert restarted.state(SLUG, CREATOR["x-test"]) == edit
    assert restarted.published(SLUG) == public
    save(api, 4, True, name="Edited")
    assert restarted.published(SLUG)["name"] == "Edited"
    with pytest.raises(ValueError):
        community.Store(store.path, [dict(id=SLUG, name="Collision")], bytes(range(32)))


def test_other_admin_can_moderate_but_cannot_edit(api, store):
    save(api, publish=True)
    posted = store.change(SLUG, "member-example", dict(action="feedback", body="Example", updateId=None))
    target = posted["posts"][0]["id"]
    save(api, posted["revision"], True, headers=OTHER, code=403)
    hidden = api.post(DESK, headers=OTHER, json=dict(action="hide", revision=posted["revision"], postId=target))
    assert hidden.status_code == 200 and "page" not in hidden.json()
    assert api.get(POSTS).json()["posts"] == []
    assert len(api.get(LIST, headers=OTHER).json()["projects"]) == 1


def test_public_version_changes_only_when_public_profile_changes(api, store):
    assert "profileVersion" not in api.get("/property-community/static-hill").json()
    save(api, publish=True, summary="A façade update.")
    initial = api.get(POSTS).json()
    version = initial["profileVersion"]
    canonical = json.dumps(api.get(PAGE).json(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert version == sha256(canonical.encode()).hexdigest()
    assert set(initial) == {"project", "revision", "news", "entries", "posts", "rating", "profileVersion"}
    save(api, 1, False, summary="Unpublished note")
    assert api.get(POSTS).json() == initial
    store.change(SLUG, "example", dict(action="question", body="Progress?", updateId=None))
    assert api.get(POSTS).json()["profileVersion"] == version
    save(api, 3, True, summary="Visible update")
    assert api.get(POSTS).json()["profileVersion"] != version


@pytest.mark.parametrize("fmt", ["PNG", "JPEG", "WEBP"])
def test_encoded_photos_are_private_until_publication_and_per_property(api, store, fmt):
    uploaded = image(fmt)
    initial = save(api, gallery=[photo(uploaded)])
    gallery = initial["page"]["profile"]["gallery"]
    src = gallery[0]["src"]
    assert re.fullmatch(community.PUBLIC + "/media/" + SLUG + r"/[a-f0-9]{64}\.webp", src)
    assert api.get(src).status_code == 404
    private = src.replace(community.PUBLIC, community.DESK)
    assert api.get(private).status_code == 401
    assert api.get(private, headers=OTHER).status_code == 404
    preview = api.get(private, headers=CREATOR)
    assert preview.status_code == 200 and "no-store" in preview.headers["cache-control"]
    assert sha256(preview.content).hexdigest() in src
    with Image.open(BytesIO(preview.content)) as clean:
        assert clean.format == "WEBP" and not clean.getexif()
        assert clean.size == (32, 48)
    assert b"private-metadata" not in preview.content
    save(api, 1, True, gallery=gallery)
    assert api.get(PAGE).json()["share"]["image"] == ORIGIN + src
    published = api.get(src)
    assert published.content == preview.content and published.headers["content-type"] == "image/webp"
    assert "immutable" in published.headers["cache-control"]
    save(api, slug="third-home", gallery=gallery, code=422)
    save(api, slug="third-home", gallery=[photo(src.replace(SLUG, "third-home"))], code=422)
    assert len(api.get(LIST, headers=CREATOR).json()["projects"]) == 2
    second = save(api, 2, gallery=[photo(image("PNG", (96, 32)))])
    other = second["page"]["profile"]["gallery"][0]["src"]
    assert api.get(other).status_code == 404
    assert api.get(src).status_code == 200
    assert api.get(PAGE).json()["gallery"][0]["src"] == src
    with store.tx() as db:
        rows = db.execute("SELECT actor,payload FROM audit ORDER BY rev").fetchall()
        assert len(rows) == 3
        for actor, payload in rows:
            assert actor != CREATOR["x-test"] and "base64" not in payload and "private-metadata" not in payload


@pytest.mark.parametrize("source", [
    "https://example.invalid/other.png", "../plan.webp", "assets/properties/other/photo.jpg",
    "assets/properties/green-street/../plan.jpg", "assets/properties/green-street/folder%2ffile.png",
    "assets/properties/green-street/sheet.svg", "assets/properties/green-street/plan.webp?foo",
    "data:image/svg+xml;base64,PHN2Zy8+", "data:image/png;base64,broken",
    "data:image/webp;base64,YWJj", image("PNG").replace("image/png", "image/jpeg"),
    image("PNG", (8193, 1)),
])
def test_bad_media_is_atomic(api, source):
    save(api, publish=True, gallery=[photo(image()), photo(source)], code=422)
    assert api.get(PAGE).status_code == 404
    assert len(api.get(LIST, headers=CREATOR).json()["projects"]) == 1


def test_local_assets_and_contract_field_rejection(api, store, tmp_path):
    src = "assets/properties/green-street/December/Front 2.jpg"
    root = tmp_path / "assets" / "properties"
    path = tmp_path / src
    path.parent.mkdir(parents=True)
    store.asset_root = root
    save(api, gallery=[photo(src)], code=422)
    Image.new("RGB", (2, 2)).save(path)
    save(api, publish=True, gallery=[photo(src)])
    assert api.get(PAGE).json()["gallery"][0]["src"] == src
    for invalid in [dict(terms={}), dict(wallet="test"), dict(contracts=[]), dict(share={}),
                    dict(gallery=[dict(photo(src), kind="Official")]), dict(gallery=[photo(src)] * 13),
                    dict(facts=[dict(label="Area", value="100")] * 13),
                    dict(risks=[dict(title="Risk", detail="Changed")] * 9),
                    dict(status=""), dict(summary="A" * 1601), dict(location="a\x00b")]:
        save(api, 1, True, **invalid, code=422)
    assert api.get(POSTS).json()["revision"] == 1


def test_slug_and_request_boundaries(api):
    for slug in ["media", "pages", "projects", "events", "admin", "new", "a--b", "A", "a" * 65]:
        save(api, slug=slug, code=422)
    long_slug = "a" * 64
    save(api, slug=long_slug, publish=True)
    tag = api.get(community.PUBLIC + "/pages/" + long_slug).json()["discussionTag"]
    assert re.fullmatch("[a-z0-9_]{64}", tag)
    for revision in [False, -1, "1"]:
        save(api, revision, code=422)
    save(api, publish=1, code=422)
    h = {**CREATOR, "content-type": "application/json"}
    data = dict(action="savePage", slug=SLUG, revision=None, publish=True, profile=PROFILE)
    valid = json.dumps(data).encode().ljust(15000)
    assert api.post(LIST, headers=h, content=valid).status_code == 200
    assert api.post(DESK, headers=h, content=valid).status_code == 413
    assert api.post(LIST, headers=h, content=b" " * (10 * 1024 * 1024 + 1)).status_code == 413


def test_same_slug_simultaneous_creation_only_commits_once(store):
    sync = Barrier(2)
    def create(_):
        sync.wait(timeout=4)
        try:
            return store.save_page("creator", dict(action="savePage", slug=SLUG, revision=None,
                                                   publish=True, profile=PROFILE))["revision"]
        except HTTPException as e:
            return e.status_code
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(create, range(2))) == [1, 409]
    assert len(store.projects("creator")["projects"]) == 2


@pytest.mark.parametrize(("stamp", "expected"), [
    ("2026-12-12T03:00:00+00:00", "Dec 11, 2026"),
    ("2026-07-12T05:30:00+00:00", "Jul 12, 2026"),
])
def test_listing_dates_use_central_time(stamp, expected):
    assert community.pages.public_profile(SLUG, PROFILE, stamp)["updated"] == expected
