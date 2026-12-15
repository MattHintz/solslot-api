"""Offline regressions for the private publication desk. No signing or chain access."""
import asyncio
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace

import pytest

from solslot_api import sunnymeade_seats as seats
from solslot_api.mainnet_valuation_service import create_app
from solslot_api.sunnymeade_issuance import dossier, mint_preflight as p
from solslot_api.sunnymeade_issuance.dual_media import CheckedReader
from solslot_api.sunnymeade_issuance.edition_check import Acceptance
from solslot_api.sunnymeade_issuance.operator import IssuanceOperator, OperatorHost
from solslot_api.sunnymeade_issuance.voter_delivery import Delivery, PacketPermit, bind
from solslot_api.sunnymeade_issuance.voter_packet import PublicObservation, packet_path


def digest(i):
    return p.h(sha256(str(i).encode()).digest())


def test_no_default_publication_routes():
    assert not any(getattr(r, "path", "").startswith(seats.PATH) for r in create_app().routes)
    assert {(r.path, next(iter(r.methods))) for r in seats.router.routes} == {
        (seats.PATH + suffix, verb) for verb, suffix in
        [("GET", ""), ("GET", "/progress"), ("POST", "/prepare"), ("POST", "/sign")]
    }


def test_empty_book_recovery_and_restrictions(tmp_path):
    book = seats.Book(tmp_path.resolve() / "book.sqlite", digest(1))
    book.initialize()
    with pytest.raises(FileExistsError):
        book.initialize()
    with pytest.raises(p.InvalidReview):
        replace(book, source=digest(2)).status()
    op = IssuanceOperator(OperatorHost(object(), object(), lambda: 101))
    service = seats.Publication(op, book, lambda *_: False)
    for slot in (0, 1, False, 2, "0", None):
        caller = SimpleNamespace(generation_id=p.GENERATION, authority_slot=slot)
        if type(slot) is int and slot in (0, 1):
            assert asyncio.run(service.handle(caller, "read", {})) == {"stage": "UNPREPARED"}
        else:
            with pytest.raises(p.InvalidReview):
                asyncio.run(service.handle(caller, "read", {}))
    with pytest.raises(p.InvalidReview):
        asyncio.run(service.retained())
    with pytest.raises(p.InvalidReview):
        with book.locked() as (db, _, _):
            db.execute("UPDATE edition SET issued=?,package=? WHERE id=1", (91, digest(8)))
            p.require(False, "withdrawn authority")
    assert seats.Book(book.path, book.source).status() == ((None, None), {})
    book.path.chmod(0o640)
    with pytest.raises(p.InvalidReview):
        book.status()


def sample():
    pins = Acceptance(digest(1), digest(2), digest(3), digest(4), digest(5), digest(6),
                      digest(7), "42", "Fixture", "v1", digest(8), (), digest(9))
    state = SimpleNamespace(now=101, calls=0)
    state.response = Delivery("https://solslot.com" + packet_path(pins.edition_hash),
                              200, "application/json", False, b"{}", 95, 110, True)
    state.observation = PublicObservation(b"", 3, (), pins.root, pins.receipts_sha256, 90, 111, True)

    def prior(source, bill, key):
        state.calls += 1
        return key == digest(10)

    permit = PacketPermit(pins, p.h(sha256(state.response.body).digest()), lambda: state.response,
                          lambda: state.observation, lambda: state.now, prior)
    return state, permit, (pins.source_sha256, pins.bill_hash, digest(10))


@pytest.mark.parametrize("field,value", [
    ("redirected", True), ("anonymous", 1), ("status", 302), ("status", 200.0),
    ("url", "https://solslot.com/"), ("mime", "text/html"), ("body", b"{}\n"),
    ("checked_at", 102), ("expires_at", 101), ("expires_at", 126),
])
def test_changed_delivery_blocks_prior_authority(field, value):
    state, permit, args = sample()
    state.response = replace(state.response, **{field: value})
    with pytest.raises(p.InvalidReview):
        permit(*args)
    assert state.calls == 0


def test_conjunctive_release_and_second_observation():
    state, permit, args = sample()
    assert permit(*args) is True
    with pytest.raises(p.InvalidReview):
        permit(*args[:2], digest(11))
    with pytest.raises(p.InvalidReview):
        permit(digest(12), *args[1:])
    assert state.calls == 2

    def withdraw(*_):
        state.observation = replace(state.observation, public_release_approved=False)
        return True

    with pytest.raises(p.InvalidReview):
        replace(permit, permitted=withdraw)(*args)
    with pytest.raises(p.InvalidReview):
        permit(*args)
    assert state.calls == 2


def test_matching_digest_alone_never_binds_a_malformed_packet(tmp_path):
    _, permit, args = sample()
    reader = CheckedReader(permit.pins, None, permit.supplement)
    op = IssuanceOperator(OperatorHost(object(), object(), permit.clock), reader)
    book = seats.Book(tmp_path.resolve() / "never-created.sqlite", args[0])
    with pytest.raises(p.InvalidReview):
        bind(op, book, permit.permitted, permit.packet_sha256, permit.observed)
    assert not book.path.exists()


@pytest.mark.parametrize("blocked", [
    "e8efd62ed206ed0cb9a7fa0ae796463fd4f962146a9588d5d47852d9c51dbc8d",
    "36f79f67987c3ae1c44d7e6bbb92a1068f8aa4881c35f10b7a4c4a791c418996",
    "8591e53a3c35526bbe0f6c0645973889d0b4feef7eb74973f237675e598f9b50",
    "07d65b802d7d9200477b35ecaf600b66105de88ecf873af22a8524526664fed6",
    "767548754c5e2695b892a9971654afd11599630a8699c8707bc84aacb0fc8e30",
    "af445ddbea7c5e2ede00702bc0aa97deb35bdc0ea00595ed4e42bc02fb655f75",
    "c212d8178de6833878b00b1dd784ca675ff5f981804cb3fe15ce968818a9f698",
    "bae27a63d159c2e11495c37f5cfc9ae8b2e15262f09b52e1fd45fa9b54c053a0",
])
@pytest.mark.parametrize("slot", range(4))
def test_unsigned_reviews_remain_excluded(blocked, slot):
    docs = []
    for i, name in enumerate(dossier.DOCS):
        cid = "b" + "abcd"[i] * 50
        docs.append(SimpleNamespace(asset_id=name, sha256=digest(i)[2:], byte_size=42,
                                    mime_type="application/pdf", cid=cid,
                                    uris=["https://solslot.com/" + name + ".pdf", "ipfs://" + cid]))
    docs[slot].sha256 = blocked
    with pytest.raises(p.InvalidReview, match="invalid document"):
        dossier.document_pins(SimpleNamespace(documents=docs))


@pytest.mark.parametrize("method,suffix", [
    ("GET", ""), ("GET", "/progress"), ("POST", "/prepare"), ("POST", "/sign"),
])
def test_publication_requires_explicit_nonbatch_profile(method, suffix):
    from solslot_api.mainnet_confirmed_admin import allowed
    path = seats.PATH + suffix
    assert allowed(method, path, publication=True)
    assert not allowed(method, path)
    assert not allowed(method, path, publication=1)
    assert not allowed(method, path, publication=True, batch=True)
    assert not allowed(method, path + "/", publication=True)
    assert not allowed("POST", seats.PATH + "/submit", publication=True)


def test_startup_refuses_unbound_or_substituted_services(tmp_path):
    from solslot_api.sunnymeade_issuance.voter_delivery import start_publication
    _, permit, args = sample()
    reader = CheckedReader(permit.pins, lambda: None, permit.supplement)
    host = OperatorHost(object(), object(), permit.clock)
    op = IssuanceOperator(host, reader)
    book = seats.Book(tmp_path.resolve() / "missing.sqlite", args[0])
    service = seats.Publication(op, book, permit)
    for candidate, message in [
        (None, "delivery required"),
        (replace(service, permitted=lambda *_: True), "delivery required"),
        (replace(service, permitted=replace(permit, supplement=lambda: None)), "reader"),
        (replace(service, permitted=replace(permit, pins=replace(permit.pins))), "reader"),
        (replace(service, permitted=replace(permit, clock=lambda: 101)), "host"),
        (replace(service, operator=replace(op, host=replace(host, anchor=object()))), "host"),
        (replace(service, operator=replace(op, host=replace(host, provider=object()))), "host"),
        (service, "Inconsistent voter packet"),
    ]:
        with pytest.raises(p.InvalidReview, match=message):
            start_publication(candidate, host.anchor, host.provider)
    assert not book.path.exists()


def test_host_does_not_promote_a_different_price_roster(monkeypatch):
    from solslot_api.sunnymeade_issuance.operator_auth import Edition
    from solslot_api.sunnymeade_issuance.voter_delivery import checked_edition
    from solslot_puzzles import generation_mint
    from chia.types.blockchain_format.program import Program

    # An internally consistent alternative roster is still not the enrolled one.
    class OtherMint:
        inventory_version = 6
        generation = p.digest(p.GENERATION)
        primary_batch_bindings = Program.to([0] * 7 + [[bytes([x])*48 for x in (1, 2, 3)]])

    monkeypatch.setattr(generation_mint, "GenerationMint", OtherMint)
    _, permit, _ = sample()
    host = OperatorHost(SimpleNamespace(economic_components=(OtherMint(),)), object(), permit.clock)
    settings = SimpleNamespace(payment_oracle_operator_pubkeys=["0x" + ("%02x" % x)*48 for x in (1, 2, 3)])
    item = Edition(None, b"", permit.pins, settings, {}, 101, frozenset())
    reader = CheckedReader(permit.pins, lambda: item, permit.supplement)
    with pytest.raises(ValueError):
        checked_edition(IssuanceOperator(host, reader))
