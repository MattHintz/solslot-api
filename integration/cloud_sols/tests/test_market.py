import time
from types import SimpleNamespace

import pytest

from solslot_api.cloud_sols.market import TOKENS, Market
from tests.test_sunnymeade_sols import setup


def published_book(app):
    class Reader:
        async def get_coin_record_by_name(self, name):
            row = await app.state.coinset.get_coin_record_by_name_primary(
                "0x" + name.hex()
            )
            from chia_rs import Coin

            return SimpleNamespace(
                coin=Coin.from_json_dict(row["coin"]),
                spent=row["spent"],
                confirmed_block_index=row["confirmed_block_index"],
            )

    async def source():
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="https://local.invalid"
        ) as c:
            result = await c.get("/sols/batches/status")
            assert result.status_code == 200
            return result.json()

    return Market(Reader(), source)


async def test_quotes(tmp_path, monkeypatch):
    app, _now, _book = await setup(tmp_path, monkeypatch)
    market = published_book(app)
    quotes = await market.quotes()
    assert len(quotes) == 3 and {x.asset for x in quotes} == TOKENS.keys()
    for q in quotes:
        await market.recheck(q)
        assert q.paid == 757500 and q.received == 261261


from dataclasses import replace

from sdk import make_offer, vault

from solslot_api.cloud_sols.market import inspect


@pytest.mark.parametrize("asset", list(TOKENS))
@pytest.mark.parametrize("change", [0, 12345])
async def test_offer(tmp_path, monkeypatch, asset, change):
    app, _, _ = await setup(tmp_path, monkeypatch)
    market = published_book(app)
    (q,) = [value for value in await market.quotes() if value.asset == asset]
    v, _ = vault()
    now = int(time.time())
    fields = q.offer(v, now)["input"]
    assert fields["offered"] == [{"assetHash": asset[2:], "amount": str(q.paid)}]
    assert fields["autoSubmit"] is fields["splitInputCoins"] is False
    wire = make_offer(q, change)
    inspect(wire, q, v, now)
    for key, value in (
        ("paid", q.paid + 1),
        ("received", q.received - 1),
        ("asset", next(t for t in TOKENS if t != q.asset)),
        ("expiry", q.expiry - 1),
    ):
        with pytest.raises(ValueError):
            inspect(wire, replace(q, **{key: value}), v, now)
    with pytest.raises(ValueError):
        inspect(wire, q, v, q.expiry)
    if change:
        with pytest.raises(ValueError):
            inspect(make_offer(q, change, True), q, v, now)


@pytest.mark.parametrize(
    "fault",
    [
        "pre_mint",
        "test_price",
        "no_submitter",
        "expired",
        "paused_collection",
        "wrong_roster",
    ],
)
async def test_no_quote(tmp_path, monkeypatch, fault):
    app, _, _ = await setup(tmp_path, monkeypatch, fault)
    with pytest.raises(ValueError):
        await published_book(app).quotes()


from httpx import ASGITransport, AsyncClient

from solslot_api.cloud_sols.market import (
    GENERATION,
    external_inputs,
    parse_signed_order,
)


@pytest.mark.parametrize("asset", list(TOKENS))
async def test_api_receipt(tmp_path, monkeypatch, asset):
    app, _now, book = await setup(tmp_path, monkeypatch)
    market = published_book(app)
    (q,) = [v for v in await market.quotes() if v.asset == asset]
    wire = make_offer(q, change=7000)
    selected, _ = vault()
    spent = {
        "0x" + c.name().hex(): c for c in external_inputs(parse_signed_order(wire))
    }

    async def lookup(identity):
        return {
            "coin": spent[identity].to_json_dict(),
            "confirmed_block_index": 11,
            "spent_block_index": 0,
            "spent": False,
        }

    app.state.coinset.get_coin_record_by_name_primary = lookup
    await market.review(q, selected, wire)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://local.invalid"
    ) as c:
        doc = {"generationId": GENERATION, "offer": wire}
        r = await c.post("/sols/batches/review", json=doc)
        assert r.status_code == 200, r.json().get("detail")
        receipt = "0x" + "55" * 32
        assert r.json()["destination"] == "0x" + selected.primary.hex()
        payload = dict(
            **doc,
            destination=r.json()["destination"],
            paymentAsset=asset,
            receiptKey=receipt,
        )
        for _ in range(2):
            saved = await c.post("/sols/batches/orders", json=payload)
            assert saved.status_code == 200, saved.json().get("detail")
        assert (
            len(book.waiting()) == 1
            and book.waiting()[0]["stage"] == "WAITING_FOR_MATCH"
        )
        assert book.waiting()[0]["paymentAsset"] == asset
        status = await c.get(
            "/sols/batches/orders/" + r.json()["orderId"],
            headers={"X-Solslot-Order-Receipt": receipt},
        )
        assert status.status_code == 200


async def test_separate_base_profile(tmp_path, monkeypatch):
    from solslot_api.cloud_sols.market import BASE_PROFILE, BASE_USDC, published_quotes

    app, now, _ = await setup(tmp_path, monkeypatch)
    doc = await published_book(app).source()
    original = published_quotes(doc, now)
    assert len(original) == 3
    cat = doc["catalog"]
    ref = cat["deedReference"]
    doc["paymentProfile"] = BASE_PROFILE
    with pytest.raises(ValueError):
        published_quotes(doc, now)
    cat["approvedPaymentAssets"] = [{"assetId": BASE_USDC, "decimals": 3}]
    with pytest.raises(ValueError):
        published_quotes(doc, now)
    ref["paymentAtomicByAsset"] = {BASE_USDC: ref["paymentAtomicByAsset"][BASE_USDC]}
    (quote,) = published_quotes(doc, now)
    assert quote.asset == BASE_USDC and quote.snapshot != original[0].snapshot

    async def base_book():
        return doc

    with pytest.raises(ValueError):
        await Market(None, base_book).recheck(original[0])
    for marker in ("unapproved", None, "joint-v1"):
        with pytest.raises(ValueError):
            published_quotes(dict(doc, paymentProfile=marker), now)
    doc.pop("paymentProfile")
    with pytest.raises(ValueError):
        published_quotes(doc, now)
    doc["paymentProfile"] = BASE_PROFILE
    other = next(k for k in TOKENS if k != BASE_USDC)
    cat["approvedPaymentAssets"][0]["assetId"] = other
    ref["paymentAtomicByAsset"] = {other: str(quote.paid)}
    with pytest.raises(ValueError):
        published_quotes(doc, now)
