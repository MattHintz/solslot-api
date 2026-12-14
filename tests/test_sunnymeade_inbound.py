"""Synthetic ERC-20 observations. No RPC, wallet, or checkout permissions."""

from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace as NS

import pytest
from eth_abi import encode

from solslot_api import sunnymeade_inbound as review
from solslot_api.generation_sols_batch_assets import (
    MAINNET_SOLS_TENDERS,
    BatchCatPolicy,
)


def word(n):
    return "0x" + n.to_bytes(32, "big").hex()


def test_reviewed_assets_and_conversion():
    assert {(r.chain, r.symbol) for r in review.ROUTES.values()} == {
        (8453, "USDC"),
        (1, "USDC"),
        (1, "USDT"),
    }
    assert {review.hx(r.asset) for r in review.ROUTES.values()} == MAINNET_SOLS_TENDERS
    assert review.gross_for_target(757500) == 759779000
    assert review.units(759778000) == (759778, 757499)
    assert review.units(759779000) == (759779, 757500)
    for target in (1, 2, 997, 999, 1000, 757499, 757500, 765152, 3000000):
        gross = review.gross_for_target(target)
        assert review.units(gross)[1] == target
        if gross > 2000:
            assert review.units(gross - 1000)[1] < target
    for value in (True, 0, 1000, 2001, 759779000.0, 2**64):
        with pytest.raises(ValueError):
            review.units(value)


@pytest.fixture(params=list(review.ROUTES.values()), ids=lambda r: f"{r.chain}-{r.symbol}")
def deposit(request):
    r = request.param
    return review.Deposit(
        word(1),
        review.hx(review.GEN),
        "chia_bls",
        "0x" + "19" * 32,
        r.chain,
        r.contract,
        review.hx(r.asset),
        "0x" + "24" * 20,
        759779000,
        word(4),
    )


def test_require_exact_vault_and_source(deposit, tmp_path):
    r = deposit.route()
    assert (
        review.hx(review.receiver(deposit.launcher))
        == "0x7c92c2669dec13d114c4dcac457943981152887449b75eb724df2c48058252fa"
    )
    for change in (
        dict(generation=word(9)),
        dict(chain=84532),
        dict(owner_kind="evm"),
        dict(payer=r.bridge),
        dict(asset=word(8)),
        dict(gross_micro=3),
        dict(token="0x" + "13" * 20),
    ):
        with pytest.raises(ValueError):
            replace(deposit, **change).route()
    (tmp_path / "drivers").mkdir()
    (tmp_path / "drivers" / "portal.ts").write_text("no authenticated driver")
    with pytest.raises(ValueError, match="driver drift"):
        review.modules(tmp_path)


def test_source_must_have_one_exact_debit_and_matching_message(deposit):
    r = deposit.route()
    inner = review.receiver(deposit.launcher)
    name = (
        "4eac657da9da8bd60afea40b269e980eda6aa2ae14dba9bb502e5ef348ec8227"
        if r.chain == 8453
        else "c32f398f4fe576bf53a4b405c0308e20e8158c0698607078ed1722933e27f00d"
    )
    minter = NS(get_tree_hash=lambda: bytes.fromhex(name))
    call, data, _ = review.expected_wire(deposit, r, inner, minter)

    def log(idx, addr, topics, data):
        return dict(
            logIndex=idx,
            transactionHash=deposit.source_tx,
            blockNumber=400,
            blockHash=word(7),
            removed=False,
            address=addr,
            topics=topics,
            data=data,
        )

    def address(x):
        return review.hx(encode(["address"], [x]))

    s = dict(
        chainId=r.chain,
        hash=deposit.source_tx,
        block=400,
        blockHash=word(7),
        canonicalHash=word(7),
        finalized=401,
        to=r.bridge,
        status=1,
        value=review.TOLL,
        messageToll=review.TOLL,
        tipBps=30,
        decimals=6,
        mintPuzzleHash="0x" + name,
        tipBlock=464,
        input=call,
        sourceCodeHashes=r.code_hashes(),
        currentCodeHashes=r.code_hashes(),
        l1OriginAtSource=300,
        originContract="0x4200000000000000000000000000000000000015",
        l1OriginTip=364,
        logs=[
            log(
                7,
                r.contract,
                [review.TRANSFER, address(deposit.payer), address(r.bridge)],
                word(759779000),
            ),
            log(9, r.portal, [review.SENT, word(6)], data),
        ],
    )
    s["from"] = deposit.payer

    def check(v):
        return review.verify_source(deposit, r, inner, minter, v)

    (index, nonce), payload = check(s)
    assert index == 9 and review.hx(nonce) == word(6) and int.from_bytes(payload[2], "big") == 757500
    for change in (
        dict(finalized=399),
        dict(canonicalHash=word(6)),
        dict(input="0x"),
        dict(chainId=84532),
        dict(sourceCodeHashes={}),
        dict(currentCodeHashes={}),
        dict(status=True),
        dict(l1OriginTip=363, tipBlock=463),
        dict(decimals=3),
        dict(tipBps=31),
    ):
        with pytest.raises(ValueError):
            check(s | change)
    for idx in (0, 1):
        for change in (
            dict(removed=True),
            dict(blockHash=word(5)),
            dict(data=word(1)),
            dict(transactionHash=word(5)),
        ):
            altered = deepcopy(s)
            altered["logs"][idx].update(change)
            with pytest.raises(ValueError):
                check(altered)
        with pytest.raises(ValueError):
            check(s | dict(logs=s["logs"] + [s["logs"][idx] | dict(logIndex=15)]))


def test_quote_still_requires_governed_route_and_exact_asset(deposit, monkeypatch):
    # Exercise the handoff in isolation from the external wallet's CLVM files.
    r = deposit.route()
    route = next(
        review.verify(c).replacement()
        for c in review.CARDS
        if c["binding"]["chiaAssetId"] == deposit.asset
    )
    obs = NS(
        chain=deposit.chain,
        token=deposit.token,
        generation=deposit.generation,
        asset=deposit.asset,
        id=word(9),
        credited_milli=757500,
        payout_coin=word(5),
    )
    monkeypatch.setattr(review, "_validated_observation", lambda *a, **kw: obs)
    policy = BatchCatPolicy(
        network="mainnet",
        generationId=deposit.generation,
        assets=({"assetId": deposit.asset, "decimals": 3},),
    )
    settings = NS(
        network="mainnet",
        deployment_generation_id=deposit.generation,
        generation_sols_batch_cat_policy=policy,
        payment_oracle_allowed_cat_asset_ids=(deposit.asset,),
    )
    pool = NS(
        generation=review.GEN,
        permanent=NS(permanent_rules=NS(sols_tail_hash=bytes(32), sgt_tail_hash=bytes(32))),
    )
    price = dict(
        asset_id=r.asset,
        asset_decimals=3,
        network="mainnet",
        valid_from=1990,
        valid_until=2050,
        price_usd_minor_per_asset=100,
    )
    args = dict(
        runtime=None,
        settings=settings,
        pool=pool,
        routes=[route],
        price_round=NS(**price),
        now=2000,
        expiry=2040,
        required_milli=757500,
    )

    def check(**changes):
        return review.review_deposit(deposit, {}, **(args | changes))

    result = check()
    assert result["remainingMilli"] == 0 and result["reviewOnly"]
    assert not result["paymentAuthorized"] and not result["orderCreated"]
    for routes in (
        [],
        [route, route],
        [replace(route, active=0)],
        [route, replace(route, active=0)],
        [replace(route, route_id=review.GEN)],
    ):
        with pytest.raises(ValueError):
            check(routes=routes)
    for changes in (
        dict(asset_decimals=3.0),
        dict(asset_id=review.GEN),
        dict(valid_from=2001),
        dict(valid_until=2039),
    ):
        with pytest.raises(ValueError):
            check(price_round=NS(**(price | changes)))
    with pytest.raises(ValueError):
        check(required_milli=750000)
    obs.credited_milli -= 1
    with pytest.raises(ValueError):
        check()
