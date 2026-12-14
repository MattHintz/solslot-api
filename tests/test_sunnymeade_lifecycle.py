"""Isolated HTTP + shared intake + reserve tests. All observations and keys are synthetic."""

import sqlite3
from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace as NS

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import ASGITransport, AsyncClient
from solslot_api.sunnymeade_host import RAILS
from tests.test_sunnymeade_host import collector

from solslot_api.sunnymeade_close import (
    COLL,
    COLLECTION,
    GENERATION,
    assigned_result,
    reserve_source,
)
from solslot_api.sunnymeade_joint import binding, canonical
from solslot_api.sunnymeade_lifecycle import AdmissionConfig, admitted
from solslot_api.sunnymeade_roster import read_pin
from tests.test_sunnymeade_sols import CATS, PATH, b, buyer, external_inputs, h, setup


def identity(path):
    return [str(path), path.stat().st_dev, path.stat().st_ino]


async def configure(tmp_path, monkeypatch):
    app, now, book = await setup(tmp_path, monkeypatch)
    state = app.state
    del state.sunnymeade_sources
    del state.sunnymeade_reserve_admission
    ob = state.generation_sols_observer
    s = ob.settings
    writer = tmp_path / "local-sale-intake.db"
    journal = tmp_path / "collector.db"
    collector(journal)
    with closing(sqlite3.connect(writer)) as db:
        db.execute("CREATE TABLE payment_aliases(alias TEXT PRIMARY KEY, source TEXT NOT NULL)")
    evidence = tmp_path / "admission.json"
    digest = binding(
        book.catalog(), h(ob.index.evidence.governance.current.coin.name())
    )
    pin = read_pin()[0]
    sk = Ed25519PrivateKey.generate()

    def issue(**changes):
        rec = dict(
            scope="solslot.mainnet.sunnymeade.host.v1",
            generation=GENERATION,
            collection=COLL,
            writer=identity(writer),
            journal=identity(journal),
            rails=sorted(RAILS),
            rosterSha256=pin,
            binding=digest,
            allWritersCurrent=True,
            balancesReconciled=True,
            pricingFinal=True,
            liabilitiesCovered=True,
            observedAt=now - 1,
            expiresAt=now + 29,
        )
        rec.update(changes)
        evidence.write_bytes(
            canonical(dict(record=rec, signature=sk.sign(canonical(rec)).hex()))
        )
        evidence.chmod(0o600)

    issue()
    cfg = AdmissionConfig(
        tuple((r, writer) for r in RAILS),
        journal,
        evidence,
        sk.public_key().public_bytes_raw().hex(),
        digest,
        pin,
    )
    return NS(
        app=app,
        state=state,
        now=now,
        book=book,
        writer=writer,
        journal=journal,
        settings=s,
        cfg=cfg,
        issue=issue,
    )


def auth(f, role="coordinator", target=None):
    return admitted(
        target if target is not None else f.state, f.settings, f.cfg, role=role
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("asset", CATS)
@pytest.mark.parametrize("fault", ["expiry", "liability", "pending", "substitution"])
async def test_deny_between_node_and_save(tmp_path, monkeypatch, asset, fault):
    f = await configure(tmp_path, monkeypatch)
    signed = buyer(asset, f.now)
    (coin,) = external_inputs(signed)
    seen = []

    async def lookup(identity):
        assert identity == h(coin.name())
        seen.append(identity)
        if len(seen) == 1:
            if fault == "expiry":
                f.issue(observedAt=f.now - 15, expiresAt=f.now)
            elif fault == "liability":
                f.issue(liabilitiesCovered=False)
            elif fault == "substitution":
                f.issue(binding=b(66).hex())
            else:
                with closing(sqlite3.connect(f.journal)) as db, db:
                    db.execute("insert into held values(?,?)", (b(7), b(8)))
        return dict(
            coin=coin.to_json_dict(),
            confirmed_block_index=11,
            spent_block_index=0,
            spent=False,
        )

    f.state.coinset.get_coin_record_by_name_primary = lookup
    payload = dict(
        generationId=GENERATION,
        offer=signed.to_bech32(),
        paymentAsset=h(asset),
        destination=h(b(6)),
        receiptKey=h(b(9)),
    )
    async with AsyncClient(
        transport=ASGITransport(app=f.app), base_url="http://fixture"
    ) as client:

        async def status():
            return (await client.get(PATH + "/status")).json()

        with admitted(f.state, f.settings, None, role="coordinator"):
            assert not (await status())["enabled"]
        with auth(f):
            ready = await status()
            assert ready["enabled"] and ready["catalog"]["validUntil"] == f.now + 29
            denied = await client.post(PATH + "/orders", json=payload)
            assert denied.status_code == 503 and not f.book.waiting() and len(seen) == 1
            closed = await status()
            assert not closed["enabled"] and closed["catalog"]["inventory"] == []
            if fault == "pending":
                with closing(sqlite3.connect(f.journal)) as db, db:
                    db.execute("delete from held where coin=? and id=?", (b(7), b(8)))
            f.issue()
            saved = await client.post(PATH + "/orders", json=payload)
            assert saved.status_code == 200 and len(seen) == 2
            ticket = saved.json()
        assert not (await status())["enabled"]
        assert (await client.post(PATH + "/orders", json=payload)).json() == ticket
        url = PATH + "/orders/" + ticket["orderId"]
        assert (
            await client.get(url, headers={"X-Solslot-Order-Receipt": h(b(9))})
        ).json() == ticket
        assert len(seen) == 2 and len(f.book.waiting()) == 1
        with auth(f):
            assert (await status())["enabled"]
            assert (await client.post(PATH + "/orders", json=payload)).json() == ticket
            assert len(seen) == 2 and len(f.book.waiting()) == 1


@pytest.mark.asyncio
async def test_separate_validator_fails_closed_and_reopens(tmp_path, monkeypatch):
    f = await configure(tmp_path, monkeypatch)
    ledger = NS()
    result = NS(
        generation=bytes.fromhex(GENERATION[2:]),
        batch=NS(commitment=b(201)),
        primary_spends=(NS(coin=NS(name=lambda: b(30))),),
        receipts=(NS(record=NS(collection_id=COLLECTION, deed_launcher_id=b(15))),),
    )
    with auth(f), auth(f, "validator", ledger):
        assert f.state.sunnymeade_sources is not ledger.sunnymeade_sources
        assert not hasattr(ledger, "sunnymeade_reserve_admission")
        with pytest.raises(ValueError):
            assigned_result(ledger, result)
        token = reserve_source(f.state, result)
        assigned_result(ledger, result)
        with pytest.raises(ValueError):
            reserve_source(
                f.state, NS(**(vars(result) | dict(batch=NS(commitment=b(202)))))
            )
        f.issue(allWritersCurrent=False)
        with pytest.raises(ValueError):
            assigned_result(ledger, result)
    assert not hasattr(ledger, "sunnymeade_sources")
    with pytest.raises(ValueError):
        assigned_result(ledger, result)
    f.issue()
    with auth(f), auth(f, "validator", ledger):
        assigned_result(ledger, result)
        assert reserve_source(f.state, result) == token
        with closing(sqlite3.connect(f.writer)) as db:
            assert db.execute("SELECT purchase FROM slots").fetchall() == [(token,)]


@pytest.mark.asyncio
async def test_no_shadow_bootstrap_and_exception_teardown(tmp_path, monkeypatch):
    f = await configure(tmp_path, monkeypatch)
    for bad in (
        vars(f.cfg),
        replace(f.cfg, writers=f.cfg.writers + f.cfg.writers[:1]),
        replace(f.cfg, binding=b(2).hex()),
    ):
        with (
            pytest.raises(ValueError),
            admitted(f.state, f.settings, bad, role="coordinator"),
        ):
            pytest.fail("untrusted bootstrap")
    with pytest.raises(RuntimeError), auth(f):
        with pytest.raises(ValueError), auth(f):
            pytest.fail("shadow provider")
        raise RuntimeError("teardown")
    assert not hasattr(f.state, "sunnymeade_sources") and not hasattr(
        f.state, "sunnymeade_reserve_admission"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault", ["valid", "unconfigured", "wrong-binding", "failure-in-service"]
)
async def test_real_service_lifespans(tmp_path, monkeypatch, fault):
    """Exercise the service contexts. No wallet, signing, network or submission."""
    import asyncio
    from contextlib import AsyncExitStack
    from unittest.mock import AsyncMock, Mock

    from solslot_api import chia_provider, generation_index
    from solslot_api import mainnet_sols_batch as coordinator
    from solslot_api import validator_app as validators
    from solslot_api.generation_sols_batch_assets import MAINNET_BATCH_CAT_IDS
    from solslot_api.validator_settings import ValidatorSettings
    from tests.test_validator_app import _settings

    f = await configure(tmp_path, monkeypatch)
    config = None if fault == "unconfigured" else f.cfg
    if fault == "wrong-binding":
        config = replace(f.cfg, binding=b(4).hex())
    ob = f.state.generation_sols_observer
    assert ob.book is f.book
    index = f.state.generation_index
    provider = f.state.coinset
    anchor = NS(economic_components=[index.evidence.economic_components["pool"].state])

    async def idle():
        await asyncio.Event().wait()

    index.run = idle
    ob.run = idle
    funding = NS(close=Mock())
    journal = NS(path=tmp_path / "operations", reserved_input_coin_ids=Mock())
    submitter = NS(mainnet_sols_batch=True, add_fee_coin_reservation_source=Mock())
    objects = dict(
        GenerationOperationJournal=journal,
        GenerationIndexReconciler=index,
        GenerationIndexStore=object(),
        GenerationSolsOrderBook=f.book,
        ProtocolFundingStore=funding,
        ProtocolBundleSubmitter=submitter,
        ProtocolFeePolicy=object(),
        GenerationOperationReconciler=NS(run=idle),
        GenerationSolsBatchObserver=ob,
    )
    for key, value in objects.items():
        monkeypatch.setattr(coordinator, key, Mock(return_value=value))
    monkeypatch.setattr(
        coordinator,
        "Faucet",
        NS(from_master_private_key_hex=Mock(return_value=object())),
    )
    fields = [
        "protocol_medium_fee_target_seconds",
        "protocol_fee_estimate_buffer_bps",
        "protocol_minimum_fee_mojos",
        "protocol_maximum_fee_mojos",
        "faucet_max_spend_mojos",
        "protocol_issuance_backing_max_mojos",
        "protocol_mempool_timeout_seconds",
        "protocol_mempool_poll_seconds",
    ]
    for name in fields:
        setattr(f.settings, name, 1)
    for name in [
        "generation_operations_db_path",
        "generation_index_db_path",
        "generation_sols_orders_db_path",
    ]:
        setattr(f.settings, name, str(tmp_path / name))
    f.settings.faucet_master_sk_hex = None
    f.state.sunnymeade_bootstrap = config
    signer = _settings(tmp_path).model_dump() | {
        "network": "mainnet",
        "evm_chain_id": 8453,
        "deployment_generation_id": GENERATION,
        "generation_primary_url": "https://mainnet.example.invalid",
        "generation_chain_anchor_path": str(tmp_path / "anchor.json"),
        "generation_chain_anchor_hash": GENERATION,
        "generation_preparation_path": str(tmp_path / "preparation.json"),
        "generation_preparation_hash": GENERATION,
        "generation_sols_batch_enabled": True,
        "generation_sols_batch_cat_policy": {
            "network": "mainnet",
            "generationId": GENERATION,
            "assets": [
                {"assetId": a, "decimals": 3} for a in sorted(MAINNET_BATCH_CAT_IDS)
            ],
        },
    }
    ledger = NS(healthcheck=lambda: True)
    signer = ValidatorSettings.model_validate(signer)
    node = NS(
        start=AsyncMock(),
        close=AsyncMock(),
        get_network_info_primary=provider.get_network_info_primary,
    )
    monkeypatch.setattr(
        validators, "load_validator_private_key", Mock(return_value=None)
    )
    monkeypatch.setattr(
        generation_index, "load_generation_read_anchor", Mock(return_value=anchor)
    )
    monkeypatch.setattr(chia_provider, "create_chia_provider", Mock(return_value=node))
    vs = validators.create_validator_app(
        settings=signer, ledger=ledger, sunnymeade_bootstrap=config
    )
    if fault == "wrong-binding":
        with pytest.raises(ValueError):
            async with vs.router.lifespan_context(vs):
                pytest.fail("validator cannot accept a replaced enrollment")
        with pytest.raises(ValueError):
            async with coordinator.active_batch_service(
                f.app, f.settings, provider, anchor
            ):
                pytest.fail("coordinator cannot accept a replaced enrollment")
    else:

        async def run():
            async with AsyncExitStack() as stack:
                await stack.enter_async_context(
                    coordinator.active_batch_service(
                        f.app, f.settings, provider, anchor
                    )
                )
                await stack.enter_async_context(vs.router.lifespan_context(vs))
                async with AsyncClient(
                    transport=ASGITransport(app=f.app), base_url="http://fixture"
                ) as client:
                    status = (await client.get(PATH + "/status")).json()
                assert status["enabled"] is (fault != "unconfigured")
                assert hasattr(ledger, "sunnymeade_sources") is (
                    fault != "unconfigured"
                )
                if fault == "failure-in-service":
                    raise RuntimeError("test shutdown")

        if fault == "failure-in-service":
            with pytest.raises(RuntimeError, match="test shutdown"):
                await run()
        else:
            await run()
    node.close.assert_awaited_once()
    funding.close.assert_called_once()
    assert f.state.generation_sols_observer is None
    assert not hasattr(f.state, "sunnymeade_sources") and not hasattr(
        ledger, "sunnymeade_sources"
    )
    assert not hasattr(f.state, "sunnymeade_reserve_admission")
