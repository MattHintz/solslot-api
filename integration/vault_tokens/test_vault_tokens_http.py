"""Chain-backed HTTP test. The deployment registration, network and owners are synthetic."""

from functools import partial
import json
import os
from pathlib import Path
from secrets import token_urlsafe
from types import SimpleNamespace as NS

import pytest
from fastapi import FastAPI
from httpx import AsyncClient, ASGITransport
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.util.bech32m import encode_puzzle_hash
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_LAUNCHER_HASH,
    launch_conditions_and_coinsol,
)
from chia.wallet.util.compute_additions import compute_additions
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from solslot_api import (
    credential_auth,
    generation_customer_portfolio_routes as portfolio,
    protocol_admission,
)
from solslot_api.config import get_settings
from solslot_api.vault_token_custody import (
    HolderReadBindings,
    factory_for_vault_module,
    ORIGINAL,
    PAID,
    native_token_vault,
)
from solslot_puzzles import load_puzzle
from solslot_api.holder_cash_journal import hx
from solslot_api.vault_token_routes import router
from solslot_api.vault_token_journal import TokensJournal
from solslot_api.vault_token_chain import TokenChain, select
from solslot_api.vault_tokens import TokenDesk
from solslot_puzzles.generation_transactions import SingletonTip

from solslot_puzzles.vault_driver import (
    puzzle_hash_for_p2_vault,
    DEFAULT_IDENTITY_ATTEST_ROOT,
)
from solslot_puzzles.vault_token_transfers import token_receive_inner, token_output_hash
from tests.test_vault_token_transfers_native import origins, fund, signed, OK, ACS
from tests.test_generation_governance_native import generation  # noqa: F401
from tests.test_generation_primary_batch_native import prepare as primary
from test_holder_cash_http import Node
from holder_testnet_domains import testnet11_simulator_constants as native_network  # noqa: F401


async def launch(c, pk):
    sim, cl = c["sim"], c["client"]
    p = c["pool"]
    seed = Program.to([3, (1, bytes(pk.get_g1())), 1, 1])
    for _ in range(3):
        await sim.farm_block(seed.get_tree_hash())
    origin = (
        await cl.get_coin_records_by_puzzle_hash(
            seed.get_tree_hash(), include_spent_coins=False
        )
    )[0].coin
    launcher = Coin(origin.name(), SINGLETON_LAUNCHER_HASH, uint64(1)).name()
    pub = bytes(pk.get_g1())
    inner = factory_for_vault_module(p.permanent.vault_v2_mod_hash)(
        vault_launcher_id=launcher,
        owner_pubkey=pub,
        auth_type=1,
        members_merkle_root=Program.to(pub).get_tree_hash(),
        pool_launcher_id=p.launcher_id,
        zkpassport_bridge_policy_hash=p.permanent.permanent_rules.zkpassport_policy_hash,
    )
    conds, launch = launch_conditions_and_coinsol(origin, inner, [], uint64(1))
    spend = make_spend(
        origin,
        seed,
        Program.to([*conds, [51, ACS.get_tree_hash(), int(origin.amount) - 1]]),
    )
    assert await cl.push_tx(SpendBundle([spend, launch], G2Element())) == OK
    await sim.farm_block()
    return SingletonTip(
        launcher, inner, compute_additions(launch)[0], launch
    ).validate()


@pytest.fixture(autouse=True)
def synthetic_generation_program(request, monkeypatch):
    # Pin the actually launched synthetic pool before its genesis; never patch an observed coin.
    if "wallet_module" in request.fixturenames:
        from tests import test_generation_governance_native as genesis

        name = request.getfixturevalue("wallet_module")
        original = genesis.load_puzzle
        monkeypatch.setattr(
            genesis, "load_puzzle", lambda n: original(name if n == ORIGINAL else n)
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "wallet_module",
    [ORIGINAL, PAID, "vault_singleton_inner_v2.clsp"],
    ids=["original", "paid", "v2"],
)
@pytest.mark.parametrize("generation", ["batch"], indirect=True)
async def test_real_chain_wallet(generation, wallet_module, tmp_path, monkeypatch):
    c = generation
    sim, cl = c["sim"], c["client"]
    k, k2 = [AugSchemeMPL.key_gen(bytes([a]) * 32) for a in (32, 57)]
    payer, receiver = await launch(c, k), await launch(c, k2)
    v1, v2 = hx(payer.launcher_id), hx(receiver.launcher_id)
    src = token_receive_inner(payer).get_tree_hash()
    dst = token_receive_inner(receiver).get_tree_hash()
    c["sols_buyer_destination"] = src
    settlement, minted, *_ = await primary(c, True)
    assert await cl.push_tx(minted) == OK
    await sim.farm_block()
    sols = c["pool"].permanent.permanent_rules.sols_tail_hash
    sgt = c["pool"].permanent.permanent_rules.sgt_tail_hash
    cats = await fund(sim, cl, payer, [1221], asset=True)
    await fund(sim, cl, payer, [1367, 139])
    cat = cats[0].asset_id
    # Raw TXCH sent to a CAT outer is never counted as that asset.
    outside = (await origins(cl))[-1]
    phantom = make_spend(
        outside,
        ACS,
        Program.to(
            [
                [51, token_output_hash(src, cat), 1],
                [51, ACS.get_tree_hash(), outside.amount - 1],
            ]
        ),
    )
    assert await cl.push_tx(SpendBundle([phantom], G2Element())) == OK
    await sim.farm_block()

    class LocalPrimary(Node):
        config = NS(network="testnet11", primary_required=True)

        async def get_recent_coin_records_primary(self, ident, *, start, end):
            raw = await self.get_coin_records_by_puzzle_hash_primary(
                ident, include_spent=True
            )
            return [r for r in raw if start <= r["confirmed_block_index"] < end]

        async def get_pending_spends_primary(self, ident):
            items = await self.node.get_all_mempool_items()
            return any(
                c.name() == bytes32.from_hexstr(ident)
                for item in items.values()
                for c in item.spend_bundle.removals()
            )

        async def get_fee_estimate(self, **kw):
            assert kw["require_primary"] and kw["target_times"] == [300]
            return dict(
                target_times=[300],
                estimates=[0],
                full_node_synced=True,
                peak_height=int(self.sim.block_height),
                mempool_size=0,
                mempool_max_size=10**10,
                last_peak_timestamp=int(self.sim.timestamp),
                node_time_utc=int(self.sim.timestamp),
            )

    node = LocalPrimary(dict(sim=sim, cl=cl))
    clock = lambda: int(sim.timestamp)
    monkeypatch.setattr(protocol_admission, "time", NS(time=clock))
    g = hx(c["pool"].generation)
    settings = NS(
        network="testnet11",
        deployment_generation_id=g,
        alpha_writes_enabled=True,
        vault_token_sends_enabled=True,
        launch_control_enabled=False,
        generation_customer_public_origin="https://test.invalid",
        vault_token_cats={hx(cat): "TESTCAT"},
        vault_session_jwt_secret=token_urlsafe(32),
        vault_session_ttl_seconds=600,
        admin_db_path=tmp_path / "admin.sqlite",
    )
    b = HolderReadBindings(
        c["pool"].generation,
        c["issuance_plan"].preparation_manifest_hash,
        c["pool"].launcher_id,
        c["pool"].permanent.permanent_rules.zkpassport_policy_hash,
        c["pool"].permanent.vault_v2_mod_hash,
    ).validate()
    assert b.vault_module == load_puzzle(wallet_module).get_tree_hash()
    if wallet_module != ORIGINAL:
        monkeypatch.setattr(
            "solslot_api.generation_customer_context.current_customer_launch_bindings",
            lambda *a, **kw: b if kw.get("holder_read") else None,
        )
    # Use the private synthetic deployment anchor. The real adapter still reads
    # the exact vault parent, owner, address, pool token identity, CAT lineage and chain.
    monkeypatch.setattr(
        "solslot_api.vault_token_chain.current_customer_launch_bindings",
        lambda *_a, **_kw: b,
    )
    tips = {v1: payer, v2: receiver}
    keys = {v1: k, v2: k2}
    heights = {}

    async def sync():
        for vid, t in tips.items():
            heights[vid] = int(
                (await cl.get_coin_record_by_name(t.coin.name())).confirmed_block_index
            )

    await sync()

    def snapshot(vid):
        if vid not in tips:
            raise ValueError()
        tip = tips[vid]
        pk = hx(bytes(keys[vid].get_g1()))
        return dict(
            network="testnet11",
            generationId=g,
            owner=pk,
            ownerPublicKey=pk,
            authType="chia_bls",
            p2VaultPuzzleHash=hx(puzzle_hash_for_p2_vault(tip.launcher_id)),
            vault=dict(
                vaultLauncherId=vid,
                currentCoinId=hx(tip.coin.name()),
                currentPuzzleHash=hx(tip.coin.puzzle_hash),
                confirmedHeight=heights[vid],
                identityAttestRoot=hx(DEFAULT_IDENTITY_ATTEST_ROOT),
                identityVerified=False,
            ),
        )

    from solslot_api.generation_coin_evidence import read_confirmed_coin

    async def current(tip):
        return read_confirmed_coin(
            await node.get_coin_record_by_name_primary(hx(tip.coin.name())),
            tip.coin.name(),
        )

    hist = NS(
        state=settlement.next_pool, current=await current(settlement.successors[0])
    )
    reg_hist = NS(state=c["registry"], current=await current(settlement.successors[2]))
    rt = NS(
        settings=settings,
        provider=node,
        current_vault_snapshot=snapshot,
        index=NS(evidence=NS(economic_components={0: hist}, registry=reg_hist)),
    )
    if wallet_module != ORIGINAL:

        def no_old_registered_snapshot(vid):
            raise ValueError("No original-module receipt for this enrollment")

        rt.current_vault_snapshot = no_old_registered_snapshot
    monkeypatch.setattr(portfolio, "_runtime", lambda *_: rt)

    def record(id):
        return NS(
            launcher_id=id,
            full_puzhash=(payer if hx(id) == v1 else receiver).coin.puzzle_hash,
            p2_vault_puzhash=puzzle_hash_for_p2_vault(id),
            owner_pubkey=bytes(keys[hx(id)].get_g1()),
            auth_type=1,
            owner_evm_address=None,
        )

    monkeypatch.setattr(
        credential_auth,
        "require_vault_record",
        lambda vid: record(bytes32.from_hexstr(vid)),
    )

    def session(vid):
        return credential_auth.issue_vault_session(
            settings,
            credential_auth.VerifiedOwner(
                owner_key=hx(bytes(keys[vid].get_g1())),
                auth_type="chia_bls",
                vault_record=record(bytes32.from_hexstr(vid)),
            ),
            scope="vault",
        )[0]

    def app():
        a = FastAPI()
        a.include_router(router)
        a.dependency_overrides[get_settings] = lambda: settings
        a.state.vault_token_desk = TokenDesk(
            TokensJournal(tmp_path / "transfers.sqlite"),
            chain=partial(TokenChain, clock=clock),
            clock=clock,
        )
        return a

    urls = {v: "/customer/vaults/" + v + "/tokens" for v in tips}
    u = urls[v1]
    origin = {"Origin": "https://test.invalid"}
    evidence = []
    for asset, amount, expected in [
        ("xch", "151", "146"),
        (hx(cat), "719", "502"),
        (hx(sols), "777777", "123123"),
    ]:
        async with AsyncClient(
            transport=ASGITransport(app=app()), base_url="https://test.invalid"
        ) as w:
            assert (await w.get(u)).status_code == 401
            w.cookies.set(credential_auth.VAULT_SESSION_COOKIE, session(v1))
            assert (await w.get(urls[v2])).status_code == 403
            req = await w.get(u)
            assert req.status_code == 200, req.text
            catalog = req.json()
            ac = {i["assetId"]: i for i in catalog["assets"]}
            assert req.headers["cache-control"] == "no-store" and ac[hx(cat)][
                "balanceMojos"
            ] in (
                "1221",
                "502",
            )
            assert (
                ac[asset]["receiveAddress"] == encode_puzzle_hash(src, "txch")
                and ac[asset]["canSend"]
            )
            assert ac[asset]["receivePuzzleHash"] == hx(
                token_output_hash(
                    src, None if asset == "xch" else bytes32.from_hexstr(asset)
                )
            )
            assert hx(sgt) not in ac
            p = dict(
                assetId=asset,
                toAddress=encode_puzzle_hash(dst, "txch"),
                amountMojos=amount,
                feeMojos="3",
                requestId="first-payment-" + asset[-7:],
            )
            assert (await w.post(u + "/transfers", json=p)).status_code == 403
            for bad in (
                {"toAddress": encode_puzzle_hash(dst, "xch")},
                {"assetId": hx(sgt)},
                {"feeMojos": "9999999"},
                {"toAddress": v2},
                {"inputs": ["untrusted"]},
                {"amountMojos": "1.5"},
                {"amountMojos": "-2"},
                {"toAddress": encode_puzzle_hash(payer.launcher_id, "txch")},
                {"toAddress": encode_puzzle_hash(src, "txch")},
            ):
                bad_result = await w.post(
                    u + "/transfers", headers=origin, json={**p, **bad}
                )
                assert bad_result.status_code in (409, 422), (bad, bad_result.text)
            rr = await w.post(u + "/transfers", headers=origin, json=p)
            assert rr.status_code == 200, rr.text
            r = rr.json()
            ident = r["transferId"]
            path = u + "/transfers/" + ident
            assert (await w.post(u + "/transfers", headers=origin, json=p)).json()[
                "transferId"
            ] == ident
            alias = {**p, "requestId": "repeat-payment-" + asset[-7:]}
            assert (await w.post(u + "/transfers", headers=origin, json=alias)).json()[
                "transferId"
            ] == ident
            assert (
                await w.post(
                    u + "/transfers",
                    headers=origin,
                    json={**alias, "amountMojos": "41"},
                )
            ).status_code == 409
            assert r["state"] == "prepared" and r["currentVaultCoinId"] == hx(
                tips[v1].coin.name()
            )
            if asset != "xch":
                assert r["changeMojos"] == expected
            assert (
                await w.post(path + "/submit", json={}, headers=origin)
            ).status_code == 409
            safe = (await w.get(path + "/portable")).json()
            assert (
                safe["signed"] is False
                and safe["unsignedCoinSpends"]
                == r["walletRequest"]["params"]["coinSpends"]
            )
            j = app().state.vault_token_desk.j
            unsigned = SpendBundle.from_bytes(
                j.get((v1, g, hx(bytes(k.get_g1()))), ident)["unsigned"]
            )
            for sig in (
                G2Element(),
                signed(sim, unsigned, k2, True).aggregated_signature,
            ):
                bad = await w.post(
                    path + "/signatures",
                    json=dict(aggregatedSignature=hx(bytes(sig))),
                    headers=origin,
                )
                assert bad.status_code == 409, bad.text
            real = signed(sim, unsigned, k).aggregated_signature
            sigreq = await w.post(
                path + "/signatures",
                json=dict(aggregatedSignature=hx(bytes(real))),
                headers=origin,
            )
            assert sigreq.status_code == 200, sigreq.text
            assert sigreq.json()["state"] == "signed"
            portable = (await w.get(path + "/portable")).json()
            assert portable["signed"] and not portable["unsignedCoinSpends"]
            out = os.environ.get("TOKEN_API_SYNTHETIC_RECEIPT")
            if out:
                prefix = (
                    ""
                    if wallet_module == ORIGINAL
                    else ("paid-" if wallet_module == PAID else "v2-")
                )
                Path(out).with_name(
                    "api-sample-" + prefix + asset[-7:] + ".json"
                ).write_text(
                    json.dumps(
                        dict(
                            catalog=catalog,
                            request=p,
                            review=r,
                            signature=sigreq.json(),
                            walletReply={"aggregatedSignature": hx(bytes(real))},
                            portableUnsigned=safe,
                            portableSigned=portable,
                        ),
                        indent=2,
                    )
                    + "\n"
                )
            parts = portable["spendBundle"]
            wire = SpendBundle.from_json_dict(
                {
                    **parts,
                    "coin_spends": [
                        {**s, "coin": {**s["coin"], "amount": int(s["coin"]["amount"])}}
                        for s in parts["coin_spends"]
                    ],
                }
            )
            assert hx(wire.name()) == portable["spendBundleId"]
            if asset == "xch":
                # Recipient can broadcast the signed bytes directly to a Chia node.
                assert await cl.push_tx(wire) == OK
                assert (await w.get(path)).json()["state"] == "submitted"
            else:
                start = len(node.pushes)
                s = await w.post(path + "/submit", json={}, headers=origin)
                assert s.status_code == 200, s.text
                assert (
                    s.json()["state"] == "submission_pending"
                    and len(node.pushes) == start + 1
                )
                assert (await w.post(path + "/submit", json={}, headers=origin)).json()[
                    "state"
                ] == "submitted" and len(node.pushes) == start + 1
            # Complete simulator settlement, reopen a freshly constructed app.
            await sim.farm_block()
            t = tips[v1]
            vs = next(sp for sp in wire.coin_spends if sp.coin == t.coin)
            tips[v1] = t.advanced(vs, t.inner)
            await sync()
        async with AsyncClient(
            transport=ASGITransport(app=app()), base_url="https://test.invalid"
        ) as w:
            w.cookies.set(credential_auth.VAULT_SESSION_COOKIE, session(v1))
            final = await w.get(path)
            assert final.status_code == 200, final.text
            fr = final.json()
            assert fr["state"] == "confirmed" and fr["confirmedHeight"] > 0
            # Both user request IDs remain tied to the same payment after restart and confirmation.
            for payload in (p, alias):
                replay = await w.post(u + "/transfers", headers=origin, json=payload)
                assert (
                    replay.json()["transferId"] == ident
                    and replay.json()["state"] == "confirmed"
                )
            assert (await w.get(u + "/transfers")).json()["transfers"][0][
                "transferId"
            ] == ident
            result = await w.get(u)
            assert result.status_code == 200, result.text
            assert any(
                x["kind"] == "change" and x["assetId"] == asset
                for x in result.json()["recentDeposits"]
            )
            w.cookies.set(credential_auth.VAULT_SESSION_COOKIE, session(v2))
            assert (await w.get(path + "/portable")).status_code == 403
            received = (await w.get(urls[v2])).json()
            line = next(
                x
                for x in received["recentDeposits"]
                if x["coinId"] == r["payoutCoinId"]
            )
            assert (line["kind"], line["amountMojos"], line["confirmedHeight"]) == (
                "deposit",
                amount,
                fr["confirmedHeight"],
            )
            evidence.append(
                dict(
                    assetId=asset,
                    sourceVault=v1,
                    destinationVault=v2,
                    review=r,
                    recipientActivity=line,
                    spendBundleId=fr["spendBundleId"],
                    confirmedHeight=fr["confirmedHeight"],
                )
            )
    # An external wallet sends genuine SOLS into a different, historical pool
    # custody puzzle. The same receiver now owns both spendable and restricted
    # balances of the very same CAT. Dust of that CAT outer does not pass lineage.
    from solslot_api.generation_customer_portfolio import _dashboard_sols
    from solslot_puzzles.vault_sols_v1 import puzzle_for_vault_sols_inner
    from solslot_puzzles.vault_token_transfers import build_vault_token_send

    config = settlement.next_pool.config()
    receiver_locked = puzzle_for_vault_sols_inner(
        config=config, vault_launcher_id=receiver.launcher_id
    )
    chain = TokenChain(rt, clock=clock)
    view = await chain.catalog(snapshot(v1))
    locked = build_vault_token_send(
        vault=tips[v1],
        inputs=tuple(select(view.inputs[hx(sols)], 17)),
        asset_id=sols,
        destination_inner_hash=receiver_locked.get_tree_hash(),
        amount=17,
        fee_mojos=0,
        timestamp=clock(),
    )
    assert await cl.push_tx(signed(sim, locked.spend_bundle, k)) == OK
    await sim.farm_block()
    tips[v1] = locked.successor
    await sync()
    v = await chain.catalog(snapshot(v2))
    row = next(a for a in v.catalog["assets"] if a["assetId"] == hx(sols))
    assert (row["balanceMojos"], row["spendableMojos"], row["restrictedMojos"]) == (
        "777794",
        "777777",
        "17",
    )
    observes = []
    confirmed_custody, restricted, _ = await _dashboard_sols(
        node,
        config,
        snapshot(v2),
        receiver.launcher_id,
        await current(tips[v2]),
        observes,
    )
    assert (confirmed_custody, restricted) == (777777, 17) and len(
        {r.coin.name() for r in observes}
    ) == len(observes)
    # Confirmed holdings survive a local reservation. Transferable custody is
    # an ownership amount; the available-to-send balance can temporarily be lower.
    held = v.inputs[hx(sols)][0].coin
    locked_view = await chain.catalog(snapshot(v2), held={hx(held.name())})
    blocked = next(a for a in locked_view.catalog["assets"] if a["assetId"] == hx(sols))
    assert (
        blocked["balanceMojos"],
        blocked["restrictedMojos"],
        blocked["spendableMojos"],
    ) == (
        "777794",
        "17",
        "0",
    )
    view_closed = await chain.catalog(snapshot(v2), sends=False)
    assert (
        view_closed.catalog["receiveInnerPuzzleHash"] is None
        and view_closed.catalog["recentDeposits"]
    )
    for asset in view_closed.catalog["assets"]:
        assert (
            asset["receiveAddress"]
            is asset["receiveInnerPuzzleHash"]
            is asset["receivePuzzleHash"]
            is None
        )
        assert not asset["canReceive"] and not asset["canSend"]
    assert (
        next(a for a in view_closed.catalog["assets"] if a["assetId"] == hx(sols))[
            "balanceMojos"
        ]
        == "777794"
    )
    # The recipient independently signs and sends part of the received SOLS onward.
    async with AsyncClient(
        transport=ASGITransport(app=app()), base_url="https://test.invalid"
    ) as w:
        w.cookies.set(credential_auth.VAULT_SESSION_COOKIE, session(v2))
        u2 = urls[v2]
        rr = await w.post(
            u2 + "/transfers",
            headers=origin,
            json=dict(
                assetId=hx(sols),
                toAddress=encode_puzzle_hash(src, "txch"),
                amountMojos="100",
                feeMojos="0",
            ),
        )
        assert rr.status_code == 200, rr.text
        r = rr.json()
        op = r["transferId"]
        path = u2 + "/transfers/" + op
        j = app().state.vault_token_desk.j
        unsigned = SpendBundle.from_bytes(
            j.get((v2, g, hx(bytes(k2.get_g1()))), op)["unsigned"]
        )
        result = await w.post(
            path + "/signatures",
            headers=origin,
            json={
                "aggregatedSignature": hx(
                    bytes(signed(sim, unsigned, k2).aggregated_signature)
                )
            },
        )
        assert result.status_code == 200, result.text
        assert (
            await w.post(path + "/submit", headers=origin, json={})
        ).status_code == 200
        await sim.farm_block()
        t = tips[v2]
        vs = next(cs for cs in unsigned.coin_spends if cs.coin == t.coin)
        tips[v2] = t.advanced(vs, t.inner)
        await sync()
        final = (await w.get(path)).json()
        assert final["state"] == "confirmed", final
        confirmed_return = final["confirmedHeight"]
        assert (
            await cl.get_coin_record_by_name(bytes32.from_hexstr(r["payoutCoinId"]))
        ).confirmed_block_index == confirmed_return
        settings.vault_token_sends_enabled = False
        closed = await w.get(u2)
        assert (
            closed.status_code == 200
            and closed.json()["receiveInnerPuzzleHash"] is None
        ), closed.text
        assert (
            await w.post(path + "/submit", headers=origin, json={})
        ).status_code == 503
        assert (await w.get(path)).json()["state"] == "confirmed"
    with pytest.raises(ValueError, match="differ"):
        await native_token_vault(
            snapshot(v2),
            receiver.launcher_id,
            await current(tips[v2]),
            node,
            b.pool_launcher,
            b.bridge_policy,
            pinned_module=bytes32.zeros,
        )
    out = os.environ.get("TOKEN_API_SYNTHETIC_RECEIPT")
    if out:
        dest = Path(out)
        prefix = "paid-" if wallet_module == PAID else "v2-"
        if wallet_module != ORIGINAL:
            dest = dest.with_name("api-transfers-" + prefix[:-1] + ".json")
        dest.write_text(
            json.dumps(
                dict(
                    environment="isolated Chia SpendSim on Testnet11 consensus parameters",
                    vaultProgram=wallet_module,
                    vaultProgramHash=hx(b.vault_module),
                    receivedAndSentOnward=dict(
                        amountMojos="100", confirmedHeight=confirmed_return
                    ),
                    checks="HTTP real-cookie, primary reads, valid signature, reversible transport failure, restart, replay and measured receiver outputs",
                    portfolio=dict(
                        totalMojos="777794",
                        transferableCustodyMojos="777777",
                        restrictedMojos="17",
                    ),
                    transfers=evidence,
                ),
                indent=2,
            )
            + "\n"
        )
