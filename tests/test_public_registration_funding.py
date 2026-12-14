"""Public registration uses only the three funded seeds and verified native change."""

import asyncio
from hashlib import sha256
import json
from pathlib import Path

from chia_rs import AugSchemeMPL
from eth_account import Account
import httpx
import pytest

from solslot_api.generation_customer_factory import (
    configured_generation_customers,
    load_customer_policy,
)
from solslot_api.generation_customer_store import read_consent
from solslot_api.generation_operations import reconcile_saved_operation
from solslot_api.faucet import Faucet
from tests.test_generation_customer_routes import customer
from tests.test_generation_customer_launch import sign
from tests.test_generation_genesis_core import core


def public_policy(generation, puzzle, creations, fees, now):
    amounts = {**creations, **fees}
    return {
        "schema": "solslot.public-registration-funding.v3",
        "network": "mainnet",
        "generationId": generation,
        "fundingPuzzleHash": puzzle,
        "creationParentIds": sorted(creations),
        "feeParentIds": sorted(fees),
        "maximumCreationParentMojos": max(creations.values()),
        "maximumFeeParentMojos": max(fees.values()),
        "maximumFeeMojos": 100,
        "issuedAt": now - 1,
        "allocatedMojos": sum(amounts.values()),
        "seedAmountsMojos": amounts,
    }


@pytest.mark.parametrize("core", ["mainnet"], indirect=True)
@pytest.mark.asyncio
async def test_two_unrelated_wallets_from_one_creation_seed_and_recovered_change(
    customer,
):
    p = customer
    generation = p.settings.deployment_generation_id
    holdings = {
        "0x" + r.coin.name().hex(): int(r.coin.amount)
        for r in await p.c.client.get_coin_records_by_puzzle_hash(
            p.c.faucet.address_puzzle_hash
        )
        if not r.spent and r.coin.amount > 1
    }
    creation = next(iter(p.runtime.policy.allowed_parent_ids))
    fee = next(iter(p.runtime.policy.allowed_fee_ids))
    configured = public_policy(
        generation,
        p.c.faucet.address_hex,
        {creation: holdings[creation]},
        {fee: holdings[fee]},
        p.now[0],
    )
    path = Path(p.settings.generation_customer_policy_path)
    path.write_text(json.dumps(configured))
    p.settings.generation_customer_policy_hash = (
        "0x" + sha256(path.read_bytes()).hexdigest()
    )
    p.settings.mainnet_customer_registration_only = True

    def restart():
        # A fresh signer object models an ordinary process / credential restart without sharing in-memory reservations.
        return configured_generation_customers(
            p.settings,
            index=p.index,
            provider=p.node,
            journal=p.journal,
            registry=p.registry,
            clock=lambda: p.now[0],
            mainnet_registration_signer=Faucet.from_master_private_key_hex(
                bytes(p.c.faucet.master_sk).hex(), "mainnet"
            ),
        )

    rt = restart()
    app = p.app.routes[-1].app
    app.state.generation_customers = rt
    base = p.customer_path + "/registration"
    c1 = p.client
    bls = AugSchemeMPL.key_gen(b"p" * 32)
    evm = Account.from_key(b"e" * 32)
    request1 = {
        "generationId": generation,
        "owner": "0x" + bytes(bls.get_g1()).hex(),
        "authType": "chia_bls",
    }
    request2 = {"generationId": generation, "owner": evm.address, "authType": "evm"}

    async def create_review(client, req):
        result = await client.post(base + "/reviews", json=req)
        assert result.status_code == 200, result.text
        return result.json()

    async def signed(client, doc, key):
        return await client.post(
            base + "/reviews/" + doc["registrationId"] + "/authorize",
            json={
                "generationId": generation,
                "signature": sign(read_consent(doc["review"]), key),
            },
        )

    async def finish(client, doc, *, offline=False):
        identity = doc["registrationId"]
        url = base + "/reviews/" + identity
        if offline:
            await (
                rt.fulfill_public_requests_once()
            )  # original browser left immediately after signing
            send = await client.get(url)
        else:
            send = await client.post(url + "/submit", json={"generationId": generation})
        assert send.status_code == 200, send.text
        await p.c.sim.farm_block()
        await reconcile_saved_operation(
            p.journal, send.json()["operationId"], p.node, clock=lambda: p.now[0]
        )
        observed = await rt.reconcile_once()
        if observed != 1:
            from solslot_api.state import VaultRecord

            await rt._reconcile_one(identity, VaultRecord)
        assert observed == 1
        assert (await client.get(url)).json()["stage"] == "VAULT_READY"
        opening = await client.post(url + "/connect", json={"generationId": generation})
        assert opening.status_code == 200, opening.text
        assert opening.json()["vaultLauncherId"] == doc["vaultLauncherId"]
        return send.json()["operationId"]

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=p.app),
            base_url="https://test",
            headers={"origin": "https://test"},
        ) as c2:
            r1, r2 = await asyncio.gather(
                create_review(c1, request1), create_review(c2, request2)
            )
            assert (
                r1["review"]["fundingCoinId"]
                == r2["review"]["fundingCoinId"]
                == creation
            )
            assert r1["registrationId"] != r2["registrationId"]
            assert not rt.store.held_funding_ids()
            assert not rt.store.has_registration(r1["registrationId"])
            assert (await create_review(c1, request1)) == r1
            # Cross-browser or invalid-signer submissions never acquire a funding reservation.
            assert (await signed(c2, r1, bls)).status_code == 409
            assert (
                await signed(c1, r1, AugSchemeMPL.key_gen(b"q" * 32))
            ).status_code == 409
            await rt.fulfill_public_requests_once()
            assert not rt.store.held_funding_ids() and p.node.pushes == 0
            # A process restart preserves the review without an extra disk reservation.
            rt.close()
            rt = restart()
            app.state.generation_customers = rt
            assert (
                await c1.get(base + "/reviews/" + r1["registrationId"])
            ).json() == r1
            first = await signed(c1, r1, bls)
            assert first.status_code == 200, first.text
            assert (await signed(c1, r1, bls)).json()["operationId"] == first.json()[
                "operationId"
            ]
            assert (await signed(c2, r2, evm)).json()["detail"][
                "code"
            ] == "CUSTOMER_REVIEW_SUPERSEDED"
            blocked = await c2.post(base + "/reviews", json=request2)
            assert (
                blocked.status_code == 503
                and blocked.json()["detail"]["code"] == "CUSTOMER_REGISTRATION_BUSY"
            )
            rt.close()
            rt = restart()
            app.state.generation_customers = rt
            first_op = await finish(c1, r1, offline=True)
            assert p.journal.saved_funding(first_op)["feeCoinId"] == fee
            rt.close()
            rt = restart()
            app.state.generation_customers = rt
            from chia_rs.sized_bytes import bytes32

            previous = bytes32.from_hexstr(r1["vaultLauncherId"])
            assert p.registry.remove(previous)
            assert p.registry.get(previous) is None
            await rt.reconcile_once()
            assert (
                p.registry.get(previous) is not None
            )  # rebuild private registry from verified custody
            rt.verified_observations.clear()  # browser returns before the post-restore observation batch
            assert (await rt.login_snapshot(r1["vaultLauncherId"]))[
                "owner"
            ] == request1["owner"]
            r3 = await create_review(c2, request2)
            assert (
                r3["registrationId"] != r2["registrationId"]
                and r3["vaultLauncherId"] != r1["vaultLauncherId"]
            )
            assert r3["review"]["fundingCoinId"] in rt.public_funding.heads("creation")
            assert r3["review"]["fundingCoinId"] != creation
            assert (await signed(c2, r2, evm)).status_code == 409
            second = await signed(c2, r3, evm)
            assert second.status_code == 200, second.text
            assert r3["typedData"]["domain"]["chainId"] == 1
            second_op = await finish(c2, r3)
            assert p.journal.saved_funding(second_op)["feeCoinId"] != fee
            assert p.node.pushes == 2
            assert set(rt.public_funding.heads("creation").values()) == {
                holdings[creation] - 2
            }
            total_fees = sum(
                int(p.journal.saved_funding(o)["feeMojos"])
                for o in (first_op, second_op)
            )
            assert set(rt.public_funding.heads("fee").values()) == {
                holdings[fee] - total_fees
            }
            assert (await c1.post(base + "/reviews", json=request1)).status_code == 409
    finally:
        rt.close()


@pytest.mark.parametrize(
    "mutation",
    [
        "extra_seed",
        "unbounded",
        "unknown_fee_parent",
        "missing_amount",
        "wrong_network",
        "amount_over_limit",
        "extra_total",
        "no_key_limit",
        "negative_amount",
        "extra_field",
        "old_schema",
        "future_issued",
    ],
)
def test_public_policy_is_finite_and_network_bound(tmp_path, mutation):
    h = lambda ch: "0x" + ch * 64
    doc = public_policy(
        h("a"),
        h("b"),
        {h("1"): 2_000_000},
        {h("2"): 1_000_000_000, h("3"): 9_998_998_000_000},
        100,
    )
    if mutation == "extra_seed":
        doc["seedAmountsMojos"][h("4")] = 100
    elif mutation == "unbounded":
        doc["maximumFeeParentMojos"] = 10**18
    elif mutation == "unknown_fee_parent":
        doc["feeParentIds"].append(h("5"))
    elif mutation == "missing_amount":
        del doc["seedAmountsMojos"][h("3")]
    elif mutation == "wrong_network":
        doc["network"] = "testnet11"
    elif mutation == "amount_over_limit":
        doc["allocatedMojos"] = 10**13 + 1
    elif mutation == "extra_total":
        doc["allocatedMojos"] += 2
    elif mutation == "no_key_limit":
        doc["maximumFeeMojos"] = 10**10
    elif mutation == "negative_amount":
        doc["seedAmountsMojos"][h("2")] = -100
    elif mutation == "extra_field":
        doc["expiresAt"] = 123
    elif mutation == "old_schema":
        doc["schema"] = "solslot.customer-funding-policy.v2"
    elif mutation == "future_issued":
        doc["issuedAt"] = 999
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(doc))
    with pytest.raises(ValueError):
        load_customer_policy(
            path,
            "0x" + sha256(path.read_bytes()).hexdigest(),
            h("a"),
            now=100,
            network="mainnet",
        )


@pytest.mark.parametrize("auth_type", ["evm", "chia_bls"])
def test_unsigned_preview_order_is_stable_and_preserves_eligible_consent(auth_type):
    from types import SimpleNamespace

    from solslot_api.generation_customer_runtime import _preview_candidates

    parents = ["0x" + sha256(bytes([i])).hexdigest() for i in range(4)]
    binding = object()
    owners = [
        "0x" + format(i, "040x" if auth_type == "evm" else "096x") for i in range(100)
    ]

    def order(owner, available, preview=None, now=1):
        return _preview_candidates(
            available,
            bindings=binding,
            owner=owner,
            auth_type=auth_type,
            preview=preview,
            now=now,
        )

    assert {order(owner, parents)[0] for owner in owners} == set(parents)
    for owner in owners:
        ranked = order(owner, parents)
        assert order(owner, reversed(parents)) == ranked
        assert order(owner, set(parents) - {ranked[0]}) == ranked[1:]
        prior = SimpleNamespace(
            bindings=binding,
            owner=owner,
            auth_type=auth_type,
            expires_at=2,
            funding_coin_id=bytes.fromhex(ranked[-1][2:]),
        )
        assert order(owner, parents, prior)[0] == ranked[-1]
        assert order(owner, ranked[:-1], prior) == ranked[:-1]
        assert order(owner, [], prior) == []
        assert order(owner, parents, prior, now=2) == ranked
        for field, changed in (
            ("bindings", object()),
            ("owner", "other"),
            ("auth_type", "other"),
        ):
            invalid = SimpleNamespace(**{**vars(prior), field: changed})
            assert order(owner, parents, invalid) == ranked


@pytest.mark.parametrize("core", ["mainnet"], indirect=True)
@pytest.mark.asyncio
async def test_distinct_public_inputs_survive_restart_and_confirm_together(customer):
    """A second wallet may race, but only one consent per input can progress."""
    from contextlib import AsyncExitStack
    from solslot_api.generation_customer_runtime import _preview_candidates

    p = customer
    generation = p.settings.deployment_generation_id
    holdings = {
        "0x" + record.coin.name().hex(): int(record.coin.amount)
        for record in await p.c.client.get_coin_records_by_puzzle_hash(
            p.c.faucet.address_puzzle_hash
        )
        if not record.spent and 1 < record.coin.amount <= 1_000_000_000
    }
    first, second, fee1, fee2 = sorted(holdings)[:4]
    creations = {coin: holdings[coin] for coin in (first, second)}
    fees = {coin: holdings[coin] for coin in (fee1, fee2)}
    policy = public_policy(
        generation, p.c.faucet.address_hex, creations, fees, p.now[0]
    )
    path = Path(p.settings.generation_customer_policy_path)
    path.write_text(json.dumps(policy))
    p.settings.generation_customer_policy_hash = (
        "0x" + sha256(path.read_bytes()).hexdigest()
    )
    p.settings.mainnet_customer_registration_only = True

    def restart():
        rt = configured_generation_customers(
            p.settings,
            index=p.index,
            provider=p.node,
            journal=p.journal,
            registry=p.registry,
            clock=lambda: p.now[0],
            mainnet_registration_signer=Faucet.from_master_private_key_hex(
                bytes(p.c.faucet.master_sk).hex(), "mainnet"
            ),
        )
        p.app.routes[-1].app.state.generation_customers = rt
        return rt

    # Select two wallets with distinct first choices and one racing the first.
    wallets = []
    wanted = [first, second, first]
    for i in range(100):
        key = AugSchemeMPL.key_gen(
            sha256(f"parallel registration {i}".encode()).digest()
        )
        owner = "0x" + bytes(key.get_g1()).hex()
        ranked = _preview_candidates(
            creations,
            bindings=None,
            owner=owner,
            auth_type="chia_bls",
            preview=None,
            now=0,
        )
        if ranked[0] == wanted[len(wallets)]:
            wallets.append((key, owner))
            if len(wallets) == len(wanted):
                break
    assert len(wallets) == 3
    base = p.customer_path + "/registration/reviews"
    async with AsyncExitStack() as stack:
        rt = restart()
        stack.callback(lambda: rt.close())
        clients = [
            await stack.enter_async_context(
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=p.app),
                    base_url="https://test",
                    headers={"origin": "https://test"},
                )
            )
            for _ in wallets
        ]
        reviews = []
        for client, (_, owner) in zip(clients, wallets):
            reply = await client.post(
                base,
                json={
                    "generationId": generation,
                    "owner": owner,
                    "authType": "chia_bls",
                },
            )
            assert reply.status_code == 200
            reviews.append(reply.json())
        assert [r["review"]["fundingCoinId"] for r in reviews] == wanted
        assert not rt.store.held_funding_ids()
        rt.close()
        rt = restart()
        results = await asyncio.gather(
            *(
                client.post(
                    base + "/" + review["registrationId"] + "/authorize",
                    json={
                        "generationId": generation,
                        "signature": sign(read_consent(review["review"]), key),
                    },
                )
                for client, review, (key, _) in zip(clients, reviews, wallets)
            )
        )
        assert sorted(r.status_code for r in results) == [200, 200, 409]
        assert (
            next(r for r in results if r.status_code == 409).json()["detail"]["code"]
            == "CUSTOMER_REVIEW_SUPERSEDED"
        )
        winners = [i for i, r in enumerate(results) if r.status_code == 200]
        assert {wanted[i] for i in winners} == set(creations)
        assert p.node.pushes == 0
        rt.close()
        rt = restart()
        await rt.fulfill_public_requests_once()
        assert p.node.pushes == 2
        await p.c.sim.farm_block()
        for i in winners:
            await reconcile_saved_operation(
                p.journal,
                results[i].json()["operationId"],
                p.node,
                clock=lambda: p.now[0],
            )
        assert await rt.reconcile_once() == 2
        for i in winners:
            confirmed = await clients[i].get(base + "/" + reviews[i]["registrationId"])
            assert confirmed.json()["stage"] == "VAULT_READY"
            assert confirmed.json()["vaultLauncherId"] == reviews[i]["vaultLauncherId"]
        assert not set(creations).intersection(rt.public_funding.heads("creation"))
        await rt.fulfill_public_requests_once()
        assert p.node.pushes == 2
