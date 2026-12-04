"""Actual authenticated FastAPI -> original-vault native m/t -> simulator, separately enrolled holder keys."""

import hashlib
import json
import os
import sqlite3
from pathlib import Path
from types import SimpleNamespace as NS
from secrets import token_urlsafe
import pytest
from fastapi import FastAPI
from httpx import AsyncClient, ASGITransport
from chia.types.coin_spend import CoinSpend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia_rs import SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from solslot_api import credential_auth, protocol_admission
from solslot_api.generation_customer_launch import CustomerLaunchBindings
from solslot_api.generation_storage import connect_generation_sqlite
from solslot_api.vault_card_store import VaultCardStore
from solslot_api.verified_holder_gift import GiftDesk, GiftChain
from solslot_api.verified_holder_gift_routes import (
    router,
    get_settings,
    configure_gifts,
)
from solslot_api.secondary_chain import h
from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_vault import vault_inner
from solslot_puzzles.testing import holder_resale_fixture as fx


def test_gift_feature_requires_explicit_current_journal_paths(tmp_path):
    settings = NS(
        network="testnet11",
        verified_holder_gifts_enabled=False,
        admin_db_path=str(tmp_path / "admin.db"),
        payment_purchase_db_path=str(tmp_path / "purchase.db"),
        verified_holder_gift_purchase_journals=[],
    )
    assert configure_gifts(settings, object()) is None and not list(tmp_path.iterdir())
    settings.verified_holder_gifts_enabled = True
    assert configure_gifts(settings, object()) is None
    settings.verified_holder_gift_purchase_journals = [
        settings.payment_purchase_db_path
    ]
    assert isinstance(configure_gifts(settings, object()), GiftDesk)
    settings.network = "mainnet"
    assert configure_gifts(settings, object()) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("submit_direct", [False, True])
async def test_two_private_sessions_verified_gift_with_no_payment(
    tmp_path, monkeypatch, submit_direct
):
    old = "vault_singleton_inner_generation_v1.clsp"
    # Only change the fixture vault programs chosen for initial issuance and stamp.
    # All consensus execution, original singleton launcher and ID bridge spends stay real.
    monkeypatch.setattr(fx, "fresh_vault_inner", vault_inner)
    monkeypatch.setattr(
        fx,
        "load_puzzle",
        lambda name: load_puzzle(
            old if name == "vault_holder_resale_v1.clsp" else name
        ),
    )
    async with fx.verified_sale_fixture() as (
        sim,
        cl,
        vaults,
        deed,
        keys,
        _ignored_funds,
    ):
        seller, buyer = vaults
        # Existing test transport and synthetic issuer inventory registry, no fake wallet signatures or coins.
        from solslot_puzzles.generation_mint import GenerationMint
        from tests.test_secondary_paid_market_http import SimRPC

        mint = object.__new__(GenerationMint)
        object.__setattr__(mint, "launcher_id", deed.mint_launcher_id)
        entry = NS(coin=deed.coin, terms=NS(deed_launcher_id=deed.launcher_id))
        hist = NS(
            state=mint,
            transitions=[NS(edition=1, before=NS(inventories=lambda _: [entry]))],
        )
        node = SimRPC(sim, cl)
        runtime = NS(
            provider=node, index=NS(evidence=NS(economic_components={"mint": hist}))
        )
        b = CustomerLaunchBindings(
            fx.b32(1),
            fx.b32(2),
            fx.b32(15),
            bytes32(seller.inner.uncurry()[1].at("rrrrrf").as_atom()),
            load_puzzle(old).get_tree_hash(),
        )

        class Chain(GiftChain):
            def bindings(self):
                return b.validate()

            def clock(self):
                return int(sim.timestamp)

        gen = h(b.generation)
        directory = tmp_path / "generations" / gen[2:]
        directory.mkdir(parents=True)
        p = directory / "primary.db"
        bank = directory / "bank.db"
        for path in (p, bank):
            with connect_generation_sqlite(path, generation_id=gen) as db:
                pass
            VaultCardStore(path)
        chain = Chain(runtime, (p, bank))
        assert chain.signature_domain == fx.DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA
        # Create a genuine fresh but unstamped recipient. A valid wallet address or even a
        # registered singleton is insufficient without confirmed private-ID ancestry.
        from chia_rs import G2Element
        from solslot_puzzles.vault_driver import one_leaf_merkle_root

        acs = fx.Program.to(1)
        coins = await cl.get_coin_records_by_puzzle_hash(
            acs.get_tree_hash(), include_spent_coins=False
        )
        origin = next(x.coin for x in coins if x.coin.amount > 2)
        fresh = fx.Coin(origin.name(), fx.SINGLETON_LAUNCHER_HASH, uint64(1)).name()
        unsigned_vault = vault_inner(
            vault_launcher_id=fresh,
            owner_pubkey=bytes(keys[1].get_g1()),
            auth_type=1,
            members_merkle_root=one_leaf_merkle_root(bytes(keys[1].get_g1())),
            pool_launcher_id=b.pool_launcher,
            zkpassport_bridge_policy_hash=b.bridge_policy,
        )
        conditions, launch = fx.launch_conditions_and_coinsol(
            origin, unsigned_vault, [], uint64(1)
        )
        conditions.append(
            fx.Program.to([51, acs.get_tree_hash(), int(origin.amount) - 1])
        )
        assert (
            await cl.push_tx(
                SpendBundle(
                    [fx.make_spend(origin, acs, fx.Program.to(conditions)), launch],
                    G2Element(),
                )
            )
        )[0] == Status.SUCCESS
        await sim.farm_block()
        monkeypatch.setattr(protocol_admission, "time", NS(time=chain.clock))
        settings = NS(
            network="testnet11",
            deployment_generation_id=gen,
            vault_session_jwt_secret=token_urlsafe(40),
            vault_session_ttl_seconds=3600,
            verified_holder_gifts_enabled=True,
            alpha_writes_enabled=True,
            launch_control_enabled=False,
            generation_customer_public_origin="https://test.invalid",
        )
        owner = [h(k.get_g1()) for k in keys]
        ids = [h(v.launcher_id) for v in vaults]

        def record(i):
            return NS(
                launcher_id=vaults[i].launcher_id,
                owner_pubkey=bytes(keys[i].get_g1()),
                owner_evm_address=None,
                auth_type=1,
            )

        monkeypatch.setattr(
            credential_auth, "require_vault_record", lambda i: record(ids.index(i))
        )
        tokens = [
            credential_auth.issue_vault_session(
                settings, credential_auth.VerifiedOwner(owner[i], "chia_bls", record(i))
            )[0]
            for i in range(2)
        ]
        state = tmp_path / "gifts.db"

        def app():
            a = FastAPI()
            a.include_router(router)
            a.dependency_overrides[get_settings] = lambda: settings
            a.state.verified_holder_gifts = GiftDesk(state, chain)
            return a

        base = ["/customer/vaults/" + i + "/deed-gifts" for i in ids]
        did = h(deed.launcher_id)

        def hdr(i):
            return {
                "Authorization": "Bearer " + tokens[i],
                "Origin": "https://test.invalid",
            }

        body = {"deedId": did, "recipientVaultId": ids[1]}

        def sign(v, i):
            sp = v["wallet_request"]["coin_spends"][0]
            c = sp["coin"]
            s = CoinSpend.from_json_dict(
                dict(
                    coin=dict(
                        parent_coin_info=c["parentCoinInfo"],
                        puzzle_hash=c["puzzleHash"],
                        amount=int(c["amount"]),
                    ),
                    puzzle_reveal=sp["puzzleReveal"],
                    solution=sp["solution"],
                )
            )
            return h(fx.signed([s], [keys[i]]).aggregated_signature)

        async with AsyncClient(
            transport=ASGITransport(app=app()), base_url="https://test.invalid"
        ) as w:

            async def start(**kw):
                return await w.post(base[0], json={**body, **kw}, headers=hdr(0))

            book = await w.get(base[0], headers=hdr(0))
            assert book.json()["available"] and not book.json()["operations"], book.text
            assert (await w.post(base[0], json=body)).status_code == 401
            assert (
                await start(recipientVaultId="txch1normaladdress")
            ).status_code == 422
            assert (await start(recipientVaultId=ids[0])).status_code == 409
            assert (await start(recipientVaultId=h(fx.b32(77)))).status_code == 409
            plain = await start(recipientVaultId=h(fresh))
            assert plain.status_code == 409 and "currently verified" in plain.text, (
                plain.text
            )
            assert (await start(networkFeeMojos="1")).status_code == 422
            settings.verified_holder_gifts_enabled = False
            assert (await start()).status_code == 503
            settings.verified_holder_gifts_enabled = True
            # A real purchase index schema, generation-bound, in the second and independently retained journal.
            # Native-only policy excludes ALL of its entries, even if labelled refunded/expired.
            for label in ("bank_pending", "refunded", "expired"):
                with sqlite3.connect(bank) as db:
                    db.execute(
                        "INSERT INTO vault_card_orders(purchase_id,release_id,document) VALUES(?,?,?)",
                        (
                            "synthetic-" + label,
                            label,
                            json.dumps(dict(deed_launcher_ids=[did], state=label)),
                        ),
                    )
                locked = await start()
                assert locked.status_code == 409 and "card or bank" in locked.text, (
                    locked.text
                )
                with sqlite3.connect(bank) as db:
                    db.execute(
                        "DELETE FROM vault_card_orders WHERE release_id=?", (label,)
                    )
            st = await start()
            assert st.status_code == 200, st.text
            op = st.json()["id"]
            url = [x + "/" + op for x in base]
            assert (await w.get(url[1], headers=hdr(0))).status_code == 403
            assert (await w.post(url[1] + "/decline", headers=hdr(1))).json()[
                "state"
            ] == "declined"
            assert (
                await w.post(
                    url[0] + "/signatures",
                    headers=hdr(0),
                    json={"aggregateSignature": sign(st.json(), 0)},
                )
            ).status_code == 409
            sim.pass_time(uint64(2))
            await sim.farm_block()
            expired = (await start()).json()
            sim.pass_time(uint64(122))
            await sim.farm_block()
            rq = await w.post(
                base[0] + "/" + expired["id"] + "/signatures",
                headers=hdr(0),
                json={"aggregateSignature": sign(expired, 0)},
            )
            assert rq.status_code == 409 and "expired" in rq.text
            start_req = await start()
            assert start_req.status_code == 200, start_req.text
            op = start_req.json()["id"]
            url = [x + "/" + op for x in base]
            assert (await w.post(url[0] + "/submit", headers=hdr(0))).status_code == 409
            settings.verified_holder_gifts_enabled = False
            closed = await w.get(url[0], headers=hdr(0))
            assert closed.status_code == 200 and "wallet_request" not in closed.json()
            settings.verified_holder_gifts_enabled = True
            first = await w.get(url[0], headers=hdr(0))
            r = first.json()
            s = sign(r, 0)
            second = (await w.get(url[1], headers=hdr(1))).json()
            t = sign(second, 1)
            assert (
                r["summary"]["priceMojos"] == r["summary"]["networkFeeMojos"] == "0"
                and len(second["wallet_request"]["all_spends"]) == 3
            )
            bad = await w.post(
                url[1] + "/signatures", headers=hdr(1), json={"aggregateSignature": s}
            )
            assert bad.status_code == 409

            def reply(sig):
                return {"aggregateSignature": sig}

            assert (
                await w.post(url[0] + "/signatures", headers=hdr(0), json=reply(s))
            ).json()["state"] == "awaiting_signatures"
            assert (
                await w.post(url[0] + "/signatures", headers=hdr(0), json=reply(s))
            ).status_code == 409
            assert (await w.post(url[0] + "/submit", headers=hdr(0))).status_code == 409
            done = await w.post(url[1] + "/signatures", headers=hdr(1), json=reply(t))
            assert done.status_code == 200, done.text
            assert done.json()["state"] == "ready_to_submit" and not node.seen
            from tests.test_verified_peer_purchase_evidence import purchase, clear_synthetic_row
            purchase(bank,did,state="refunded")
            declined_export = await w.get(url[0] + "/export", headers=hdr(0))
            assert declined_export.status_code == 409 and declined_export.json()["detail"]["code"]=="deed_in_fiat_recovery"
            assert (await w.get(url[0], headers=hdr(0))).json()["state"]=="ready_to_submit"
            assert (await w.post(url[0]+"/submit", headers=hdr(0))).status_code==409
            assert not node.seen
            clear_synthetic_row(bank)
            settings.verified_holder_gifts_enabled=False
            assert (await w.get(url[0]+"/export", headers=hdr(0))).status_code==503
            assert (await w.get(url[0], headers=hdr(0))).json()["state"]=="ready_to_submit"
            settings.verified_holder_gifts_enabled=True
            exported = (await w.get(url[0] + "/export", headers=hdr(0))).json()
            assert "spendBundle" in exported, exported
            from chia.wallet.trading.offer import Offer

            tx = SpendBundle.from_json_dict(exported["spendBundle"])
            assert bytes(
                Offer.from_bech32(exported["signedOffer"]).to_valid_spend()
            ) == bytes(tx)
            assert (
                exported["signedOfferTextSha256"]
                == "0x" + hashlib.sha256(exported["signedOffer"].encode()).hexdigest()
            )

            async def account(i):
                from solslot_api.generation_customer_vault import (
                    resolve_native_identity_vault,
                )
                from solslot_puzzles.vault_driver import puzzle_for_p2_vault

                v = await resolve_native_identity_vault(
                    bindings=b, launcher=vaults[i].launcher_id, provider=node
                )
                return dict(
                    schema="solslot.current-customer-session.v1",
                    network="testnet11",
                    owner=owner[i],
                    ownerPublicKey=owner[i],
                    generationId=gen,
                    vaultLauncherId=ids[i],
                    authType="chia_bls",
                    walletSource="sage",
                    vault=v.public(),
                    registrationId=h(fx.b32(80 + i)),
                    profileHash=h(fx.b32(82 + i)),
                    p2VaultPuzzleHash=h(
                        puzzle_for_p2_vault(v.launcher).get_tree_hash()
                    ),
                    checkedAt=chain.clock(),
                    sessionExpiresAt=chain.clock() + 900,
                )

            if not submit_direct and (
                path := os.environ.get("SOLSLOT_GIFT_WALLET_VECTOR")
            ):
                Path(path).write_text(
                    json.dumps(
                        dict(
                            now=chain.clock(),
                            sender=await account(0),
                            recipient=await account(1),
                            review=r,
                            signatures=[s, t],
                            exportId=h(tx.name()),
                        ),
                        separators=(",", ":"),
                    )
                    + "\n"
                )
            assert (
                len(tx.coin_spends) == 3
                and sum(c.amount for c in tx.additions())
                == sum(c.amount for c in tx.removals())
                == 3
            )
            assert {q.name() for q in tx.removals()} == {
                seller.coin.name(),
                buyer.coin.name(),
                deed.coin.name(),
            }
            settings.verified_holder_gifts_enabled = False
            assert (await w.post(url[0] + "/submit", headers=hdr(0))).status_code == 503
            settings.verified_holder_gifts_enabled = True
            if submit_direct:
                # User's own machine. The .offer and the original wallet review are separate artifacts.
                from copy import deepcopy
                import subprocess
                import sys
                import solslot_puzzles
                from solslot_puzzles.verified_gift_file import inspect_verified_gift
                from solslot_puzzles.native_offer_file import read_native_offer
                from chia.wallet.wallet_spend_bundle import WalletSpendBundle

                file = exported["signedOffer"]
                saved = {
                    field: second[field]
                    for field in ("id", "role", "wallet_request", "summary")
                }
                with pytest.raises(ValueError, match="CARRIER"):
                    read_native_offer(file, single_request=False)
                with pytest.raises(ValueError, match="differs"):
                    inspect_verified_gift(file, saved, "0x" + "77" * 32)
                for key in (
                    "senderVaultId",
                    "recipientVaultId",
                    "mintLauncherId",
                    "deedId",
                    "recipientOwner",
                    "networkFeeMojos",
                    "expiresAt",
                ):
                    changed = deepcopy(saved)
                    changed["summary"][key] = (
                        1
                        if key == "expiresAt"
                        else "4"
                        if key == "networkFeeMojos"
                        else "0x" + "31" * (48 if key == "recipientOwner" else 32)
                    )
                    with pytest.raises(ValueError):
                        inspect_verified_gift(file, changed, exported["spendBundleId"])
                changed = deepcopy(saved)
                changed["wallet_request"]["coin_spends"] = r["wallet_request"][
                    "coin_spends"
                ]
                with pytest.raises(ValueError, match="saved wallet review"):
                    inspect_verified_gift(file, changed, exported["spendBundleId"])
                invalid = WalletSpendBundle(tx.coin_spends, G2Element())
                forged = Offer.from_spend_bundle(invalid).to_bech32()
                with pytest.raises(ValueError):
                    inspect_verified_gift(forged, saved, h(invalid.name()))
                review_path = tmp_path / "original-wallet-review.json"
                review_path.write_text(json.dumps(saved))
                offer_path = tmp_path / "completed.offer"
                offer_path.write_text(file)
                rpc_path = tmp_path / "own-node-request.json"
                script = (
                    Path(solslot_puzzles.__file__).resolve().parents[1]
                    / "scripts"
                    / "inspect_matched_offer.py"
                )
                cmd = [
                    sys.executable,
                    str(script),
                    str(offer_path),
                    "--gift-review",
                    str(review_path),
                    "--expect",
                    exported["spendBundleId"],
                    "--write-node-request",
                    str(rpc_path),
                ]
                cli = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=15, check=True
                )
                info = json.loads(cli.stdout)
                assert (
                    info["twoOwnerSignaturesVerified"]
                    and info["priceMojos"] == info["feeMojos"] == "0"
                )
                assert (
                    info["expiresAt"] == saved["summary"]["expiresAt"]
                    and "Not checked" in info["chainStatus"]
                )
                req = json.loads(rpc_path.read_text())
                assert set(req) == {"spend_bundle"}
                recovered = SpendBundle.from_json_dict(req["spend_bundle"])
                assert bytes(recovered) == bytes(tx)
                assert rpc_path.stat().st_mode & 0o777 == 0o600
                applied, problem = await cl.push_tx(recovered)
                assert applied == Status.SUCCESS and problem is None
                if external := os.environ.get("SOLSLOT_GIFT_OFFLINE_RESULT"):
                    Path(external).write_text(
                        json.dumps(
                            {
                                **info,
                                "independentSimulatorMempool": applied.name,
                                "source": "synthetic two-wallet Testnet11 fixture, private offline CLI",
                            },
                            indent=2,
                        )
                        + "\n"
                    )
            else:
                original_quote=node.get_fee_estimate
                async def check_then_hold(**values):
                    q=await original_quote(**values)
                    if values.get("spend_bundle") is not None: purchase(bank,did,state="processing")
                    return q
                monkeypatch.setattr(node,"get_fee_estimate",check_then_hold)
                cannot_relay=await w.post(url[0]+"/submit", headers=hdr(0))
                assert cannot_relay.status_code==409, cannot_relay.text
                assert cannot_relay.json()["detail"]["code"]=="deed_in_fiat_recovery" and not node.seen
                clear_synthetic_row(bank)
                monkeypatch.setattr(node,"get_fee_estimate",original_quote)
                go = await w.post(url[0] + "/submit", headers=hdr(0))
                assert go.status_code == 200 and go.json()["state"] == "submitted", (
                    go.text
                )
            await sim.farm_block()
        async with AsyncClient(
            transport=ASGITransport(app=app()), base_url="https://test.invalid"
        ) as w:
            result = (await w.get(url[1], headers=hdr(1))).json()
            assert (
                result["state"] == "confirmed"
                and result["confirmationHeight"] == sim.block_height
            )
            roster = (await w.get(base[1], headers=hdr(1))).json()["operations"]
            assert any(
                i["id"] == op and i["role"] == "recipient" and i["state"] == "confirmed"
                for i in roster
            )
            delivered = await chain.deed(did, await chain.vault(ids[1]))
            assert h(delivered.coin.name()) == r["summary"]["destinationDeedCoinId"]
            _, replay = await cl.push_tx(tx)
            assert replay is not None and replay.name == "DOUBLE_SPEND"
            assert (await w.post(url[0] + "/submit", headers=hdr(0))).json() == {
                **result,
                "role": "sender",
            }
            assert (await w.post(base[0], headers=hdr(0), json=body)).status_code == 409
            if path := os.environ.get("SOLSLOT_GIFT_SIM_RECEIPT"):
                Path(path).write_text(
                    json.dumps(
                        dict(
                            scope="Private native Chia simulator, abstract issuer index and two authenticated enrolled wallet sessions",
                            deed=did,
                            bundle=h(tx.name()),
                            outputs=[h(c.name()) for c in tx.additions()],
                            confirmed=result,
                            networkFeeMojos="0",
                            priceMojos="0",
                            companyOrReceiptInputs=0,
                            duplicateRejected=replay.name,
                        ),
                        indent=2,
                    )
                    + "\n"
                )
