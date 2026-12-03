"""Two separate authenticated HTTP sessions carry a mixed-wallet gift to Testnet11 consensus.
The bridge quorum, the issuance fixture and wallets are synthetic. No live identity proof or signer.
"""

from hashlib import sha256
import pytest
from chia._tests.util.spend_sim import SpendSim, SimClient
from chia.consensus.condition_tools import (
    conditions_dict_for_solution,
    pkm_pairs_for_conditions_dict,
)
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_LAUNCHER_HASH,
    SINGLETON_MOD,
    launch_conditions_and_coinsol,
    lineage_proof_for_coinsol,
    solution_for_singleton,
    puzzle_for_singleton,
)
from chia_rs import Coin, AugSchemeMPL, SpendBundle
from chia_rs.sized_ints import uint64
from chia_rs.sized_bytes import bytes32
from eth_keys import keys as evm_keys
from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_registry import singleton_struct
from solslot_puzzles.generation_vault_migration import (
    review_verified_deed_transfer,
)
from solslot_api.vault_token_custody import (
    ORIGINAL,
    PAID,
    HolderReadBindings,
    factory_for_vault_module,
)
from solslot_puzzles.zkpassport_bridge_driver import (
    build_bridge_and_vault_update_identity_bundle,
)
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.vault_driver import (
    puzzle_for_p2_vault,
    signing_message_for_vault_spend,
)
from solslot_puzzles.zkpassport_bridge_driver import make_bridge_policy_hash
from holder_testnet_domains import testnet11_simulator_constants  # noqa: F401
from tests.test_generation_registry_native import Singleton, b32
from tests.test_generation_verified_deed_transfer_native import tip
from tests.test_vault_token_transfers_native import OK, ACS, origins


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "types,programs",
    [(t, (ORIGINAL, ORIGINAL)) for t in ((1, 3), (3, 1), (3, 3), (1, 1))]
    + [(t, (PAID, PAID)) for t in ((1, 1), (1, 3), (3, 1), (3, 3))]
    + [((1, 1), (PAID, ORIGINAL))],
    ids=[
        "bls-to-evm",
        "evm-to-bls",
        "evm-to-evm",
        "bls-to-bls",
        "paid-bls",
        "paid-bls-to-evm",
        "paid-evm-to-bls",
        "paid-evm",
        "crossed",
    ],
)
async def test_native_verified_gift_both_wallets(
    types, programs, testnet11_simulator_constants, tmp_path, monkeypatch
):
    owners = [AugSchemeMPL.key_gen(bytes([n]) * 32) for n in (41, 42)]
    evm = [evm_keys.PrivateKey(bytes([n]) * 32) for n in (41, 42)]
    pubs = [
        bytes(owners[i].get_g1()) if t == 1 else evm[i].public_key.to_compressed_bytes()
        for i, t in enumerate(types)
    ]
    validators = [AugSchemeMPL.key_gen(bytes([n]) * 32) for n in (111, 112, 113)]
    validators_pk = tuple(bytes(k.get_g1()) for k in validators)
    policy = make_bridge_policy_hash(validators_pk, 2)

    def consent(i, action, operation, coin_id):
        return (
            b""
            if types[i] == 1
            else evm[i]
            .sign_msg_hash(signing_message_for_vault_spend(action, operation, coin_id))
            .to_bytes()[:64]
        )

    async with SpendSim.managed(None, defaults=testnet11_simulator_constants) as sim:
        cl = SimClient(sim)
        for _ in range(5):
            await sim.farm_block(ACS.get_tree_hash())

        async def origin():
            return (await origins(cl))[-1]

        async def settle(spends):
            sigs = []
            for x in spends:
                c = conditions_dict_for_solution(
                    x.puzzle_reveal, x.solution, 11_000_000_000
                )
                for pub, msg in pkm_pairs_for_conditions_dict(
                    c, x.coin, sim.defaults.AGG_SIG_ME_ADDITIONAL_DATA
                ):
                    key = next(k for k in [*owners, *validators] if k.get_g1() == pub)
                    sigs.append(AugSchemeMPL.sign(key, msg))
            assert (
                await cl.push_tx(SpendBundle(spends, AugSchemeMPL.aggregate(sigs)))
                == OK
            )
            await sim.farm_block()

        async def launch(o, inner):
            cond, launcher = launch_conditions_and_coinsol(o, inner, [], uint64(1))
            await settle(
                [
                    make_spend(
                        o,
                        ACS,
                        Program.to(
                            [*cond, [51, ACS.get_tree_hash(), int(o.amount) - 1]]
                        ),
                    ),
                    launcher,
                ]
            )
            return Singleton(inner, launcher)

        vaults = []
        for i, t in enumerate(types):
            o = await origin()
            lid = Coin(o.name(), SINGLETON_LAUNCHER_HASH, uint64(1)).name()
            args = dict(
                vault_launcher_id=lid,
                owner_pubkey=pubs[i],
                auth_type=t,
                members_merkle_root=Program.to(pubs[i]).get_tree_hash(),
                pool_launcher_id=b32(15),
                zkpassport_bridge_policy_hash=policy,
            )
            module_hash = load_puzzle(programs[i]).get_tree_hash()
            vault_inner = factory_for_vault_module(module_hash)
            v = await launch(o, vault_inner(**args))
            o = await origin()
            root = b32(30 + i)
            await settle(
                [
                    make_spend(
                        o,
                        ACS,
                        Program.to(
                            [
                                [51, policy, 1],
                                [51, ACS.get_tree_hash(), int(o.amount) - 1],
                            ]
                        ),
                    )
                ]
            )
            stamp = build_bridge_and_vault_update_identity_bundle(
                bridge_parent_id=o.name(),
                bridge_amount=1,
                validator_pubkeys=validators_pk,
                threshold=2,
                signer_indices=(0, 1),
                vault_coin=v.coin,
                vault_launcher_id=lid,
                owner_pubkey_bytes=pubs[i],
                auth_type=t,
                members_merkle_root=args["members_merkle_root"],
                pool_launcher_id=args["pool_launcher_id"],
                new_identity_attest_root=root,
                attestation_leaf_hash=root,
                scoped_nullifier=b32(60 + i),
                nullifier_type=1,
                service_scope_hash=b32(62),
                service_subscope_hash=b32(63),
                proof_timestamp=int(sim.timestamp),
                current_timestamp=int(sim.timestamp),
                lineage_proof=lineage_proof_for_coinsol(v.parent),
                signature_data=consent(i, b"z", root, v.coin.name()),
            )
            # Keep the existing bridge quorum; satisfy the actual enrolled module in SpendSim.
            x = make_spend(
                v.coin,
                puzzle_for_singleton(lid, v.inner),
                solution_for_singleton(
                    lineage_proof_for_coinsol(v.parent),
                    uint64(1),
                    Program.to(
                        [
                            v.coin.name(),
                            v.inner.get_tree_hash(),
                            1,
                            b"z",
                            [
                                module_hash,
                                root,
                                o.name(),
                                1,
                                int(sim.timestamp),
                                consent(i, b"z", root, v.coin.name()),
                            ],
                        ]
                    ),
                ),
            )
            await settle([stamp.bridge.coin_spend, x])
            v.advance(x, vault_inner(**args, identity_attest_root=root))
            vaults.append(tip(v))
        issuer = await launch(await origin(), ACS)
        o = await origin()
        held = puzzle_for_p2_vault(vaults[0].launcher_id)
        launcher = load_puzzle("singleton_launcher_with_did.clsp").curry(
            singleton_struct(issuer.launcher)
        )
        dcoin = Coin(o.name(), launcher.get_tree_hash(), uint64(1))
        struct = Program.to(
            (
                singleton_struct(issuer.launcher).first(),
                (dcoin.name(), dcoin.puzzle_hash),
            )
        )
        full = SINGLETON_MOD.curry(struct, held)
        solution = Program.to([ACS.get_tree_hash(), full.get_tree_hash(), 1, []])
        start = make_spend(dcoin, launcher, solution)
        await settle(
            [
                make_spend(
                    o,
                    ACS,
                    Program.to(
                        [
                            [51, dcoin.puzzle_hash, 1],
                            [51, ACS.get_tree_hash(), int(o.amount) - 1],
                            [
                                61,
                                sha256(
                                    dcoin.name() + solution.get_tree_hash()
                                ).digest(),
                            ],
                        ]
                    ),
                ),
                start,
                issuer.spend(
                    Program.to(
                        [[62, full.get_tree_hash()], [51, ACS.get_tree_hash(), 1]]
                    )
                ),
            ]
        )
        deed = HeldSmartDeedTip(
            issuer.launcher,
            dcoin.name(),
            held,
            Coin(dcoin.name(), full.get_tree_hash(), uint64(1)),
            start,
        ).validate()
        sim.pass_time(uint64(600))
        await sim.farm_block()
        args = dict(
            generation=b32(1),
            sender=vaults[0],
            recipient=vaults[1],
            deed=deed,
            timestamp=int(sim.timestamp),
        )
        dig = (
            review_verified_deed_transfer(**args)["operationHash"]
            if programs[0] == programs[1]
            else None
        )
        from types import SimpleNamespace as NS
        import json, os, importlib.util
        from pathlib import Path
        from secrets import token_urlsafe
        from copy import deepcopy
        from httpx import AsyncClient, ASGITransport
        from fastapi import FastAPI
        from chia_rs import CoinSpend
        from solslot_api import credential_auth, protocol_admission
        from solslot_api.generation_storage import connect_generation_sqlite
        from solslot_api.vault_card_store import VaultCardStore
        from solslot_api.verified_holder_gift import GiftDesk, GiftChain
        from solslot_api.verified_holder_gift_routes import router, get_settings
        from solslot_api.secondary_chain import h
        from solslot_puzzles.generation_mint import GenerationMint
        from solslot_puzzles.verified_gift_file import inspect_verified_gift

        fixture = (
            Path(__file__).resolve().parents[2]
            / "tests/test_secondary_paid_market_http.py"
        )
        spec = importlib.util.spec_from_file_location("gift_rpc_tests", fixture)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        node = mod.SimRPC(sim, cl)
        genesis = b32(1)
        gen = h(genesis)
        bindings = HolderReadBindings(
            genesis,
            b32(2),
            b32(15),
            policy,
            load_puzzle(programs[0]).get_tree_hash(),
        )
        mint = object.__new__(GenerationMint)
        object.__setattr__(mint, "launcher_id", deed.mint_launcher_id)
        hist = NS(
            state=mint,
            transitions=[
                NS(
                    edition=1,
                    before=NS(
                        inventories=lambda _: [
                            NS(
                                coin=deed.coin,
                                terms=NS(deed_launcher_id=deed.launcher_id),
                            )
                        ]
                    ),
                )
            ],
        )
        runtime = NS(
            provider=node, index=NS(evidence=NS(economic_components={"mint": hist}))
        )

        class Chain(GiftChain):
            def bindings(self):
                return bindings.validate()

            def clock(self):
                return int(sim.timestamp)

        folder = tmp_path / "generations" / gen[2:]
        folder.mkdir(parents=True)
        journals = []
        for n in ("purchase", "bank"):
            f = folder / (n + ".db")
            journals.append(f)
            with connect_generation_sqlite(f, generation_id=gen):
                pass
            VaultCardStore(f)
        chain = Chain(runtime, journals)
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
        vaultids = [h(t.launcher_id) for t in vaults]
        kinds = ["evm" if n == 3 else "chia_bls" for n in types]
        ownerids = [
            evm[i].public_key.to_checksum_address().lower() if t == 3 else h(pubs[i])
            for i, t in enumerate(types)
        ]

        def record(i):
            return NS(
                launcher_id=vaults[i].launcher_id,
                owner_pubkey=pubs[i],
                owner_evm_address=ownerids[i] if types[i] == 3 else None,
                auth_type=types[i],
            )

        monkeypatch.setattr(
            credential_auth, "require_vault_record", lambda i: record(vaultids.index(i))
        )
        tokens = [
            credential_auth.issue_vault_session(
                settings,
                credential_auth.VerifiedOwner(ownerids[i], kinds[i], record(i)),
            )[0]
            for i in range(2)
        ]

        def header(i):
            return {
                "Authorization": "Bearer " + tokens[i],
                "Origin": "https://test.invalid",
            }

        def api():
            a = FastAPI()
            a.include_router(router)
            a.dependency_overrides[get_settings] = lambda: settings
            a.state.verified_holder_gifts = GiftDesk(tmp_path / "gifts.db", chain)
            return a

        paths = [f"/customer/vaults/{v}/deed-gifts" for v in vaultids]
        reviews = []
        sigs = []
        async with AsyncClient(
            transport=ASGITransport(app=api()), base_url="https://test.invalid"
        ) as client:
            if programs[0] != programs[1]:
                wrong = await client.post(
                    paths[0],
                    headers=header(0),
                    json={
                        "recipientVaultId": vaultids[1],
                        "deedId": h(deed.launcher_id),
                    },
                )
                assert (
                    wrong.status_code == 409
                    and wrong.json()["detail"]["code"] == "gift_program_mismatch"
                ), wrong.text
                return
            for i in range(2):
                hist = await client.get(paths[i], headers=header(i))
                assert hist.json()["available"], hist.text
                assert hist.json()["supportedAuthTypes"] == ["chia_bls", "evm"]
            q = await client.post(
                paths[0],
                headers=header(0),
                json={"recipientVaultId": vaultids[1], "deedId": h(deed.launcher_id)},
            )
            assert q.status_code == 200, q.text
            op = q.json()["id"]
            assert op == h(dig)
            pp = [p + "/" + op for p in paths]
            assert (await client.get(pp[0], headers=header(1))).status_code == 403
            for i in range(2):
                v = (await client.get(pp[i], headers=header(i))).json()
                reviews.append(v)
                req = v["wallet_request"]
                if types[i] == 3:
                    side = "sender" if i == 0 else "recipient"
                    assert (
                        req["typed_data"] == review_verified_deed_transfer(**args)[side]
                    )
                    msg = signing_message_for_vault_spend(
                        b"m" if i == 0 else b"t", dig, vaults[i].coin.name()
                    )

                    def sign_evm(k):
                        v = k.sign_msg_hash(msg).to_bytes()
                        return h(v[:-1] + bytes([v[-1] + 27]))

                    raw = {"evmSignature": sign_evm(evm[i])}
                    wrong = await client.post(
                        pp[i] + "/signatures",
                        headers=header(i),
                        json={"evmSignature": sign_evm(evm[1 - i])},
                    )
                    assert wrong.status_code == 409, wrong.text
                else:
                    data = req["coin_spends"][0]
                    c = data["coin"]
                    sp = CoinSpend.from_json_dict(
                        {
                            "coin": {
                                "amount": int(c["amount"]),
                                "parent_coin_info": c["parentCoinInfo"],
                                "puzzle_hash": c["puzzleHash"],
                            },
                            "puzzle_reveal": data["puzzleReveal"],
                            "solution": data["solution"],
                        }
                    )
                    pks = pkm_pairs_for_conditions_dict(
                        conditions_dict_for_solution(
                            sp.puzzle_reveal, sp.solution, 1_500_000_000
                        ),
                        sp.coin,
                        sim.defaults.AGG_SIG_ME_ADDITIONAL_DATA,
                    )
                    assert len(pks) == 1 and pks[0][0] == owners[i].get_g1()
                    raw = {
                        "aggregateSignature": h(AugSchemeMPL.sign(owners[i], pks[0][1]))
                    }
                sigs.append(raw)
            for i in (1, 0):
                response = await client.post(
                    pp[i] + "/signatures", headers=header(i), json=sigs[i]
                )
                assert response.status_code == 200, response.text
            assert response.json()["state"] == "ready_to_submit"
            exported = (await client.get(pp[0] + "/export", headers=header(0))).json()
            for i in range(2):
                receipt, bundle = inspect_verified_gift(
                    exported["signedOffer"], reviews[i], exported["spendBundleId"]
                )
                bad = deepcopy(reviews[i])
                bad["summary"]["destinationDeedCoinId"] = h(b32(234))
                with pytest.raises(ValueError):
                    inspect_verified_gift(
                        exported["signedOffer"], bad, exported["spendBundleId"]
                    )
                if types[i] == 3:
                    bad = deepcopy(reviews[i])
                    bad["wallet_request"]["typed_data"]["message"]["vault_coin_id"] = h(
                        b32(9)
                    )
                    with pytest.raises(ValueError):
                        inspect_verified_gift(
                            exported["signedOffer"], bad, exported["spendBundleId"]
                        )
            res = await client.post(pp[0] + "/submit", headers=header(0))
            assert res.status_code == 200 and res.json()["state"] == "submitted", (
                res.text
            )
            await sim.farm_block()
            for i in range(2):
                receipt = (await client.get(pp[i], headers=header(i))).json()
                assert (
                    receipt["state"] == "confirmed"
                    and receipt["confirmationHeight"] == sim.block_height
                ), receipt
                assert (await client.get(paths[i], headers=header(i))).json()[
                    "operations"
                ][0]["state"] == "confirmed"
            if target := os.environ.get("TOKEN_API_SYNTHETIC_RECEIPT"):
                prefix = "paid-" if programs[0] == PAID else ""
                dest = Path(target).with_name(
                    f"api-gift-{prefix}{kinds[0]}-{kinds[1]}.json"
                )
                dest.write_text(
                    json.dumps(
                        {
                            "environment": "Isolated Testnet11 SpendSim with synthetic identity, issuer and wallets",
                            "senderReview": reviews[0],
                            "recipientReview": reviews[1],
                            "senderWalletReply": sigs[0],
                            "recipientWalletReply": sigs[1],
                            "export": exported,
                            "confirmed": receipt,
                        },
                        indent=2,
                    )
                    + "\n"
                )
        moved = await cl.get_coin_record_by_name(
            bytes32.from_hexstr(exported["summary"]["destinationDeedCoinId"])
        )
        assert (
            moved.coin.parent_coin_info == deed.coin.name()
            and moved.coin.amount == 1
            and not moved.spent_block_index
        )
        assert (
            await cl.get_coin_record_by_name(deed.coin.name())
        ).spent_block_index == moved.confirmed_block_index
