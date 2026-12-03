"""Exercise claim preparation with the customer route's real deed-ownership reader.

Only external chain/identity and store inputs are replaced with synthetic data.
The funded leaf, current custody, deed terms, offer and exact payout use production code.
"""

from types import SimpleNamespace as NS
from time import time
from fastapi import HTTPException
from solslot_api.faucet import Faucet
from solslot_api.protocol_submission import ProtocolBundleSubmitter, ProtocolFeePolicy
from tests.test_chia_snapshot import Node, provider
from unittest.mock import AsyncMock
import pytest
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_MOD,
    SINGLETON_LAUNCHER_HASH,
    SINGLETON_MOD_HASH,
)
from chia.types.blockchain_format.program import Program
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from solslot_api import (
    funded_redemptions as r,
    funded_redemption_review as review,
    sols_swaps as swaps,
)
from solslot_api import mint_endpoints
from solslot_puzzles import load_puzzle
from solslot_puzzles.funded_redemption_v1 import (
    build_funded_redemption_plan,
    redemption_funding_puzzle,
    prepare_unsigned_direct_redemption,
    puzzle_for_vault_v2_inner,
)
from solslot_puzzles.pool_economics_v2 import deed_metadata_commitment
from solslot_puzzles.property_registry_driver import canonicalise_property_id
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from tests.test_deed_witness import case as witness
from tests.test_redemption_review_execution import FIXTURE, decode


def b(c):
    return bytes32(bytes([c]) * 32)


def hx(x):
    return "0x" + x.hex()


def row(coin, confirmed, spent):
    return dict(
        coin=coin.to_json_dict(),
        confirmed_block_index=confirmed,
        spent=bool(spent),
        spent_block_index=spent,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "origin",
    [
        "deed",
        "primary",
        "primary-nested",
        "wrong-vault",
        "reserve-held",
        "altered-primary",
    ],
)
async def test_funded_holder_claim_reads_current_deed_and_exact_870(
    origin, monkeypatch, tmp_path
):
    w, smart = witness()
    d, source = w["deed_id"], w["record"]
    av = decode(FIXTURE["vectors"][0]["args"])
    deed_launcher_ph = bytes32(av["deed_singleton_struct"].at("rr").as_atom())
    struct = Program.to((SINGLETON_MOD_HASH, (d, deed_launcher_ph)))
    mod, curried = smart.uncurry()
    curried = list(curried.as_iter())
    smart = mod.curry(struct, *curried[1:])
    source.smart_deed_inner_puzhash = bytes(smart.get_tree_hash())
    w["inventory_args"][1] = Program.to(smart.get_tree_hash())
    v, pool, policy, ident = (
        av["vault_launcher_id"],
        w["config"].pool_launcher_id,
        av["zkpassport_bridge_policy_hash"],
        av["identity_attest_root"],
    )
    asset, governance, settle = b(151), b(152), b(153)
    collection = canonicalise_property_id(source.collection_id)
    commit = deed_metadata_commitment(
        d,
        source.par_value,
        1,
        canonicalise_property_id(source.property_id),
        collection,
        source.share_ppm,
    )
    plan = build_funded_redemption_plan(
        collection_id=collection,
        settlement_id=settle,
        payment_asset_id=asset,
        total_payment_amount=8_700_000,
        deed_shares_ppm={d: 100_000, b(254): 900_000},
        deed_commitments={d: commit, b(254): b(155)},
    )
    alloc = next(i for i in plan.allocations if i.deed_launcher_id == d)
    assert alloc.payment_amount == 870_000
    treasury_inner = r.redemption_treasury_inner_puzzle(
        governance_singleton_struct=r.singleton_struct(governance),
        payment_asset_id=asset,
        deed_launcher_puzzle_hash=deed_launcher_ph,
    )
    treasury = Coin(
        b(156),
        construct_cat_puzzle(CAT_MOD, asset, treasury_inner).get_tree_hash(),
        plan.total_payment_amount,
    )
    leaves = [
        Coin(
            treasury.name(),
            redemption_funding_puzzle(
                payment_asset_id=asset,
                collection_id=collection,
                settlement_id=settle,
                allocation=a,
                deed_launcher_puzzle_hash=deed_launcher_ph,
            ).get_tree_hash(),
            a.payment_amount,
        )
        for a in plan.allocations
    ]
    records = {
        hx(treasury.name()): row(treasury, 3, 4),
        **{hx(leaf.name()): row(leaf, 4, 0) for leaf in leaves},
    }

    node = Node()
    node.records.update(records)
    chain = provider(node)
    faucet = Faucet.from_seed_hex("77" * 32, "testnet11")
    submitter = ProtocolBundleSubmitter(
        provider=chain,
        faucet=faucet,
        policy=ProtocolFeePolicy(enabled=True, minimum_mojos=1, maximum_mojos=10_000),
    )
    fee = Coin(b(188), faucet.address_puzzle_hash, 10_000)
    node.records[hx(fee.name())] = row(fee, 4, 0)
    monkeypatch.setattr(submitter, "_select_fee_coin", AsyncMock(return_value=fee))
    request = NS(app=NS(state=NS(coinset=chain, protocol_submitter=submitter)))
    bill = dict(
        collectionId=hx(collection),
        settlementId=hx(settle),
        paymentAssetId=hx(asset),
        totalPaymentAmount=plan.total_payment_amount,
        allocations=[
            dict(
                deedLauncherId=hx(a.deed_launcher_id),
                deedCommitment=hx(a.deed_commitment),
                sharePpm=a.share_ppm,
                paymentAmount=a.payment_amount,
            )
            for a in plan.allocations
        ],
    )
    record = NS(
        id="synthetic-funded-redemption",
        title="Synthetic redemption",
        state="EXECUTED",
        kind="FUNDED_REDEMPTION",
        bill=bill,
        expected_output_coin_ids=[hx(leaf.name()) for leaf in leaves],
    )
    ledger = {
        "launcherIds": {"pool": hx(pool), "governance": hx(governance)},
        "puzzleHashes": {
            **w["artifact"]["puzzleHashes"],
            "deedLauncherPuzzleHash": hx(deed_launcher_ph),
        },
        "trustedAssets": {"wusdcBAssetId": hx(asset)},
        "permanentRules": {"zkpassportPolicyHash": hx(policy)},
    }
    if origin == "primary-nested":
        ledger = {"genesisPlan": ledger}
    ledger["sourceShas"] = {"api": "a" * 40, "protocol": "b" * 40}
    monkeypatch.setattr(r, "load_signed_public_artifact", lambda _s: ledger)
    monkeypatch.setattr(swaps, "load_signed_public_artifact", lambda _s: ledger)
    monkeypatch.setattr(
        swaps,
        "read_release_metadata",
        lambda _: NS(apiCommit="a" * 40, protocolCommit="b" * 40),
    )
    owner = NS(
        launcher_id=v,
        owner_pubkey=av["vault_owner_pubkey"],
        auth_type=1,
        owner_evm_address=None,
    )
    vault_inner = puzzle_for_vault_v2_inner(
        vault_launcher_id=v,
        owner_pubkey=owner.owner_pubkey,
        auth_type=1,
        members_merkle_root=r.one_leaf_merkle_root(owner.owner_pubkey),
        pool_launcher_id=pool,
        identity_attest_root=ident,
        zkpassport_bridge_policy_hash=policy,
    )
    vf = SINGLETON_MOD.curry(r.singleton_struct(v), vault_inner)
    vp = Coin(b(157), vf.get_tree_hash(), 1)
    vault = Coin(vp.name(), vf.get_tree_hash(), 1)
    vline = LineageProof(vp.parent_coin_info, vault_inner.get_tree_hash(), 1)
    monkeypatch.setattr(
        r,
        "require_current_approved_vault",
        lambda *_: NS(current_coin_id=hx(vault.name()), identity_attest_root=hx(ident)),
    )
    approved = NS(current_coin_id=hx(vault.name()), identity_attest_root=hx(ident))
    session = NS(
        vault_record=owner,
        vault_launcher_id=hx(v),
        session_id="synthetic-test-session",
        owner_key=hx(owner.owner_pubkey),
        auth_type="chia_bls",
        network="testnet11",
        expires_at=int(time()) + 1800,
    )
    monkeypatch.setattr(review, "require_vault_record", lambda *_: owner)
    monkeypatch.setattr(review, "require_current_approved_vault", lambda *_: approved)
    monkeypatch.setattr(r, "verify_vault_session", lambda *_: session)
    monkeypatch.setattr(swaps, "verify_vault_session", lambda *_: session)
    prior_inner = (
        smart
        if origin in ("deed", "wrong-vault")
        else load_puzzle("mint_offer_delegate_v5.clsp").curry(*w["inventory_args"])
    )
    prior_full = SINGLETON_MOD.curry(struct, prior_inner)
    parent = Coin(b(158), prior_full.get_tree_hash(), 1)
    held = puzzle_for_p2_vault(b(159) if origin == "wrong-vault" else v)
    if origin == "reserve-held":
        held = load_puzzle("p2_pool_v2.clsp").curry(
            w["config"].p2_pool_v2_mod_hash,
            SINGLETON_MOD_HASH,
            pool,
            SINGLETON_LAUNCHER_HASH,
            commit,
        )
    deed = Coin(
        parent.name(),
        SINGLETON_MOD.curry(struct, held).get_tree_hash(),
        1,
    )
    dline = LineageProof(parent.parent_coin_info, prior_inner.get_tree_hash(), 1)
    monkeypatch.setattr(
        swaps,
        "_singleton_tip",
        AsyncMock(
            return_value=NS(
                live=NS(puzzle_hash=hx(deed.puzzle_hash), coin_id=hx(deed.name())),
                lineage=[None, None],
            )
        ),
    )
    monkeypatch.setattr(
        swaps,
        "_latest_solution",
        AsyncMock(return_value={"puzzle_reveal": bytes(prior_full).hex()}),
    )

    async def confirmed(_provider, name, _label):
        return {hx(vault.name()): (vault, vline), hx(deed.name()): (deed, dline)}[name]

    monkeypatch.setattr(r, "_confirmed_coin_and_lineage", confirmed)
    monkeypatch.setattr(swaps, "_confirmed_coin_and_lineage", confirmed)
    if origin == "altered-primary":
        source.par_value += 1
    monkeypatch.setattr(
        mint_endpoints,
        "get_mint_proposal_store",
        lambda _s: NS(get_by_deed_launcher_id=lambda i: source if i == d else None),
    )
    node.records.update({hx(c.name()): row(c, 4, 0) for c in [deed, vault]})
    settings = NS(
        network="testnet11",
        alpha_writes_enabled=True,
        funded_redemptions_enabled=True,
        launch_control_enabled=False,
        admin_db_path=str(tmp_path / "claims.db"),
        release_metadata_path="synthetic-test-release",
    )
    tests_queue = NS(
        list=lambda **_: [record],
        get=lambda _: record,
        find_executed_redemptions=lambda _: [record],
    )
    listed = await r.list_vault_redemptions(hx(v), request, settings, tests_queue)
    url_args = (hx(v), hx(settle), hx(d), request, settings, tests_queue)
    inputs = dict(
        record=record,
        allocation=alloc,
        vault_launcher_id=hx(v),
        request=request,
        settings=settings,
        build_acceptance=True,
    )
    if origin in ("wrong-vault", "reserve-held", "altered-primary"):
        with pytest.raises(
            swaps.SolsSwapOfferError,
            match="not held by this approved vault|mint witness does not match chain",
        ):
            await r._redemption_context(**inputs)
        assert listed["count"] == 0
        with pytest.raises(HTTPException) as rejected:
            await r.prepare_redemption(*url_args)
        assert rejected.value.status_code == 409
        return
    assert listed["count"] == 1 and listed["offers"][0]["deedLauncherId"] == hx(d)
    prepared = await r.prepare_redemption(*url_args)
    assert prepared["review"]["amount"] == "870000"
    assert [i["role"] for i in prepared["currentStateEvidence"]["inputs"]] == [
        "redemption_leaf",
        "vault",
        "held_deed",
        "fee",
    ]
    c = await r._redemption_context(**inputs)
    evidence = prepare_unsigned_direct_redemption(
        maker_offer=c.maker_offer, acceptance=c.acceptance
    )
    terms = review.terms_for(c, evidence)
    assert terms["paymentAmount"] == "870000" and terms["vaultLauncherId"] == hx(v)
    assert prepared["expectedPaymentCoinId"] == terms["expectedPaymentCoinId"]
    assert terms["destinationPuzzleHash"] == hx(puzzle_for_p2_vault(v).get_tree_hash())
    assert (
        sum(hx(o.name()) == terms["expectedPaymentCoinId"] for o in evidence.outputs)
        == 1
    )
