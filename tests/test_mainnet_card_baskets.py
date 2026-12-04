"""Order, provider and protected refund records for independent synthetic mainnet baskets."""
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from chia_rs import Coin

from solslot_api.protocol_funding_store import ProtocolFundingStore
from solslot_api.vault_card_basket import funding_roles, permits_quantity
from solslot_api.vault_card_provider import VaultCardProvider, metadata, session_params
from solslot_api.vault_card_store import VaultCardStore
from solslot_api.vault_stripe_protection import bound
from .test_mainnet_card_validator_reader import make_order
from .test_vault_card_mainnet_consensus import WHEN, digest, hex_id


@pytest.fixture(scope="module", params=[1, 3, 8, 11])
def order(request):
    return make_order(request.param, 75000)


def test_original_and_stripe_retry_use_the_entire_order(tmp_path, order):
    q = len(order.deed_launcher_ids)
    src = VaultCardStore(tmp_path/"orders.sqlite")
    o = src.save(order)
    params = session_params(o, "https://example.org", WHEN)
    posted = src.begin_dispatch(o, params, now=WHEN)
    restart = VaultCardStore(tmp_path/"orders.sqlite")
    assert restart.begin_dispatch(o, params, now=WHEN + 1) == posted
    assert len([key for key in posted if key.endswith("[quantity]")]) == q
    assert sum(int(v) for k,v in posted.items() if k.endswith("[unit_amount]")) == 75750*q == o.amount_minor
    md = metadata(o)
    if q >= 8:
        assert "deed_launcher_ids" not in md and md["deed_count"] == str(q)
    else:
        assert md["deed_launcher_ids"].split(",") == list(o.deed_launcher_ids)
    assert md["batch_hash"] == md["purchase_artifact_hash"] == o.batch_hash
    assert all(len(v) <= 500 for v in md.values())
    assert all(posted[f"payment_intent_data[metadata][{k}]"] == posted[f"metadata[{k}]"] == v for k,v in md.items())
    with pytest.raises(ValueError):
        replace(o, reserved_coin_ids=()).check()
    with pytest.raises(ValueError):
        replace(o, deed_launcher_ids=(hex_id(digest("different deed")),) + o.deed_launcher_ids[1:]).check()
    with pytest.raises(ValueError):
        replace(o, network="testnet11",mode="test").check()
    with pytest.raises(ValueError):
        replace(o, bank_payment_configuration="pmc_Bank").check()
    with pytest.raises(ValueError):
        replace(o, maximum_total_fee_mojos=1).check()


def test_funding_enforces_one_receipt_mojo_and_one_return_per_deed_after_restart(tmp_path, order):
    q = len(order.deed_launcher_ids)
    till = digest("test till")
    def coin(i, amount=20):
        return Coin(digest(f"input {i}"), till, amount)
    reserved = [coin(i + 200) for i in range(q)]
    b = bound(replace(order, reserved_coin_ids=tuple(hex_id(c.name()) for c in reserved)))
    fees = {r:coin(i, q if r == "receipt_parent" else 20) for i,r in enumerate(funding_roles(b))}
    store = ProtocolFundingStore(str(tmp_path/"fees.sqlite"))
    for invalid in (dict(fees, receipt_parent=coin(100, q-1)),
                    {k:v for k,v in fees.items() if k!=f"return_{q-1}"},
                    dict(fees, receipt_fee=fees["delivery_fee"]),
                    dict(fees, delivery_fee=reserved[0])):
        with pytest.raises(ValueError):
            store.cards.allocate(b, hex_id(till), 10, invalid, reserved)
    store.cards.allocate(b, hex_id(till), 10, fees, reserved)
    recovered = ProtocolFundingStore(store.path).cards
    row = recovered.allocate(b, hex_id(till),10,fees,reserved)
    assert all(row["coins"][f"deed_{i}"]==c for i,c in enumerate(reserved))
    assert all(row["coins"][f"return_{i}"]==fees[f"return_{i}"] for i in range(q))
    pi = order.payment_intent_id
    recovered.payment(b, pi)
    recovered.payment(b, pi)
    with pytest.raises(ValueError):
        recovered.payment(b, "pi_Different123")
    with pytest.raises(ValueError):
        recovered.transition(order.purchase_id, pi, {"PAID"}, "REFUNDED")
    for before, after in (("PAID","RETURNING"), ("RETURNING","RETURNED"), ("RETURNED","REFUNDED")):
        recovered.transition(order.purchase_id, pi, {before}, after)
    assert recovered.get(order.purchase_id)["state"] == "REFUNDED"


@pytest.mark.asyncio
async def test_provider_refunds_only_the_same_basket_and_uses_one_idempotency_key(order):
    profile = SimpleNamespace(stripe_api_url="https://api.stripe.com", stripe_mode="live", stripe_account_id=order.account_id)
    p = VaultCardProvider(profile)
    p.account = AsyncMock(return_value={"id":order.account_id})
    intent = dict(status="succeeded", amount=order.amount_minor, amount_received=order.amount_minor,
                  currency="usd", metadata=dict(metadata(order)))
    p.retrieve_payment_intent = AsyncMock(return_value=intent)
    p._api = AsyncMock(return_value={"id":"re_Test"})
    for _ in range(2):
        await p.refund_payment(order, order.payment_intent_id)
    first, second = p._api.await_args_list
    assert first==second and first.args == ("POST", "/v1/refunds")
    assert first.kwargs["data"]["amount"] == str(order.amount_minor)
    assert first.kwargs["key"] != p._key(order,"checkout")
    intent["metadata"]["batch_hash"] = hex_id(digest("different basket"))
    with pytest.raises(ValueError):
        await p.refund_payment(order,order.payment_intent_id)
    assert p._api.await_count==2


def test_quantity_never_expands_the_two_deed_testnet_or_bank_policy():
    for q in range(1,101):
        assert permits_quantity("mainnet","live",None,q)
        assert permits_quantity("testnet11","test",None,q) == (q==2)
        assert permits_quantity("mainnet","live","pmc_bank",q) == (q==2)
        assert not permits_quantity("mainnet","test",None,q)
    for q in (True, "", -1, 0, 101):
        assert not permits_quantity("mainnet","live",None,q)


def test_protected_profile_validates_all_coordinates_without_authorizing_an_order(order):
    from solslot_api.vault_card_native import VaultCardRelease

    raw = dict(
        schemaVersion="solslot.vault-card-release.v2", network=order.network, mode=order.mode,
        accountId=order.account_id, generationId=order.generation_id, generationAnchorHash=order.generation_anchor_hash,
        technologyFeePuzzleHash=order.technology_fee_puzzle_hash, primaryProceedsPuzzleHash=order.primary_proceeds_puzzle_hash,
        collectionId=order.collection_id, editionId=hex_id(digest("edition")), metadataRoot=hex_id(digest("metadata")),
        vaultLauncherId=order.vault_launcher_id, deedLauncherIds=order.deed_launcher_ids, originalCoinIds=order.original_coin_ids,
        authorizationNonce=hex_id(digest("authorization")), batchNonce=hex_id(digest("reader nonce")), signerIndices=(0,1),
        validFrom=WHEN, expiresAt=WHEN+7200, credentialPolicyVersion=2,
        maximumFeePerStageMojos=order.maximum_fee_per_stage_mojos, maximumTotalFeeMojos=order.maximum_total_fee_mojos)
    assert VaultCardRelease.model_validate(raw).deedLauncherIds == order.deed_launcher_ids
    for overrides in ({"network":"testnet11", "mode":"test"}, {"originalCoinIds":[]}, {"signerIndices":[0,0]},
                      {"senderSourceCommit":"01"*20}, {"deedLauncherIds":order.deed_launcher_ids * 2},
                      {"schemaVersion":"solslot.vault-bank-release.v1","bankPaymentConfiguration":"pmc_Bank"}):
        with pytest.raises(ValueError):
            VaultCardRelease.model_validate(raw | overrides)


def test_receipt_links_each_selected_deed_to_a_distinct_confirmed_output(monkeypatch,order):
    from solslot_api import vault_card_progress as progress
    ids = [hex_id(digest(f"output {i}")) for i in range(len(order.deed_launcher_ids))]
    bundle = hex_id(digest("delivery bundle"))
    proof = SimpleNamespace(artifact_hash=order.batch_hash, rail="stripe", delivery_kind="smartdeed",
                            state=progress.CONFIRMED, quantity=len(ids), confirmation_height=307, spend_bundle_id=bundle)
    rows=[SimpleNamespace(purchase_id=order.purchase_id, delivery_kind="smartdeed", amount=1,
                          confirmation_height=307, deed_launcher_id=launcher, coin_id=coin)
          for launcher,coin in zip(order.deed_launcher_ids,ids,strict=True)]
    index = SimpleNamespace(get=lambda ident:proof,outputs=lambda ident:list(reversed(rows)))
    monkeypatch.setattr(progress,"get_governed_output_index",lambda db:index)
    s = SimpleNamespace(payment_purchase_db_path="unused")
    op = SimpleNamespace(expected_deed_output_coin_ids=ids,confirmation_height=307, delivery_bundle_id=bundle)
    assert progress.confirmed_deeds(s,order,op)==[dict(launcherId=key,outputCoinId=coin)
                                                 for key,coin in zip(order.deed_launcher_ids,ids,strict=True)]
    op.expected_deed_output_coin_ids=ids+[ids[0]]
    assert progress.confirmed_deeds(s,order,op) is None
    op.expected_deed_output_coin_ids=ids
    if len(ids)>1:
        ids[-1]=ids[0]
        rows[-1].coin_id=ids[0]
        assert progress.confirmed_deeds(s,order,op) is None
    rows.pop()
    assert progress.confirmed_deeds(s,order,op) is None


def test_recovery_selects_the_correct_deed_for_a_two_digit_index(monkeypatch):
    from chia.types.blockchain_format.program import Program
    from chia.types.coin_spend import make_spend
    from solslot_api import vault_stripe_protection as protection

    puzzle = Program.to(1)
    spends = [make_spend(Coin(digest(f"replay {i}"),puzzle.get_tree_hash(),1),puzzle,Program.to([])) for i in range(11)]
    ids = [hex_id(spend.coin.name()) for spend in spends]
    row = dict(purchase="proof", state="RETURNING", binding=dict(network="mainnet",mode="live",reserved_coin_ids=ids))
    monkeypatch.setattr(protection, "records", lambda _:None)
    monkeypatch.setattr(protection, "timeout_items", lambda *_:[SimpleNamespace(release_spend=s) for s in spends])
    assert protection.planned_bundle(None,row,"return_10").coin_spends == [spends[10]]
    with pytest.raises(ValueError,match="unavailable"):
        protection.planned_bundle(None,row,"return_11")
    ids[-1] = ids[0]
    with pytest.raises(ValueError,match="input differs"):
        protection.planned_bundle(None,row,"return_10")


@pytest.mark.asyncio
async def test_recovered_signed_mainnet_stage_is_checked_again_at_current_height(monkeypatch):
    import asyncio
    from solslot_api import stripe_delivery_worker as delivery
    from solslot_api import vault_stripe_protection as protection
    from chia_rs import G2Element, SpendBundle

    retained = SpendBundle([],G2Element())
    row = dict(binding=dict(network="mainnet"))
    journal = SimpleNamespace(saved_stage=lambda *_: {"saved":True})
    worker = SimpleNamespace(provider=SimpleNamespace(primary=object()),submitter=SimpleNamespace(
        funding_guard=asyncio.Lock(),funding_store=SimpleNamespace(cards=journal)))
    monkeypatch.setattr(protection,"card",lambda *_:row)
    monkeypatch.setattr(protection,"planned_bundle",lambda *_:retained)
    monkeypatch.setattr(delivery,"_prepared_from_binding",lambda *_:SimpleNamespace(bundle=retained))
    peak = AsyncMock(return_value=(91,hex_id(digest("test peak"))))
    monkeypatch.setattr(protection,"release_peak",peak)
    with pytest.raises(ValueError):
        await protection.prepare_stage(worker,"same purchase","delivery_fee")
    peak.assert_awaited_once_with(worker.provider.primary,"mainnet")
