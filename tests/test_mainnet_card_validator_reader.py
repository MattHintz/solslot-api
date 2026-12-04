"""Only Stripe GETs using synthetic records. No key or identity is fetched from a cloud service."""
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace
from secrets import token_bytes, token_hex

import httpx
import pytest
from chia_rs import AugSchemeMPL
from solslot_puzzles.payment_artifacts_v3 import build_purchase_batch_v1, purchase_batch_to_json
from solslot_api.mainnet_card_validator_reader import MainnetCardReaderProfile, _ReadOnlyProvider, read_mainnet_paid_card
from solslot_api.protocol_artifacts import PaymentArtifactError
from solslot_api.vault_card_provider import VERSION, metadata
from solslot_api.vault_card_store import VaultCardRecord
from .test_vault_card_mainnet_consensus import WHEN, digest, hex_id, originals


GENERATION = hex_id(digest("production generation"))
ANCHOR = hex_id(digest("production anchor"))
ACCOUNT = "acct_Synthetic123"
SESSION = "cs_live_Original123"
INTENT = "pi_Synthetic123"
CHARGE = "ch_Synthetic123"
EVENT = "evt_Synthetic123"


@pytest.fixture(scope="module")
def order():
    return make_order()


def make_order(quantity=2, unit_price=300000):
    keys = [AugSchemeMPL.key_gen(token_bytes(32)) for _ in range(3)]
    items = originals(keys, 2, quantity, unit_price)
    batch = build_purchase_batch_v1(batch_nonce=digest("reader nonce"), artifacts=tuple(i.purchase for i in items))
    return VaultCardRecord(
        purchase_id=hex_id(batch.purchase_id), batch_hash=hex_id(batch.batch_hash), generation_id=GENERATION,
        collection_id=hex_id(batch.artifacts[0].collection_id), vault_launcher_id=hex_id(batch.vault_launcher_id),
        destination_puzzle_hash=hex_id(batch.vault_p2_puzzle_hash),
        deed_launcher_ids=tuple(hex_id(a.deed_launcher_id) for a in batch.artifacts),
        reserved_coin_ids=tuple(hex_id(i.deed_coin.name()) for i in items),
        original_coin_ids=tuple(hex_id(i.transition.spend.coin.name()) for i in items), network="mainnet", mode="live",
        account_id=ACCOUNT, amount_minor=batch.total_rail_amount, currency="usd", expires_at=batch.quote_expires_at,
        batch=purchase_batch_to_json(batch), release_id=hex_id(digest("release")), vault_coin_id=hex_id(digest("vault coin")),
        credential_root=hex_id(batch.zkpassport_root), owner_key="0x"+bytes(keys[0].get_g1()).hex(),owner_auth_type=1,
        policy_version=2, bridge_policy_hash=hex_id(digest("bridge")), generation_anchor_hash=ANCHOR,
        technology_fee_puzzle_hash=hex_id(batch.artifacts[0].protocol_treasury_puzzle_hash),
        primary_proceeds_puzzle_hash=hex_id(digest("proceeds")), maximum_total_fee_mojos=max(5,quantity+3)*400_000_000, session_id=SESSION,
        payment_intent_id=INTENT, session_expires_at=batch.quote_expires_at - 600).check()


@pytest.fixture
def env(tmp_path, order):
    key = tmp_path/"restricted-reader"
    key.write_text("rk_live_"+token_hex(30))
    key.chmod(0o600)
    profile = MainnetCardReaderProfile(ACCOUNT, GENERATION, ANCHOR, key)
    md = metadata(order)
    charge = dict(id=CHARGE, object="charge", livemode=True, status="succeeded", currency="usd", payment_intent=INTENT,
                  paid=True, captured=True, amount=order.amount_minor, amount_captured=order.amount_minor,
                  refunded=False, amount_refunded=0, disputed=False,
                  payment_method_details={"type":"card", "card":{"funding":"debit"}})
    docs = {
        "/v1/account":dict(object="account", id=ACCOUNT),
        f"/v1/payment_intents/{INTENT}":dict(id=INTENT, object="payment_intent", livemode=True, latest_charge=deepcopy(charge),
            status="succeeded", currency="usd", amount=order.amount_minor, amount_received=order.amount_minor,
            metadata=dict(md), created=WHEN),
        f"/v1/checkout/sessions/{SESSION}":dict(id=SESSION, object="checkout.session", livemode=True,
            client_reference_id=order.purchase_id, status="complete", payment_status="paid", payment_method_types=["card"],
            currency="usd", mode="payment", amount_total=order.amount_minor, metadata=dict(md), payment_intent=INTENT,
            expires_at=order.session_expires_at),
        f"/v1/events/{EVENT}":dict(id=EVENT, object="event", type="payment_intent.succeeded",
            livemode=True, created=WHEN+3,
            data={"object":dict(object="payment_intent", id=INTENT, livemode=True, latest_charge=CHARGE)}),
        f"/v1/charges/{CHARGE}":charge,
    }
    calls=[]
    def mock(request):
        assert request.url.host=="api.stripe.com" and request.method=="GET"
        assert request.headers["authorization"]=="Bearer "+key.read_text()
        assert request.headers["stripe-version"]==VERSION
        calls.append(request.url.path)
        doc=docs[request.url.path]
        return httpx.Response(200,json=doc) if doc is not None else httpx.Response(403,json={})
    transport=httpx.MockTransport(mock)
    async def observe(o=order, p=profile):
        return await read_mainnet_paid_card(p,o,EVENT,now=WHEN+5,transport=transport)
    return SimpleNamespace(**locals())


@pytest.mark.asyncio
@pytest.mark.parametrize("expanded",[True,False])
async def test_paid_matches_original_account_and_reserved_batch(env,expanded):
    if not expanded:
        env.docs["/v1/payment_intents/"+INTENT]["latest_charge"]=CHARGE
    observed=await env.observe()
    assert (observed.stripe_account_id,observed.payment_intent_id,observed.event_id,observed.amount_minor,
            observed.livemode)==(ACCOUNT,INTENT,EVENT,606000,True)
    assert env.calls[0]=="/v1/account" and len(env.calls)==(4 if expanded else 5)


@pytest.mark.asyncio
@pytest.mark.parametrize("key,value",[
    ("account",{"id":"acct_other"}),("event",{"account":"acct_other"}),("intent",{"livemode":False}),
    ("event",{"id":"evt_Different"}),("session",{"id":"cs_live_other"}),("session",{"livemode":False}),
    ("event",{"livemode":False}),("charge",{"livemode":False}),("charge",{"disputed":True}),
    ("charge",{"amount_refunded":1}),("charge",{"status":"pending"}),("charge",{"captured":False}),
    ("charge",{"amount":605000}),("intent",{"amount_received":605000}),("intent",{"currency":"eur"}),
    ("session",{"status":"expired"}),("session",{"amount_total":605000}),("session",{"payment_status":"unpaid"}),
    ("session",{"payment_method_types":["us_bank_account"]}),("event",{"created":WHEN+7200}),
    ("eventObject",{"latest_charge":"ch_other"}),("eventObject",{"id":"pi_other"}),
    ("intentMetadata",{"generation_id":"0x"+"1"*64}),("sessionMetadata",{"vault_launcher_id":"0x"+"2"*64}),
    ("sessionMetadata",{"deed_launcher_ids":"other"}),("intentMetadata",{"purchase_id":"other"})])
async def test_independent_provider_mismatch(env,key,value):
    intent=env.docs["/v1/payment_intents/"+INTENT]
    session=env.docs["/v1/checkout/sessions/"+SESSION]
    event=env.docs["/v1/events/"+EVENT]
    locations={"account":env.docs["/v1/account"],"event":event,"intent":intent,"session":session,
        "charge":intent["latest_charge"],"eventObject":event["data"]["object"],
        "intentMetadata":intent["metadata"],"sessionMetadata":session["metadata"]}
    locations[key].update(value)
    with pytest.raises(ValueError):
        await env.observe()


@pytest.mark.asyncio
@pytest.mark.parametrize("attr,value",[("network","testnet11"),("mode","test"),("account_id","acct_Other"),
    ("generation_id","0x"+"3"*64),("generation_anchor_hash","0x"+"8"*64),("session_id","cs_test_Original123"),
    ("payment_intent_id",None),("bank_payment_configuration","pmc_Other"),("amount_minor",605000)])
async def test_untrusted_or_wrong_order_never_requests_stripe(env,attr,value):
    with pytest.raises(ValueError):
        await env.observe(replace(env.order,**{attr:value}))
    assert env.calls==[]


@pytest.mark.asyncio
@pytest.mark.parametrize("prefix",["rk_test_","sk_live_"])
async def test_credential_mode_and_scope(env,prefix):
    env.key.write_text(prefix+token_hex(20))
    with pytest.raises(PaymentArtifactError):
        await env.observe()
    assert not env.calls


@pytest.mark.asyncio
async def test_no_permission_no_synthetic_fallback_or_write(env):
    env.docs["/v1/account"]=None
    with pytest.raises(ValueError):
        await env.observe()
    assert env.calls==["/v1/account"]
    p=_ReadOnlyProvider(env.profile,transport=env.transport)
    with pytest.raises(ValueError):
        await p._api("POST","/v1/refunds",data={"amount":1})
    assert env.calls==["/v1/account"]


@pytest.mark.asyncio
async def test_key_rotation_cannot_mix_accounts_within_an_observation(env):
    original = env.key.read_text()
    calls=[]
    def rotate(request):
        assert request.headers["Authorization"] == "Bearer "+original
        calls.append(request.url.path)
        if len(calls)==1:
            env.key.write_text("rk_live_"+token_hex(30))
        return httpx.Response(200,json=env.docs[request.url.path])
    result = await read_mainnet_paid_card(env.profile,env.order,EVENT,now=WHEN+5,
                                          transport=httpx.MockTransport(rotate))
    assert result.stripe_account_id == ACCOUNT and len(calls)==4


@pytest.mark.asyncio
async def test_key_with_broad_filesystem_access_fails_before_provider_io(env):
    env.key.chmod(0o644)
    with pytest.raises(PaymentArtifactError):
        await env.observe()
    assert not env.calls


@pytest.fixture
def journal(env,tmp_path):
    import sqlite3
    from pathlib import Path
    from solslot_api.vault_card_store import VaultCardStore
    from solslot_api.vault_card_events import CardInbox
    path=tmp_path/"journal.db"
    store=VaultCardStore(path)
    store.save(env.order)
    store.begin_dispatch(env.order,{"expires_at":str(env.order.session_expires_at)},now=WHEN-10)
    store.bind_session(env.order.purchase_id,SESSION,INTENT)
    CardInbox(str(path)).receive((EVENT,"payment_intent.succeeded",INTENT,env.order.purchase_id,INTENT))
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE deployment_generation_binding(singleton INTEGER PRIMARY KEY,generation_id TEXT,network TEXT)")
        db.execute("INSERT INTO deployment_generation_binding VALUES(1,?,'mainnet')",(GENERATION,))
    args=SimpleNamespace(account=ACCOUNT, generation=GENERATION,anchor=ANCHOR,credential_file=str(env.key),
                         order_db=str(path),purchase=env.order.purchase_id,event=EVENT)
    return args,path


@pytest.mark.asyncio
async def test_existing_operator_path_reads_bound_journal_and_never_writes(env,journal):
    from scripts.check_stripe_rehearsal_ceiling import observe_saved_mainnet_card
    args,path=journal
    original=path.read_bytes()
    receipt=await observe_saved_mainnet_card(args,now=WHEN+5,transport=env.transport)
    assert receipt["verifiedAmountMinor"]==606000 and receipt["deedCount"]==2 and receipt["paymentObserved"]
    assert not receipt["signatureIssued"] and not receipt["deedDeliveryChecked"]
    assert path.read_bytes()==original
    assert not any(x in str(receipt) for x in (INTENT,EVENT,SESSION,CHARGE,"rk_live_"))


@pytest.mark.asyncio
@pytest.mark.parametrize("case",["wrong-marker","missing-marker","testnet","other-order","wrong-event","wrong-pi","absent"])
async def test_bad_local_journal_stops_before_credential_dereference(env,journal,case):
    from scripts.check_stripe_rehearsal_ceiling import CeilingCheckError,observe_saved_mainnet_card
    import sqlite3
    args,path=journal
    with sqlite3.connect(path) as db:
        if case=="wrong-marker":db.execute("UPDATE deployment_generation_binding SET generation_id=?",("0x"+"3"*64,))
        if case=="missing-marker":db.execute("DROP TABLE deployment_generation_binding")
        if case=="testnet":db.execute("UPDATE deployment_generation_binding SET network='testnet11'")
        if case=="other-order":db.execute("UPDATE vault_card_events SET purchase_id='other'")
        if case=="wrong-event":db.execute("UPDATE vault_card_events SET kind='charge.refunded'")
        if case=="wrong-pi":db.execute("UPDATE vault_card_events SET payment_id='pi_other'")
        if case=="absent":args.event="evt_Absent"
    env.key.unlink()
    with pytest.raises(CeilingCheckError):
        await observe_saved_mainnet_card(args,now=WHEN+5,transport=env.transport)
    assert env.calls==[]


def test_old_rehearsal_command_still_delegates_to_unchanged_check(monkeypatch,capsys):
    from scripts import check_stripe_rehearsal_ceiling as cli
    monkeypatch.setattr(cli,"check_transition",lambda **v: {"mode":v["mode"]})
    assert cli.main(["--mode","arm","--genesis-db","g","--delivery-db","d","--admin-db","a"])==0
    assert '"mode":"arm"' in capsys.readouterr().out
