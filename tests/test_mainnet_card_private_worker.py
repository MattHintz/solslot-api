"""Production-profile native authorization with isolated local keys and a model primary."""
from dataclasses import replace
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import httpx
import pytest
from chia_rs import AugSchemeMPL, G1Element, G2Element
from pydantic import ValidationError

from solslot_api import mainnet_card_validator as v
from solslot_api import mainnet_card_worker as w
from solslot_api import vault_card_reservations as r
from solslot_api import vault_card_settlement as d
from solslot_api import vault_card_native as n
from solslot_api import generation_index, generation_preparation
from solslot_api.inventory_recovery import hx
from solslot_api.validator_ledger import ValidatorLedger
from .test_mainnet_card_reservation_recovery import run
from .test_vault_card_mainnet_consensus import WHEN, digest
from .test_inventory_timeout_recovery import record


def validator(c,index):
    dbase=c.tmp_path/'stripe-card-mainnet-validator'/'generations'/c.order.generation_id[2:]/f'validator-{index}.sqlite3'
    dbase.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    seed=c.tmp_path/('seed'+str(index))
    seed.write_text(digest('private-'+str(index)).hex())
    seed.chmod(0o600)
    return v.MainnetCardValidator(stripe_account_id=c.order.account_id,stripe_restricted_key_file=str(c.tmp_path/'reader'),
        generation_chain_anchor_path=c.s.generation_chain_anchor_path,generation_chain_anchor_hash=c.order.generation_anchor_hash,
        generation_preparation_path=c.s.generation_preparation_path,generation_preparation_hash=c.s.generation_preparation_hash,
        deployment_generation_id=c.order.generation_id,vault_card_release_file=str(c.scope_path),vault_card_release_sha256=c.order.release_id,
        credential_policy_version=2,roster_pubkeys=tuple(hx(k) for k in c.pubs),signer_index=index,
        seed_file=str(seed),ledger_db_path=str(dbase),primary_url='https://validator.invalid',primary_ca='/private/ca',
        primary_client_cert='/private/cert',primary_client_key='/private/key')


def private(c, **overrides):
    settings=dict(c.s.__dict__)
    settings.update(cors_origins='',api_docs_enabled=False,admin_jwt_secret='a'*48,chia_primary_required=True,
        chia_primary_url='https://node.invalid',chia_primary_ca_cert_path='/private/nodeca',chia_primary_client_cert_path='/private/nodecert',
        chia_primary_client_key_path='/private/nodekey',payment_kos_executor_url='https://kos.invalid',
        payment_kos_executor_public_key='0x'+'11'*32,payment_kos_executor_private_key_file='/private/kos-caller',
        payment_kos_executor_mtls_ca_path='/private/kosca',payment_kos_executor_mtls_cert_path='/private/koscert',
        payment_kos_executor_mtls_key_path='/private/koskey',zkpassport_validator_mtls_ca_path='/private/cardca',
        zkpassport_validator_mtls_cert_path='/private/cardcert',zkpassport_validator_mtls_key_path='/private/cardkey',
        vault_card_fee_seed_file='/private/fees',vault_card_fee_puzzle_hash=hx(c.till.get_tree_hash()),
        mainnet_card_fee_plan_file=str(c.tmp_path/'plan.json'),mainnet_card_fee_plan_sha256=hx(digest('plan')),
        stripe_restricted_key_file='/private/read-stripe')
    return w.PrivateCardSettings(**(settings|overrides))


def plan(c):
    coins=tuple(hx(t.name()) for t in [c.fee,*c.coins.values()])
    return w.FundingPlan(schemaVersion='solslot.mainnet-card-fee-plan.v1',network='mainnet',
        generationId=c.order.generation_id,generationAnchorHash=c.order.generation_anchor_hash,releaseId=c.order.release_id,
        purchaseId=c.order.purchase_id,feePuzzleHash=hx(c.till.get_tree_hash()),feeCoinIds=coins,
        maximumTotalFeeMojos=c.order.maximum_total_fee_mojos)


@pytest.mark.asyncio
async def test_separate_mainnet_validators_sign_and_recover_two_exact_v6_spends(run,monkeypatch):
    c=run
    s0,s1=[validator(c,i) for i in (0,1)]
    get_anchor=lambda settings,include_mainnet: c.anchor if include_mainnet else None
    for module in (r,n,generation_index):
        monkeypatch.setattr(module,'load_generation_read_anchor',get_anchor)
    monkeypatch.setattr(generation_preparation,'read_generation_preparation',lambda settings,include_mainnet: NS(
        generation_id=c.order.generation_id,source_commits={'keyOfSolomon':'a'*40}))
    evidence=NS(order=c.order,transitions=c.reserves,items=[NS(terms=c.terms),NS(terms=c.terms)],
                inventory=NS(evidence=NS(registry=NS(state=NS(pause_mask=0)))))
    monkeypatch.setattr(n.VaultCardNative,'from_primary',AsyncMock(return_value=evidence))
    stage=AsyncMock(return_value=('AVAILABLE',None))
    monkeypatch.setattr(n.VaultCardNative,'stage',stage)
    req=r.request_for(c.order)
    msgs=r.signing_messages(evidence,(0,1),c.pubs)
    for i,s in enumerate((s0,s1)):
        ledger=ValidatorLedger(s.ledger_db_path,_connector=lambda database,**kw:v._bound_connection(s,database,**kw))
        try:
            signed=await r.sign_reservation(s,ledger,c.provider,req,clock=lambda:WHEN)
            assert signed==await r.sign_reservation(s,ledger,c.provider,req,clock=lambda:WHEN)
            assert [AugSchemeMPL.verify(G1Element.from_bytes(c.pubs[i]),ms[i],G2Element.from_bytes(bytes.fromhex(sig[2:])))
                    for ms,sig in zip(msgs,signed['signatures'],strict=True)]==[True,True]
            with pytest.raises(ValueError,match='unavailable'):
                await r.sign_reservation(s,ledger,c.provider,req.model_copy(update={'purchaseId':hx(digest('foreign order'))}),clock=lambda:WHEN)
            with pytest.raises(ValueError,match='unavailable'):
                await r.sign_reservation(s,ledger,c.provider,req,clock=lambda:c.order.expires_at)
        finally: ledger.close()
        with pytest.raises(ValueError,match='another signer'):
            v._bound_connection(s.model_copy(update={'signer_index':1-i}),s.ledger_db_path)
    stage.return_value=('CONFIRMED',101)
    proof=await d.validator_proof(s0,c.provider)
    assert proof.evidence.order.purchase_id==c.order.purchase_id and proof.release==c.order.release_id
    evidence.inventory.evidence.registry.state.pause_mask=8
    with pytest.raises(ValueError,match='paused'):
        await d.validator_proof(s1,c.provider)


@pytest.mark.asyncio
async def test_private_worker_requires_bound_fee_plan_and_separate_runtime(run):
    c=run
    s=private(c)
    p=plan(c)
    p.matches(s,c.order)
    for bad in (dict(network='testnet11'),dict(vault_card_checkout_enabled=True),dict(stripe_delivery_worker_enabled=True),
                dict(zkpassport_validator_threshold=1),dict(mainnet_confirmed_admin_only=True)):
        with pytest.raises(ValidationError): private(c,**bad)
    changed=replace(c.order,purchase_id=hx(digest('another purchase')))
    with pytest.raises(ValueError,match='Funding plan'): p.matches(s,changed)
    rows={hx(t.name()):record(t) for t in [c.fee,*c.coins.values()]}
    node=NS(primary=c.node,get_coin_record_by_name_primary=AsyncMock(side_effect=rows.get))
    picker=w.PrivateCardPrimary(node,p)
    assert len(await picker.get_coin_records_by_puzzle_hash(p.feePuzzleHash,include_spent=False))==6
    with pytest.raises(ValueError): await picker.get_coin_records_by_puzzle_hash(hx(digest('other')),include_spent=False)
    rows[hx(c.fee.name())]=record(next(iter(c.coins.values())))
    with pytest.raises(ValueError): await picker.get_coin_records_by_puzzle_hash(p.feePuzzleHash,include_spent=False)
    with pytest.raises(ValueError,match='isolated mainnet reservation writer'):
        w.validate_reservation(c.worker,s,c.order,n.VaultCardNative.configured(s),c.store)


@pytest.mark.asyncio
async def test_validator_rejects_tcp_and_unprotected_configuration(run):
    s=validator(run,0)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=v.build_app(s)),base_url='https://ignored.invalid') as client:
        for path in ('/v1/generation/vault-card/ready','/v1/generation/vault-card/settlement'):
            resp=await client.get(path)
            assert resp.status_code==403
    with pytest.raises(ValidationError):
        v.MainnetCardValidator(**(s.model_dump()|dict(network='testnet11')))


def retained_private(c):
    from solslot_api.generation_admission import GenerationAdmission,RosterSnapshot
    worker=object.__new__(w.PrivateCardWorker)
    worker.settings=private(c)
    worker.native=n.VaultCardNative.configured(worker.settings)
    worker.provider=c.provider
    worker.plan=plan(c)
    worker.admission=GenerationAdmission(worker.settings,c.anchor,c.provider,clock=lambda:0.)
    worker.admission.evidence=object()
    worker.admission.snapshot=RosterSnapshot(worker.admission.deployment,(),0.)
    worker.submitter=c.worker.submitter
    worker.store=c.worker.store
    worker.faucet=c.worker.faucet
    worker.app=NS(state=NS(stripe_delivery_worker=worker,vault_card_checkout=NS(native=worker.native)))
    return worker


@pytest.mark.asyncio
async def test_writer_verifies_two_reserved_children_and_exact_plan_change(run):
    c=run
    worker=retained_private(c)
    with w.original_card_journals(worker.settings,worker.admission):
        prepared=NS(bundle=c.funded,fee_coin_id=hx(c.fee.name()),fee_mojos=10)
        assert await w.verify_reservation_bundle(worker,c.order,c.store,c.store.get(c.order.purchase_id),prepared) is None
        for field,value in [('fee_mojos',11),('fee_coin_id',hx(digest('not authorized')))]:
            with pytest.raises(ValueError):
                await w.verify_reservation_bundle(worker,c.order,c.store,c.store.get(c.order.purchase_id),NS(**(vars(prepared)|{field:value})))
        worker.plan=worker.plan.model_copy(update={'feeCoinIds':(worker.plan.feeCoinIds[0],hx(digest('changed funding')),*worker.plan.feeCoinIds[2:])})
        with pytest.raises(ValueError,match='allocation changed'): worker.current_card_order()


@pytest.mark.asyncio
async def test_abandoned_hosted_session_read_checks_original_stripe_account_and_no_capture(tmp_path):
    from .test_mainnet_card_validator_reader import make_order, env, SESSION,INTENT
    from solslot_api.vault_stripe_protection import prepare_unpaid_release
    o=make_order()
    m=env.__wrapped__(tmp_path,o)
    s=NS(stripe_account_id=o.account_id,deployment_generation_id=o.generation_id,generation_chain_anchor_hash=o.generation_anchor_hash,
         stripe_restricted_key_file=m.key, payment_purchase_db_path=str(tmp_path/'scope.sqlite3'))
    read=lambda:w.expired_session_evidence(s,o,transport=m.transport)
    assert await read() is None
    session=m.docs['/v1/checkout/sessions/'+SESSION]
    session.update(status='expired',payment_status='unpaid')
    observed=await read()
    assert observed['payment_intent']['id']==INTENT
    assert not await prepare_unpaid_release(NS(),s,o,now=o.expires_at,session_evidence=observed)  # succeeded or captured intent
    session['amount_total']+=1
    with pytest.raises(ValueError,match='different card order'): await read()
    m.docs['/v1/account']['id']='acct_wrongbusiness'
    with pytest.raises(ValueError,match='business differs'): await read()


@pytest.mark.asyncio
async def test_private_worker_recovers_confirmed_unallocated_card_without_opening_or_broadcasting(run,monkeypatch):
    import asyncio
    from solslot_api.vault_card_basket import funding_roles
    from solslot_api.vault_stripe_protection import bound
    c=run
    # Model a process crash after the funded reservation was observed but before allocation.
    # Test's disposable journal already retains all source spends, signatures, and fee.
    worker=retained_private(c)
    worker.submitter.funding_guard=asyncio.Lock()
    worker.submitter.policy.enabled=True
    with w.original_card_journals(worker.settings,worker.admission):
        j=c.funds.cards
        with j.writing():
            j.db.execute('DELETE FROM vault_card_inputs WHERE purchase=?',(c.order.purchase_id,))
            j.db.execute('DELETE FROM vault_card_funding WHERE purchase=?',(c.order.purchase_id,))
        roles=funding_roles(bound(c.order))
        worker._select_faucet_coin=AsyncMock(return_value=c.coins['receipt_parent'])
        worker.submitter._select_fee_coin=AsyncMock(side_effect=[c.coins[role] for role in roles[1:]])
        current=NS(order=c.order,inventory=NS(evidence=NS(registry=NS(state=NS(pause_mask=0)))))
        monkeypatch.setattr(n.VaultCardNative,'from_primary',AsyncMock(return_value=current))
        monkeypatch.setattr(n.VaultCardNative,'stage',AsyncMock(return_value=('CONFIRMED',101)))
        by_id={hx(coin.name()):record(coin) for coin in c.coins.values()}
        c.provider.get_coin_record_by_name_primary=AsyncMock(side_effect=by_id.get)
        assert not await w.allocate_expired_undispatched(worker,c.order,c.order.expires_at)
        c.node.time=c.order.expires_at
        assert await w.allocate_expired_undispatched(worker,c.order,c.order.expires_at)
        assert worker.current_card_order()==c.order and j.get(c.order.purchase_id)['state']=='ALLOCATED'
        assert not await w.allocate_expired_undispatched(worker,c.order,c.order.expires_at)
