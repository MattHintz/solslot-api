"""Vault-owned card Testnet allocation, exact fee spending, and confirmed two-deed recovery."""

from dataclasses import asdict
import asyncio
import time

from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import Coin, G2Element, SpendBundle
from .vault_card_window import card_intake_deadline
from .protocol_submission import PreparedProtocolBundle
from .vault_card_funding_store import CardFundingJournal, ROLES, hx  # ROLES is the pinned Testnet field recovery contract.
from .vault_card_basket import funding_roles, require_mainnet_card_bundle_cost
from .inventory_recovery import timeout_items, release_peak
from .inventory_timeout_submission import (
    inspect_item,
    canonical_time,
    advance_inventory_timeout,
)
from .payment_purchase_store import get_payment_purchase_store
from .generation_coin_evidence import read_confirmed_coin


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def bound(order):
    order.check()
    doc = asdict(order)
    for key in ("session_id", "payment_intent_id", "session_expires_at", "batch"):
        doc.pop(key, None)
    if doc.get("bank_payment_configuration") is None:
        doc.pop("bank_payment_configuration", None)
    if doc.get("payment_expires_at") is None:
        doc.pop("payment_expires_at", None)
    if doc.get("bank_checkout_method") is None:
        doc.pop("bank_checkout_method", None)
    for key in ("deed_launcher_ids", "reserved_coin_ids", "original_coin_ids"):
        doc[key] = list(doc[key])
    check(
        (order.network, order.mode) in {("testnet11", "test"), ("mainnet", "live")}
        and order.currency == "usd",
        "Approved private card order differs",
    )
    return doc


def work(app, order, *, recovery=False):
    from .vault_card_store import VaultCardStore

    worker = app.state.stripe_delivery_worker
    check(worker is not None, "Card worker is unavailable")
    settings = worker.settings
    if recovery:
        current = VaultCardStore(settings.payment_purchase_db_path).get(
            order.purchase_id
        )
        check(
            settings.vault_card_delivery_enabled
            and not settings.alpha_writes_enabled
            and not settings.minting_enabled
            and not settings.stripe_settlement_enabled
            and not settings.protocol_fee_funding_enabled
            and not settings.stripe_delivery_worker_enabled
            and (
                settings.network,
                settings.stripe_mode,
                settings.stripe_account_id,
                settings.deployment_generation_id,
                settings.generation_chain_anchor_hash,
            )
            == (
                order.network,
                order.mode,
                order.account_id,
                order.generation_id,
                order.generation_anchor_hash,
            ),
            "Retained card recovery belongs to another deployment",
        )
    else:
        current = worker.current_card_order()
    check(
        current
        and worker.settings.network == worker.faucet.network
        and bound(current) == bound(order)
        and worker.submitter.provider is worker.provider
        and worker.submitter.faucet is worker.faucet
        and worker.submitter.policy.enabled
        and worker.submitter.funding_store is not None
        and worker.exact_executor is not None,
        "Card execution is unavailable",
    )
    return worker


def card(worker, purchase):
    funds = getattr(worker.submitter, "funding_store", None)
    return (
        funds.cards.get(purchase)
        if isinstance(getattr(funds, "cards", None), CardFundingJournal)
        else None
    )


def records(worker):
    return get_payment_purchase_store(worker.settings.payment_purchase_db_path)


async def unspent(worker, coin):
    from .vault_card_pending_read import direct_card_coin_pending
    row = read_confirmed_coin(
        await worker.provider.get_coin_record_by_name_primary(hx(coin.name())),
        coin.name(),
    )
    check(
        row.coin == coin
        and not row.spent_height
        and not await direct_card_coin_pending(worker.provider.primary,hx(coin.name())),
        "Allocated coin is spent, pending, or changed",
    )


async def reservations(worker, order, now):
    check(
        order.network == worker.settings.network and order.network in ("testnet11", "mainnet")
        and order.generation_id == worker.settings.deployment_generation_id,
        "Current deployment has no approved two-deed recovery for this network",
    )
    store = records(worker)
    if order.network == "mainnet":
        from .mainnet_card_reservation import verify_order
        from .native_admin_identity import check_primary_network
        await check_primary_network(worker.provider, "mainnet")
        verify_order(worker, order, store)
    stored = store.get(order.purchase_id)
    items = timeout_items(store, order.purchase_id)
    check(
        stored.inventory_state == "CONFIRMED"
        and stored.purchase_artifact == order.batch
        and stored.inventory_expires_at == order.expires_at
        and not store.inventory_timeout_operations(order.purchase_id)
        and not store.inventory_extension_operations(order.purchase_id)
        and not store.checkout_hold(order.purchase_id)
        and not store.checkout_terminal(order.purchase_id)
        and tuple(i.launcher for i in items) == tuple(order.deed_launcher_ids)
        and tuple(hx(i.release_spend.coin.name()) for i in items)
        == tuple(order.reserved_coin_ids)
        and tuple(hx(i.reservation_spend.coin.name()) for i in items)
        == tuple(order.original_coin_ids),
        "Retained reservations differ from card order",
    )
    node = worker.provider.primary
    peak = await release_peak(node, order.network)
    deadline = card_intake_deadline(order.expires_at, order.payment_expires_at) if order.payment_expires_at is not None else order.expires_at - 1920
    if order.session_id:
        deadline = min(order.session_expires_at or 0, order.expires_at - 120)
    check(max(now, await canonical_time(node, peak)) < deadline, "Card reservation window is too short")
    for item in items:
        check(
            await inspect_item(node, stored, item, peak) == "UNSPENT"
            and await node.get_mempool_items_by_coin_name(
                hx(item.release_spend.coin.name())
            )
            == [],
            "Card reservation has changed",
        )
    check(
        await release_peak(node, order.network) == peak,
        "Canonical reservation observation changed",
    )
    return items


def reservation_fee(worker, order, scope):
    stored = records(worker).get(order.purchase_id)
    original = SpendBundle.from_json_dict(stored.inventory_bundle)
    context = dict(feeTill=worker.faucet.address_hex, purpose=None, backingMojos=0)
    saved = worker.submitter.funding_store.lookup(
        order.network, hx(original.name()), context
    )
    check(
        saved and saved.get("protocolSpendBundle") == original.to_json_dict(),
        "Exact original reservation funding is missing",
    )
    funded = SpendBundle.from_json_dict(saved["spendBundle"])
    fee = int(saved["feeMojos"])
    fees = [c for c in funded.removals() if hx(c.name()) == saved["feeCoinId"]]
    check(
        stored.inventory_bundle_id == saved["spendBundleId"] == hx(funded.name())
        and len(fees) == 1
        and fees[0].puzzle_hash == worker.faucet.address_puzzle_hash
        and set(original.coin_spends).issubset(funded.coin_spends)
        and len(funded.coin_spends) == len(original.coin_spends) + 1
        and {hx(c.name()) for c in original.removals()} == set(order.original_coin_ids)
        and int(saved["backingMojos"]) == 0
        and sum(c.amount for c in funded.removals())
        - sum(c.amount for c in funded.additions())
        == fee
        and 0 < fee <= scope.maximumFeePerStageMojos,
        "Reservation exceeds the order release or exact original funding",
    )
    if order.network == "mainnet":
        from .mainnet_card_reservation import exact_outputs
        require_mainnet_card_bundle_cost(funded, stored.inventory_confirmation_height)
        exact_outputs(funded, fees[0], fee, original.additions())
    cap = min(scope.maximumFeePerStageMojos, worker.submitter.policy.maximum_mojos)
    check(
        cap > 0 and fee + (2 + len(order.reserved_coin_ids)) * cap <= scope.maximumTotalFeeMojos,
        "Order release does not cover every original fee stage",
    )
    return cap


def executor_source(settings,order):
    from .vault_card_native import VaultCardNative
    from .vault_card_settlement import current_card_artifact

    native=VaultCardNative.configured(settings)
    check(native.release_id==order.release_id, "Runtime sender requires the original protected card release")
    historic=current_card_artifact(settings,order)["sourceShas"]["keyOfSolomon"]
    return native.scope.executor_source(historic)


async def precharge_services(settings, worker, order, *, receipt_parent=None):
    from .vault_card_settlement import validator_coverage

    check(
        await worker.exact_executor.release_ready(
            executor_source(settings,order)
        ),
        "Pinned exact executor is unavailable",
    )
    if receipt_parent is None:
        await validator_coverage(settings, order)
    else:
        await validator_coverage(settings, order, receipt_parent=receipt_parent)


async def allocate_current_card_coverage(app, settings, order, *, now):
    from .vault_card_settlement import checkout_readiness_seconds

    seconds = checkout_readiness_seconds(order, now)
    check(seconds > 0, "Insufficient time for the original card checkout")
    try:
        async with asyncio.timeout(seconds):
            return await _allocate_current_card_coverage(app, settings, order, now=now)
    except TimeoutError:
        raise ValueError("Original card funding checks did not finish in time") from None


async def _allocate_current_card_coverage(app, settings, order, *, now):
    from .vault_card_settlement import check_release, checkout_readiness_seconds

    binding = bound(order)
    release = check_release(app, order)
    worker = work(app, order)
    await precharge_services(settings, worker, order)
    check(worker.recent_stripe_queue_pass(), "No recent complete delivery worker poll")
    journal = worker.submitter.funding_store.cards
    async with worker.submitter.funding_guard:
        items = await reservations(worker, order, now)
        cap = reservation_fee(worker, order, release)
        old = journal.get(order.purchase_id)
        if old:
            check(
                old["binding"] == binding
                and old["state"] == "ALLOCATED"
                and old["cap"] == cap
                and old["till"] == worker.faucet.address_hex,
                "Card allocation was already used or changed",
            )
            for role in funding_roles(binding):
                await unspent(worker, old["coins"][role])
            return True
        excluded = {bytes(i.release_spend.coin.name()) for i in items}
        coins = {"receipt_parent": await worker._select_faucet_coin(len(order.deed_launcher_ids))}
        for role in funding_roles(binding)[1:]:
            excluded.update(bytes(c.name()) for c in coins.values())
            coins[role] = await worker.submitter._select_fee_coin(
                cap, excluded_coin_ids=excluded, selection_purpose=None
            )
        for coin in coins.values():
            await unspent(worker, coin)
        check(checkout_readiness_seconds(order, now) > 0, "Insufficient time for the original card checkout")
        journal.allocate(
            binding,
            worker.faucet.address_hex,
            cap,
            coins,
            [i.release_spend.coin for i in items],
        )
        return True


async def current_card_coverage(app, settings, order, *, now):
    from .vault_card_settlement import checkout_readiness_seconds

    try:
        seconds = checkout_readiness_seconds(order, now)
        if seconds <= 0:
            return False
        async with asyncio.timeout(seconds):
            from .vault_card_settlement import check_release
            binding = bound(order)
            release = check_release(app, order)
            worker = work(app, order)
            old = card(worker, order.purchase_id)
            if not old or old["state"] != "ALLOCATED":
                return False
            check(
                old["binding"] == binding
                and old["cap"] == reservation_fee(worker, order, release)
                and old["till"] == worker.faucet.address_hex,
                "Card funding differs",
            )
            if getattr(order, "bank_payment_configuration", None):
                parent = hx(old["coins"]["receipt_parent"].name())
                await precharge_services(settings, worker, order, receipt_parent=parent)
            else:
                await precharge_services(settings, worker, order)
            check(worker.recent_stripe_queue_pass(), "Worker observation is stale")
            await reservations(worker, order, now)
            for role in funding_roles(binding):
                await unspent(worker, old["coins"][role])
            return checkout_readiness_seconds(order, now) > 0 and card(worker, order.purchase_id) == old
    except Exception:
        return False


async def bank_admission(app, settings, order, *, now, session_expires_at):
    """Require the approved original pair, fees and full bank window before Checkout creation."""
    from .vault_bank_policy import bank_window
    from .vault_bank_continuity import bank_continuity
    from .vault_card_settlement import check_release

    try:
        scope = check_release(app, order)
        if not bank_window(scope, order, now=now, session_expires_at=session_expires_at) or not bank_continuity(settings,scope,order,now=now):
            return False
        if not await current_card_coverage(app, settings, order, now=now):
            return False
        worker = work(app, order)
        node = worker.provider.primary
        peak = await release_peak(node, order.network)
        if not bank_window(scope, order, now=max(now, await canonical_time(node, peak)), session_expires_at=session_expires_at):
            return False
        return await release_peak(node, order.network) == peak and bank_continuity(settings,scope,order,now=now)
    except Exception:
        return False


def journal_for(app):
    funding = getattr(app.state, 'mainnet_card_funding', None)
    if funding is not None:
        from .mainnet_card_reconciliation import journals
        with journals(app.state.settings, app.state.generation_admission):
            return funding.cards
    worker = app.state.stripe_delivery_worker
    check(
        worker and getattr(worker.settings, "vault_card_delivery_enabled", False),
        "Private card worker is unavailable",
    )
    return worker.submitter.funding_store.cards


def bind_card_payment(app, order, payment_id):
    # Called after original Stripe evidence passes the owner/order/account checks.
    if getattr(order, "bank_payment_configuration", None):
        from .vault_bank_policy import require_bank_evidence
        from .vault_card_events import CardInbox
        proof = require_bank_evidence(order, CardInbox(app.state.stripe_delivery_worker.settings.payment_purchase_db_path).bank_evidence(order),
                                      {"SETTLED"}, now=int(time.time()))
        check(proof["paymentIntentId"] == payment_id, "Bank payment identity changed")
        journal_for(app).payment(bound(order), payment_id, bank_charge=proof["chargeId"])
    else:
        journal_for(app).payment(bound(order), payment_id)


def paid(worker, operation):
    row = card(worker, operation.purchase_id)
    if row:
        check(
            row["state"] == "PAID"
            and operation.payment_rail == "stripe"
            and row["payment"] == operation.evidence.get("paymentIntentId")
            and row["binding"]["account_id"]
            == operation.evidence.get(
                "stripeAccountId", operation.evidence.get("accountId")
            )
            and row["till"] == worker.faucet.address_hex
            and row["cap"] <= worker.submitter.policy.maximum_mojos,
            "Card delivery conflicts with the protected payment",
        )
    return row


async def signable(worker, row, role):
    coin = row["coins"][role]
    faucet = worker.faucet
    faucet.require_spend_purpose(None)
    check(
        coin.puzzle_hash == faucet.address_puzzle_hash
        and row["till"] == faucet.address_hex,
        "Card till changed",
    )
    # Other independent applications retain their exclusions, including mint and redemption.
    own = worker.submitter.funding_store.reserved_coin_ids
    for source in faucet._coin_reservation_sources:
        if source != own and hx(coin.name()) in {
            v if isinstance(v, str) else hx(v) for v in source()
        }:
            raise ValueError("Card coin is assigned to another application")
    await unspent(worker, coin)
    return coin


async def verify_paid_dispatch(worker, operation, prepared=None):
    from .generation_index import load_generation_read_anchor
    from .vault_card_native import VaultCardNative
    from .vault_card_settlement import confirmed

    row = paid(worker, operation)
    if not row:
        return
    order = worker.current_card_order()
    check(
        order
        and row["binding"] == bound(order)
        and int(time.time()) < order.expires_at,
        "Card delivery release has expired or changed",
    )
    bank = getattr(order, "bank_payment_configuration", None)
    if bank:
        from .vault_bank_policy import require_bank_evidence, require_stored_settlement
        from .vault_card_events import CardInbox
        from .vault_card_store import VaultCardStore
        database = worker.settings.payment_purchase_db_path
        # Reload the original provider references persisted after checkout.
        live_order = VaultCardStore(database).get(order.purchase_id)
        check(live_order and bound(live_order) == row["binding"], "Bank order changed before dispatch")
        def bank_settled():
            inbox = CardInbox(database)
            require_stored_settlement(row["payment"], operation, inbox.settlement(order.purchase_id))
            evidence = require_bank_evidence(live_order, inbox.bank_evidence(live_order),
                                            {"SETTLED"}, now=int(time.time()))
            check(evidence["paymentIntentId"] == row["payment"]
                  and evidence["chargeId"] == row.get("bankCharge"),
                  "Bank settlement changed before dispatch")
        bank_settled()
    if prepared is not None:
        executor_sha = executor_source(worker.settings,order)
        check(
            await worker.exact_executor.release_ready(executor_sha),
            "Pinned exact executor is unavailable",
        )
        check(
            await worker.submitter._estimate_fee(prepared.bundle)
            <= prepared.fee_mojos
            <= row["cap"],
            "Exact fee is outside the current price or original ceiling",
        )
    evidence = await confirmed(
        VaultCardNative.configured(worker.settings),
        load_generation_read_anchor(worker.settings),
        worker.provider,
    )
    check(
        bound(evidence.order) == row["binding"] and paid(worker, operation) == row,
        "Current card release or inventory changed",
    )
    if bank:
        bank_settled()


async def card_receipt(worker, operation):
    from solslot_puzzles.stripe_settlement_v1_driver import (
        curry_purchase_batch_settlement_receipt,
    )

    await verify_paid_dispatch(worker, operation)
    row = paid(worker, operation)
    check(row is not None, "Unknown card reservation")
    batch, receipt, terms = worker._receipt_terms(operation)
    check(
        hx(batch.batch_hash) == row["binding"]["batch_hash"] and batch.quantity == len(row["binding"]["reserved_coin_ids"]),
        "Card receipt batch changed",
    )
    puzzle = curry_purchase_batch_settlement_receipt(terms).get_tree_hash()
    parent = await signable(worker, row, "receipt_parent")
    check(parent.amount >= batch.quantity, "Card receipt funding is insufficient")
    output = Coin(parent.name(), puzzle, batch.quantity)
    conditions = [[51, puzzle, batch.quantity, [receipt.receipt_hash]]]
    if parent.amount > batch.quantity:
        conditions.append(
            [51, worker.faucet.address_puzzle_hash, int(parent.amount) - batch.quantity]
        )
    program = Program.to(conditions)
    if row["binding"].get("bank_payment_configuration"):
        worker.submitter.funding_store.cards.begin_bank_delivery(row["purchase"],row["payment"],row["bankCharge"])
    spend = make_spend(
        parent, worker.faucet.key.puzzle, Program.to([0, Program.to((1, program)), 0])
    )
    bundle = SpendBundle(
        [spend],
        G2Element.from_bytes(worker.faucet._delegated_signature(parent, program)),
    )
    return worker.store.record_receipt_prepared(
        operation.purchase_id,
        input_coin_id=hx(parent.name()),
        protocol_bundle=bundle.to_json_dict(),
        receipt_coin_id=hx(output.name()),
        receipt_puzzle_hash=hx(puzzle),
    )


def planned_bundle(worker, row, role):
    purchase = row["purchase"]
    if role in ("receipt_fee", "delivery_fee"):
        op = worker.store.get(purchase)
        paid(worker, op)
        raw = op.receipt_funding_bundle if role == "receipt_fee" else op.delivery_bundle
        protocol = SpendBundle.from_json_dict(raw)
        if role == "receipt_fee":
            check(
                [s.coin for s in protocol.coin_spends]
                == [row["coins"]["receipt_parent"]],
                "Unexpected receipt parent",
            )
        else:
            ids = {hx(c.name()) for c in protocol.removals()}
            check(
                set(row["binding"]["reserved_coin_ids"]) | {op.receipt_coin_id} <= ids,
                "Delivery inputs changed",
            )
        return protocol
    check(
        role in funding_roles(row["binding"])[3:]
        and row["state"] in ("RETURNING", "UNPAID_RETURNING", "BANK_RETURNING"),
        "Inventory return is unavailable",
    )
    items = timeout_items(records(worker), purchase)
    index = int(role.removeprefix("return_"))
    check(
        len(items) == len(row["binding"]["reserved_coin_ids"])
        and hx(items[index].release_spend.coin.name())
        == row["binding"]["reserved_coin_ids"][index],
        "Return input differs",
    )
    return SpendBundle([items[index].release_spend], G2Element())


async def check_mainnet_prepared(worker, row, bundle):
    if row["binding"]["network"] == "mainnet":
        height, _ = await release_peak(worker.provider.primary, "mainnet")
        require_mainnet_card_bundle_cost(bundle, height)


async def prepare_stage(worker, purchase, role):
    from .stripe_delivery_worker import _prepared_from_binding

    async with worker.submitter.funding_guard:
        row = card(worker, purchase)
        journal = worker.submitter.funding_store.cards
        protocol = planned_bundle(worker, row, role)
        durable = journal.saved_stage(purchase, role, hx(protocol.name()))
        if durable:
            prepared = _prepared_from_binding(durable)
            await check_mainnet_prepared(worker, row, prepared.bundle)
            return prepared
        coin = await signable(worker, row, role)
        check(
            sum(c.amount for c in protocol.removals())
            == sum(c.amount for c in protocol.additions()),
            "Card protocol carries an unexpected separate fee",
        )
        commit = worker.submitter._backing_conditions(
            protocol, require_announcements=False
        )
        fee = await worker.submitter._estimate_fee(protocol)
        for _ in range(3):
            check(
                0
                < fee
                <= min(
                    row["cap"], worker.submitter.policy.maximum_mojos, int(coin.amount)
                ),
                "Current price exceeds card funding",
            )
            conditions = [[52, fee], *commit]
            if coin.amount > fee:
                conditions.insert(
                    0, [51, worker.faucet.address_puzzle_hash, int(coin.amount) - fee]
                )
            fee_program = Program.to(conditions)
            spend = make_spend(
                coin,
                worker.faucet.key.puzzle,
                Program.to([0, Program.to((1, fee_program)), 0]),
            )
            subsidy = SpendBundle(
                [spend],
                G2Element.from_bytes(
                    worker.faucet._delegated_signature(coin, fee_program)
                ),
            )
            combined = SpendBundle.aggregate([protocol, subsidy])
            price = await worker.submitter._estimate_fee(combined)
            if price <= fee:
                await check_mainnet_prepared(worker, row, combined)
                result = PreparedProtocolBundle(combined, fee, hx(coin.name()))
                journal.save_stage(purchase, role, protocol, result)
                return result
            fee = price
        raise ValueError("Card fee pricing did not converge")


class ReturnSubmitter:
    def __init__(self, worker, row):
        self.worker, self.row = worker, row

    async def submit(self, raw, *, before_push):
        protocol = SpendBundle.from_json_dict(raw)
        coin = protocol.coin_spends[0].coin
        index = self.row["binding"]["reserved_coin_ids"].index(hx(coin.name()))
        role = "return_" + str(index)
        check(
            planned_bundle(self.worker, self.row, role) == protocol,
            "Return bundle changed",
        )
        prepared = await prepare_stage(self.worker, self.row["purchase"], role)
        return await self.worker.submitter.reconcile_reserved(
            prepared.to_json(), before_push=lambda: before_push(prepared)
        )

    async def reconcile_reserved(self, raw, *, before_push):
        fee = raw["feeCoinId"]
        role = next(
            r
            for r in funding_roles(self.row["binding"])[3:]
            if hx(self.row["coins"][r].name()) == fee
        )
        prepared = await prepare_stage(self.worker, self.row["purchase"], role)
        check(prepared.to_json() == raw, "Stored return differs from allocated funding")
        return await self.worker.submitter.reconcile_reserved(
            raw, before_push=before_push
        )


async def prepare_card_refund(app, settings, order, payment_id, *, now):
    return await _return_inventory(
        app, settings, order, payment_id, now=now, unpaid=False
    )


async def prepare_unpaid_release(app, settings, order, *, now, session_evidence):
    from .vault_card_provider import checked_session, metadata
    from .vault_card_store import VaultCardStore

    src = VaultCardStore(settings.payment_purchase_db_path)
    if now < order.expires_at:
        return False
    # Losing a response to a provider call is never equivalent to no dispatch.
    if session_evidence is None:
        if not src.fence_undispatched_order(order.purchase_id, now=now):
            return False
        if journal_for(app).get(order.purchase_id) is None:
            from .vault_card_reservations import recover_unallocated

            return await recover_unallocated(app, settings, order, now=now)
    else:
        session = session_evidence["session"]
        intent = session_evidence.get("payment_intent")
        if (
            not order.session_id
            or session.get("id") != order.session_id
            or session.get("status") != "expired"
            or session.get("payment_status") != "unpaid"
        ):
            return False
        checked_session(order, session, expected_expiry=order.session_expires_at)
        pid = session.get("payment_intent")
        if isinstance(pid, dict):
            pid = pid.get("id")
        if pid is None:
            if intent is not None or order.payment_intent_id is not None:
                return False
        elif (
            not isinstance(intent, dict)
            or pid != intent.get("id")
            or order.payment_intent_id not in (None, pid)
            or intent.get("object") != "payment_intent"
            or intent.get("status") != "canceled"
            or intent.get("livemode") is not (order.mode == "live")
            or intent.get("metadata") != metadata(order)
            or type(intent.get("amount_received")) != int
            or intent["amount_received"] != 0
            or intent.get("amount") != order.amount_minor
            or intent.get("currency") != order.currency
        ):
            return False
    return await _return_inventory(app, settings, order, None, now=now, unpaid=True)


async def prepare_bank_return(app, settings, order, *, now, read_bank_evidence):
    """Fence the exact bank order immediately. Return only its unspent original reservations at canonical expiry."""
    from .vault_bank_policy import bank_delivery_started, require_bank_evidence, require_stored_settlement
    from .vault_card_events import CardInbox
    from .stripe_delivery_store import StripeDeliveryNotFound

    def verified():
        return require_bank_evidence(order, read_bank_evidence(), {"FAILED", "RETURNED"}, now=now)

    proof = verified()
    worker = work(app, order, recovery=True)
    journal = worker.submitter.funding_store.cards
    try:
        op = worker.store.get(order.purchase_id)
    except StripeDeliveryNotFound:
        op = None
    if op is not None:
        require_stored_settlement(proof["paymentIntentId"], op, CardInbox(settings.payment_purchase_db_path).settlement(order.purchase_id))
        check(not bank_delivery_started(op) and op.evidence.get("paymentIntentId") == proof["paymentIntentId"],
              "Bank order already entered delivery; reconcile its original spends")
    # The transaction shares the same write lock as the payment/fee journals. A previously signed stage must reconcile.
    journal.begin_bank_return(bound(order), proof)
    return await _return_inventory(app, settings, order, proof["paymentIntentId"], now=now, unpaid=False,
                                   verify_bank=verified)


async def _return_inventory(app, settings, order, payment_id, *, now, unpaid, verify_bank=None):
    from .vault_card_settlement import current_card_artifact, card_return_binding

    worker = work(app, order, recovery=True)
    journal = worker.submitter.funding_store.cards
    row = card(worker, order.purchase_id)
    check(
        row and row["binding"] == bound(order) and row["payment"] == payment_id,
        "Card refund binding changed",
    )
    if verify_bank:
        verified = verify_bank()
        if row["state"] == "BANK_RETURNED":
            import json
            return bool(row["outcome"] and json.loads(row["outcome"]).get("bankEvidence") == verified)
    if row["state"] == "ABANDONED":
        return unpaid
    if row["state"] in ("DELIVERED", "REFUNDED"):
        return False
    returning = "BANK_RETURNING" if verify_bank else ("UNPAID_RETURNING" if unpaid else "RETURNING")
    initial = "ALLOCATED" if unpaid else "PAID"
    check(
        row["state"] in (initial, returning, "RETURNED"), "Card recovery state differs"
    )
    primary = worker.provider.primary
    if order.network == "mainnet":
        from .mainnet_card_reservation import verify_order
        from .native_admin_identity import check_primary_network
        await check_primary_network(worker.provider, "mainnet")
        verify_order(worker, order, records(worker))
    peak = await release_peak(primary, order.network)
    if await canonical_time(primary, peak) < order.expires_at:
        return False
    stored = records(worker)
    items = timeout_items(stored, order.purchase_id)
    check(
        len(items) == len(row["binding"]["reserved_coin_ids"])
        and tuple(hx(i.release_spend.coin.name()) for i in items)
        == tuple(order.reserved_coin_ids)
        and tuple(hx(i.reservation_spend.coin.name()) for i in items) == tuple(order.original_coin_ids)
        and tuple(i.launcher for i in items) == tuple(order.deed_launcher_ids),
        "Protected return inventory differs",
    )
    # Check each actual parent spend even after a previous process recorded release.
    outcomes = [
        await inspect_item(primary, stored.get(order.purchase_id), item, peak)
        for item in items
    ]
    for item, status in zip(items, outcomes, strict=True):
        if status == "UNSPENT" and await primary.get_mempool_items_by_coin_name(
            hx(item.release_spend.coin.name())
        ):
            # It may be an in-flight delivery or an already-sent return. Wait for canonical evidence.
            return False
    check(
        await release_peak(primary, order.network) == peak,
        "Return chain observation changed",
    )
    if row["state"] == "RETURNED":
        return all(s == "CONFIRMED" for s in outcomes)
    if row["state"] == initial:
        journal.transition(order.purchase_id, payment_id, {initial}, returning)
    row = card(worker, order.purchase_id)
    artifact = current_card_artifact(settings, order)
    binding = card_return_binding(
        order, artifact, settings.runtime_environment + "-alpha"
    )

    def authorize():
        if verify_bank:
            check(verify_bank() == verified, "Bank return evidence changed")
        check(
            work(app, order, recovery=True) is worker
            and card(worker, order.purchase_id)["state"] == returning
            and current_card_artifact(settings, order) == artifact,
            "Return authority changed",
        )

    result = await advance_inventory_timeout(
        store=stored,
        node=primary,
        submitter=ReturnSubmitter(worker, row),
        purchase_id=order.purchase_id,
        network=order.network,
        release_binding=binding,
        authorize=authorize,
    )
    if result["state"] != "RELEASED" or not outcomes or any(status != "CONFIRMED" for status in outcomes):
        return False
    evidence = result["releaseEvidence"]
    check(
        [x["reservedCoinId"] for x in evidence["items"]]
        == list(order.reserved_coin_ids),
        "Return receipt changed",
    )
    if verify_bank:
        authorize()
    journal.transition(
        order.purchase_id,
        payment_id,
        {returning},
        "BANK_RETURNED" if verify_bank else ("ABANDONED" if unpaid else "RETURNED"),
        {"bankEvidence": verified, "inventory": evidence} if verify_bank else evidence,
    )
    return True


def mark_card_refunded(app, order, payment_id, refund_id):
    check(
        isinstance(refund_id, str) and refund_id.startswith("re_"),
        "Stripe refund required",
    )
    journal = journal_for(app)
    row = journal.get(order.purchase_id)
    check(row and row["binding"] == bound(order), "Card refund scope changed")
    journal.transition(
        order.purchase_id, payment_id, {"RETURNED"}, "REFUNDED", refund_id
    )
