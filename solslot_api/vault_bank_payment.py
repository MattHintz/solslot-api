"""Reconcile a hosted bank debit against one vault's immutable SmartDeed order."""
import re
from contextlib import closing

from .stripe_delivery_store import StripeDeliveryNotFound, get_stripe_delivery_store
from .vault_bank_policy import bank_delivery_started
from .vault_card_provider import EvidenceMismatch, checked_session, metadata, require
from .vault_card_recovery import matching_object


def checked_charge(order, intent, session):
    """Validate provider references and amounts independently of delivery or payment status."""
    try:
        checked_session(order, session, expected_expiry=order.session_expires_at)
    except (ValueError, TypeError) as exc:
        raise EvidenceMismatch("Bank checkout differs from its original order") from exc
    pid = session.get("payment_intent")
    require(order.bank_payment_configuration and session.get("id") == order.session_id
            and intent.get("object") == "payment_intent" and intent.get("id") == pid
            and intent.get("livemode") is (order.mode == "live")
            and intent.get("metadata") == metadata(order) and intent.get("currency") == order.currency
            and type(intent.get("amount")) is int and intent["amount"] == order.amount_minor,
            "Bank intent differs from the vault order")
    charge = intent.get("latest_charge")
    if charge is None:
        return None  # A payer may still be selecting or verifying the bank.
    require(isinstance(charge, dict) and charge.get("object") == "charge"
            and re.fullmatch(r"ch_[A-Za-z0-9]+", charge.get("id") or "")
            and charge.get("livemode") is (order.mode == "live") and charge.get("payment_intent") == pid
            and charge.get("currency") == order.currency and type(charge.get("amount")) is int
            and charge["amount"] == order.amount_minor
            and (charge.get("payment_method_details") or {}).get("type") == "us_bank_account",
            "Bank charge differs from the vault order")
    return charge


def verify_notice(notice, session, pid, charge):
    if notice is None:
        return
    kind, obj = notice["type"], notice["data"]["object"]
    if kind.startswith("checkout.session."):
        require(obj.get("id") == session["id"] and obj.get("payment_intent") == pid, "Bank session notice differs")
    elif kind.startswith("payment_intent."):
        require(obj.get("id") == pid, "Bank intent notice differs")
    elif kind.startswith("charge."):
        charge_id = obj.get("charge") if kind.startswith("charge.dispute.") else obj.get("id")
        require(charge and charge_id == charge["id"] and obj.get("payment_intent") == pid,
                "Bank charge notice differs")


async def verified_return(provider, order, charge, notice):
    if notice and notice["type"].startswith("charge.dispute."):
        dispute = await provider.retrieve_dispute(notice["data"]["object"]["id"])
    else:
        dispute = await matching_object(provider, "disputes", {"charge":charge["id"]},
                                        lambda d: d.get("charge") == charge["id"])
    require(isinstance(dispute, dict) and dispute.get("object") == "dispute"
            and dispute.get("livemode") is (order.mode == "live")
            and dispute.get("charge") == charge["id"] and dispute.get("payment_intent") == charge["payment_intent"]
            and dispute.get("currency") == order.currency and type(dispute.get("amount")) is int
            and dispute["amount"] == order.amount_minor, "Bank dispute needs reconciliation")
    # A question from the bank or a reversal in the merchant's favor is a review case.
    # A lost dispute, or an actual net debit of the purchase amount, proves returned funds.
    movements = dispute.get("balance_transactions") or []
    amounts = [item["amount"] for item in movements if isinstance(item, dict)
               and item.get("currency") == order.currency and type(item.get("amount")) is int]
    require(dispute.get("status") == "lost" or (dispute.get("status") in {"needs_response", "under_review"}
            and sum(amounts) <= -order.amount_minor), "Bank dispute is under review")


async def queue_paid_notice(provider, inbox, order, intent, now):
    from .vault_card_events import PAID
    if inbox.settlement(order.purchase_id):
        return
    created = intent.get("created")
    require(type(created) is int and 0 < created <= now + 300, "Bank payment timestamp differs")
    found = await matching_object(provider, "events", {"type":PAID, "created[gte]":created, "created[lte]":now},
        lambda e: e.get("type") == PAID and e.get("livemode") is (order.mode == "live")
        and e.get("account", order.account_id) == order.account_id
        and (e.get("data", {}).get("object") or {}).get("id") == intent["id"])
    if found:
        require(re.fullmatch(r"evt_[A-Za-z0-9]+", found.get("id") or ""), "Invalid payment event identity")
        inbox.receive((found["id"], PAID, intent["id"], order.purchase_id, intent["id"]))


async def reconcile_bank(app, settings, inbox, orders, provider, order, now, *, notice=None):
    from .vault_stripe_protection import prepare_bank_return
    require(order.generation_id == settings.deployment_generation_id and
            (order.account_id, order.mode, order.network) == (settings.stripe_account_id, settings.stripe_mode, settings.network),
            "Bank order environment changed")
    require((await provider.account()).get("id") == order.account_id, "Bank account configuration changed")
    session = await provider.retrieve_session(order.session_id)
    try:
        checked_session(order, session, expected_expiry=order.session_expires_at)
    except (TypeError, ValueError) as exc:
        raise EvidenceMismatch("Bank order session changed") from exc
    require(session["id"] == order.session_id, "Bank session identity changed")
    pid = session.get("payment_intent")
    if not pid:
        return "PENDING"
    intent = await provider.retrieve_payment_intent(pid)
    charge = checked_charge(order, intent, session)
    verify_notice(notice, session, pid, charge)
    order = orders.bind_payment_intent(order.purchase_id, order.session_id, pid)
    if charge is None:
        return "PENDING"
    original = inbox.bank_evidence(order)
    if charge.get("disputed") is True:
        await verified_return(provider, order, charge, notice)
        inbox.bank_observation(order, charge["id"], "RETURNED", now)
    elif notice and notice["type"].startswith("charge.dispute."):
        raise EvidenceMismatch("Bank dispute resolution needs review")
    elif session["status"] in {"complete", "expired"} and charge.get("status") == "failed" and (
            intent.get("status") in {"requires_payment_method", "canceled"} and intent.get("amount_received") == 0):
        require(session.get("payment_status") == "unpaid", "Failed charge conflicts with a paid session")
        inbox.bank_observation(order, charge["id"], "FAILED", now)
    elif original and original["status"] in {"FAILED", "RETURNED"}:
        require(intent.get("status") != "succeeded", "A closed bank order changed after its release decision")
    elif session["status"] == "complete" and intent.get("status") == "succeeded":
        if session.get("payment_status") == "paid":
            await queue_paid_notice(provider, inbox, order, intent, now)
            if inbox.settlement(order.purchase_id):
                from .vault_card_events import card_status
                if card_status(app, settings, order) in {"DELIVERED", "REFUNDED"}:
                    return "DONE"
        return "PENDING"  # Only the original payment_intent.succeeded evidence authorizes delivery.
    elif session["status"] == "complete" and session.get("payment_status") == "unpaid" and (
            intent.get("status") == "processing" and charge.get("status") == "pending" and intent.get("amount_received") == 0):
        inbox.bank_observation(order, charge["id"], "PENDING", now)
        return "PENDING"
    else:
        return "PENDING"

    # Any delivery already prepared or submitted needs reconciliation against its original execution.
    try:
        operation = get_stripe_delivery_store(settings.stripe_delivery_db_path).get(order.purchase_id)
    except StripeDeliveryNotFound:
        pass
    else:
        if bank_delivery_started(operation):
            return "REVIEW"
    recovered = await prepare_bank_return(app, settings, order, now=now,
                                          read_bank_evidence=lambda: inbox.bank_evidence(order))
    if recovered:
        from .vault_card_recovery import save_bank_outcome
        save_bank_outcome(inbox, order.purchase_id, 'BANK_RETURNED')
    return "DONE" if recovered else "PENDING"


def due_order(inbox, now):
    # Reconcile even when the customer never returns and the original webhook was lost.
    with closing(inbox.connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("""SELECT o.purchase_id, b.status
            FROM vault_card_orders o
            LEFT JOIN vault_bank_payments b USING (purchase_id)
            LEFT JOIN vault_bank_reconciliation r USING (purchase_id)
            LEFT JOIN vault_card_expiry x USING (purchase_id)
            WHERE json_extract(o.document, '$.bank_payment_configuration') IS NOT NULL
              AND o.session_id IS NOT NULL AND coalesce(r.next_at, 0)<=?
              AND (b.status='SETTLED' OR x.state IS NULL OR x.state='PENDING'
                   OR (x.state='DONE' AND b.status IN ('FAILED','RETURNED')))
            ORDER BY coalesce(r.next_at, 0),o.rowid LIMIT 1""", (now,)).fetchone()
        if row:
            delay = 86400 if row["status"] == "SETTLED" else 90
            db.execute("""INSERT INTO vault_bank_reconciliation VALUES(?,?)
                          ON CONFLICT(purchase_id) DO UPDATE SET next_at=excluded.next_at""", (row["purchase_id"], now+delay))
            return row["purchase_id"]
