"""Bank-only custody gates for the native original two-deed release."""
import json
import re
from collections.abc import Mapping

from solslot_puzzles.payment_artifacts_v3 import STRIPE_RECEIPT_TTL_SECONDS
from .inventory_extension_claims import ACH_REVIEW_SECONDS

CHECKOUT_WINDOW_SECONDS = 24 * 60 * 60
BANK_COVERAGE_SECONDS = ACH_REVIEW_SECONDS + STRIPE_RECEIPT_TTL_SECONDS
# The new bank lease keeps the original order observable for one day beyond native expiry.
# Longer outages remain durable recovery cases and cannot authorize another charge.
BANK_RECOVERY_SECONDS = 24 * 60 * 60


def bank_configuration_matches(order, session):
    """Manual Checkout sessions may omit Stripe's dynamic configuration details."""
    details = session.get("payment_method_configuration_details")
    if getattr(order, "bank_checkout_method", None) == "us_bank_account" and details is None:
        return True
    return isinstance(details, Mapping) and details.get("id") == order.bank_payment_configuration


def bank_window(scope, order, *, now, session_expires_at):
    configuration = getattr(order, "bank_payment_configuration", None)
    return bool(
        scope.schemaVersion in ("solslot.vault-bank-release.v1", "solslot.vault-bank-release.v2") and configuration
        and getattr(scope, "bank_checkout_method", None) == getattr(order, "bank_checkout_method", None)
        and scope.bankPaymentConfiguration == configuration and order.network == scope.network == "testnet11"
        and order.mode == scope.mode == "test" and order.account_id == scope.accountId
        and order.generation_id == scope.generationId and order.generation_anchor_hash == scope.generationAnchorHash
        and order.vault_launcher_id == scope.vaultLauncherId and order.collection_id == scope.collectionId
        and tuple(order.original_coin_ids) == scope.originalCoinIds and tuple(order.deed_launcher_ids) == scope.deedLauncherIds
        and type(now) is int and type(session_expires_at) is int
        and scope.validFrom <= now < session_expires_at <= now + CHECKOUT_WINDOW_SECONDS
        and session_expires_at + BANK_COVERAGE_SECONDS <= order.expires_at == scope.expiresAt
    )


def require_bank_evidence(order, event, statuses, *, now):
    """Consume the coordinator's authenticated bank journal, never a client state or Link label."""
    expected = {"purchaseId": order.purchase_id, "generationId": order.generation_id, "sessionId": order.session_id,
                "paymentIntentId": order.payment_intent_id, "accountId": order.account_id, "mode": order.mode,
                "paymentMethod": "us_bank_account"}
    if (not getattr(order, "bank_payment_configuration", None) or not isinstance(event, Mapping)
            or not all(expected.values()) or any(event.get(k) != v for k, v in expected.items())
            or event.get("status") not in statuses or type(event.get("updatedAt")) is not int
            or not 0 < event["updatedAt"] <= now
            or not re.fullmatch(r"ch_[A-Za-z0-9]{1,200}", str(event.get("chargeId") or ""))):
        raise ValueError("Authenticated bank evidence differs from this order or permitted state")
    # An updated timestamp or a secondary confirmation of the same failure must not strand a return.
    return {**expected, "chargeId": event["chargeId"]}


def bank_delivery_started(operation):
    from .stripe_delivery_store import PAYMENT_VERIFIED
    return operation.state != PAYMENT_VERIFIED or any((
        operation.receipt_funding_bundle_id, operation.receipt_funding_bundle, operation.receipt_funding_exact_bundle,
        operation.receipt_funding_input_coin_id, operation.receipt_coin_id, operation.delivery_bundle_id,
        operation.delivery_bundle, operation.delivery_exact_bundle, operation.confirmation_height,
    ))


def confirmed_bank_charge(intent, event, charge, evidence):
    """Bind both independent provider reads to the same successful unreversed USD bank charge."""
    event_object = (event.get("data") or {}).get("object") if isinstance(event.get("data"), Mapping) else None
    if not all(isinstance(x, Mapping) for x in (intent, event_object, charge)):
        return False
    charge_id = charge.get("id")
    latest = event_object.get("latest_charge")
    if isinstance(latest, Mapping):
        latest = latest.get("id")
    details = charge.get("payment_method_details")
    return (isinstance(charge_id, str) and re.fullmatch(r"ch_[A-Za-z0-9]+",charge_id) is not None
            and latest == charge_id and charge.get("payment_intent") == evidence.payment_intent_id
            and charge.get("status") == "succeeded" and charge.get("paid") is True
            and charge.get("currency") == "usd" and charge.get("amount") == evidence.amount_minor
            and charge.get("livemode") is evidence.livemode and charge.get("refunded") is False
            and charge.get("disputed") is False and type(charge.get("amount_refunded")) is int
            and charge["amount_refunded"] == 0 and isinstance(details, Mapping)
            and details.get("type") == "us_bank_account")


def bank_session_matches(order, sessions, intent_id, metadata):
    if (not isinstance(sessions, Mapping) or sessions.get("has_more") is not False
            or not isinstance(sessions.get("data"), list) or len(sessions["data"]) != 1):
        return False
    session = sessions["data"][0]
    if not isinstance(session, Mapping):
        return False
    return (session.get("object") == "checkout.session" and isinstance(session.get("id"), str)
            and session["id"].startswith("cs_") and getattr(order, "session_id", None) in (None, session["id"])
            and session.get("payment_intent") == intent_id and session.get("client_reference_id") == order.purchase_id
            and session.get("mode") == "payment" and session.get("status") == "complete"
            and session.get("payment_status") == "paid" and session.get("currency") == order.currency
            and session.get("amount_total") == order.amount_minor and session.get("livemode") is (order.mode == "live")
            and session.get("metadata") == metadata and session.get("payment_method_types") == ["us_bank_account"]
            and bank_configuration_matches(order, session))


def require_stored_settlement(payment, operation, saved):
    from solslot_puzzles.payment_artifacts_v3 import stripe_settlement_evidence_from_json
    if not isinstance(saved, Mapping) or saved.get("refunded"):
        raise ValueError("The original unrefunded bank settlement receipt is unavailable")
    original = stripe_settlement_evidence_from_json(json.loads(saved["evidence"]))
    candidate = stripe_settlement_evidence_from_json(operation.evidence)
    if (original.evidence_hash != candidate.evidence_hash or original.event_id != saved["event_id"]
            or original.payment_intent_id != saved["payment_id"] or saved["payment_id"] != payment):
        raise ValueError("Bank operation differs from original settled event and charge")
