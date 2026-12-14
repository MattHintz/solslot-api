"""Independent Stripe read for an already reserved mainnet card order.

Host-selected production pins and the local order journal are trusted inputs.
This reader neither signs nor admits orders and does not configure the staging validator.
"""
import asyncio
from dataclasses import dataclass, replace
import re
from pathlib import Path
from typing import ClassVar

from .vault_card_events import payment_evidence
from .vault_card_provider import VaultCardProvider, checked_session, metadata, require
from .vault_card_store import VaultCardRecord


def _pinned_hash(value):
    return isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]{64}", value) and int(value, 16)


@dataclass(frozen=True)
class MainnetCardReaderProfile:
    stripe_account_id: str
    generation_id: str
    generation_anchor_hash: str
    stripe_restricted_key_file: Path
    network: ClassVar[str] = "mainnet"
    stripe_mode: ClassVar[str] = "live"
    stripe_api_url: ClassVar[str] = "https://api.stripe.com"

    def __post_init__(self):
        require(isinstance(self.stripe_account_id, str)
                and re.fullmatch(r"acct_[A-Za-z0-9]+", self.stripe_account_id)
                and _pinned_hash(self.generation_id) and _pinned_hash(self.generation_anchor_hash)
                and Path(self.stripe_restricted_key_file).is_absolute(),
                "Mainnet Stripe reader requires an account, generation, anchor and private credential path")


class _ReadOnlyProvider(VaultCardProvider):
    def __init__(self, settings, *, transport=None):
        super().__init__(settings, transport=transport)
        # Keep the same credential for the account check and all of this observation's reads.
        # A rotation takes effect on the next observation.
        self._observation_key = super()._credential()

    def _credential(self):
        return self._observation_key

    async def _api(self, method, path, *, params=None, data=None, key=None):
        by_intent = (path == "/v1/checkout/sessions" and isinstance(params, dict)
                     and set(params) == {"payment_intent","limit"} and params["limit"] == 2
                     and re.fullmatch(r"pi_[A-Za-z0-9]+",params["payment_intent"]))
        require(method == "GET" and data is None and key is None
                and (by_intent or re.fullmatch(r"/v1/(?:account|events/evt_[A-Za-z0-9]+|payment_intents/pi_[A-Za-z0-9]+"
                                 r"|checkout/sessions/cs_live_[A-Za-z0-9]+|charges/ch_[A-Za-z0-9]+)", path)),
                "Unsupported Stripe reader operation")
        return await super()._api(method, path, params=params)


async def read_mainnet_paid_card(profile: MainnetCardReaderProfile, order: VaultCardRecord, event_id: str,
                                *, now: int, transport=None):
    """Fetch fresh provider evidence. Reservation state and signature journaling belong to the signer."""
    proof, _ = await _read_paid(profile, order, event_id, now=now, transport=transport)
    return proof


async def read_validator_records(profile, order, evidence, *, now, transport=None):
    """Each isolated signer discovers the session from Stripe, independently of checkout."""
    from solslot_puzzles.payment_artifacts_v3 import stripe_settlement_evidence_to_json
    require((order.network, order.mode, order.account_id, order.generation_id, order.generation_anchor_hash)
            == ("mainnet","live",profile.stripe_account_id,profile.generation_id,profile.generation_anchor_hash)
            and order.payment_intent_id in (None,evidence.payment_intent_id)
            and evidence.livemode and evidence.stripe_account_id == profile.stripe_account_id,
            "Validator payment environment differs")
    provider=_ReadOnlyProvider(profile,transport=transport)
    await provider.account()
    result=await provider._api("GET","/v1/checkout/sessions",params={"payment_intent":evidence.payment_intent_id,"limit":2})
    sessions=result.get("data")
    require(result.get("object") == "list" and result.get("has_more") is False and isinstance(sessions,list)
            and len(sessions)==1 and isinstance(sessions[0],dict), "A single original Stripe session is required")
    sid=sessions[0].get("id")
    expiry=sessions[0].get("expires_at")
    require(order.session_id in (None,sid) and order.session_expires_at in (None,expiry),
            "Validator's original Stripe session differs")
    original=replace(order,session_id=sid,session_expires_at=expiry,payment_intent_id=evidence.payment_intent_id)
    proof, records=await _read_paid(profile,original,evidence.event_id,now=now,transport=transport,provider=provider)
    require(stripe_settlement_evidence_to_json(proof)==stripe_settlement_evidence_to_json(evidence),
            "Validator's independent payment evidence differs")
    return records


async def _read_paid(profile,order,event_id,*,now,transport=None,provider=None):
    order.check()
    require((order.network, order.mode, order.account_id, order.generation_id, order.generation_anchor_hash)
            == (profile.network, profile.stripe_mode, profile.stripe_account_id, profile.generation_id,
                profile.generation_anchor_hash)
            and (order.network, order.mode) == ("mainnet", "live")
            and not order.bank_payment_configuration and not order.bank_checkout_method
            and isinstance(order.session_id, str) and re.fullmatch(r"cs_live_[A-Za-z0-9]+", order.session_id)
            and isinstance(order.payment_intent_id, str) and re.fullmatch(r"pi_[A-Za-z0-9]+", order.payment_intent_id)
            and type(order.session_expires_at) is int and 0 < order.session_expires_at <= order.expires_at
            and isinstance(event_id, str) and re.fullmatch(r"evt_[A-Za-z0-9]+", event_id)
            and type(now) is int and now > 0, "Mainnet reader does not match the original card order")
    if provider is None:
        provider = _ReadOnlyProvider(profile, transport=transport)
        # A direct account webhook can omit event.account. Verify the owner.
        await provider.account()
    intent, session, event = await asyncio.gather(
        provider.retrieve_payment_intent(order.payment_intent_id), provider.retrieve_session(order.session_id),
        provider.retrieve_event(event_id))
    require(intent.get("object") == "payment_intent" and event.get("object") == "event"
            and intent.get("metadata") == metadata(order), "Stripe PaymentIntent differs from original card order")
    checked_session(order, session, expected_expiry=order.session_expires_at)
    charge = intent.get("latest_charge")
    if isinstance(charge, str):
        charge = await provider._resource("charges", charge, r"ch_[A-Za-z0-9]+")
        intent = dict(intent, latest_charge=charge)
    require(isinstance(charge, dict) and charge.get("object") == "charge"
            and isinstance(charge.get("id"), str) and re.fullmatch(r"ch_[A-Za-z0-9]+", charge["id"])
            and charge.get("status") == "succeeded" and type(charge.get("amount")) is int
            and charge["amount"] == order.amount_minor, "Card charge differs from original card order")
    event_object = (event.get("data") or {}).get("object")
    require(isinstance(event_object, dict) and event_object.get("object") == "payment_intent"
            and event_object.get("livemode") is True and event_object.get("latest_charge") == charge["id"]
            and type(event.get("created")) is int and event["created"] < order.session_expires_at,
            "Original card payment event does not match its charge or payment deadline")
    return payment_evidence(order, intent, session, event, now), (intent,event,charge,{"data":[session],"has_more":False})
