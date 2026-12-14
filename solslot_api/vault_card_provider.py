"""Sols Lot's fixed Stripe API origin and server-built Checkout Session."""
import hashlib
import re
import time
from urllib.parse import urlencode,urlsplit

import httpx
from .vault_card_window import V3_RECOVERY_GRACE_SECONDS, card_intake_deadline
from .protocol_artifacts import _stripe_restricted_key

VERSION="2026-02-25.clover"

class EvidenceMismatch(ValueError):
    """Verified provider objects conflict with the retained order."""

def require(condition, message):
    if not condition:
        raise EvidenceMismatch(message)

def metadata(order):
    values = dict(rail="solslot_vault_card",purchase_id=order.purchase_id,protocol_purchase_id=order.purchase_id,
        batch_hash=order.batch_hash,purchase_artifact_hash=order.batch_hash,generation_id=order.generation_id,
        collection_id=order.collection_id,vault_launcher_id=order.vault_launcher_id,destination_puzzle_hash=order.destination_puzzle_hash,
        deed_launcher_ids=",".join(order.deed_launcher_ids),network=order.network)
    if len(values["deed_launcher_ids"]) > 500:
        # The existing batch hash commits to every ordered deed and its terms.
        if (order.network, order.mode) != ("mainnet", "live") or getattr(order, "bank_payment_configuration", None):
            raise ValueError("Invalid card checkout order")
        del values["deed_launcher_ids"]
        values["deed_count"] = str(len(order.deed_launcher_ids))
    if getattr(order, "payment_expires_at", None) is not None:
        values["payment_expires_at"] = str(order.payment_expires_at)
    if getattr(order, "bank_checkout_method", None):
        values["checkout_method"] = order.bank_checkout_method
        values["bank_configuration"] = order.bank_payment_configuration
    return values


def session_params(order,origin,now):
    u=urlsplit(origin)
    if (u.scheme!="https" or not u.hostname or u.username or u.password or origin!="https://"+u.netloc):
        raise ValueError("Invalid card checkout origin or order")
    from .vault_card_field import authorization as field
    page = "/checkout/eastmoreland-test-card" if getattr(order, "release_id", None) == field.RELEASE else "/checkout/card-return"
    if order.network == "mainnet":
        require(order.mode == "live" and getattr(order, "release_id", None) != field.RELEASE,
                "Mainnet receipt requires a live order")
        page = "/checkout/mainnet/receipt"
    ref=origin+page+"?"+urlencode(dict(vault=order.vault_launcher_id,collection=order.collection_id,purchase=order.purchase_id))
    if getattr(order, 'payment_expires_at', None) is not None and now >= card_intake_deadline(order.expires_at, order.payment_expires_at):
        raise ValueError("Card intake is closed")
    expiry=min(now+86400,getattr(order,'payment_expires_at',None) or order.expires_at-120)
    if order.bank_payment_configuration:
        from .vault_bank_policy import BANK_COVERAGE_SECONDS
        expiry=min(expiry, order.expires_at-BANK_COVERAGE_SECONDS)
    if expiry<now+1830:raise ValueError("Insufficient time for this original Checkout Session")
    body=dict(mode="payment",ui_mode="hosted",success_url=ref,cancel_url=ref,client_reference_id=order.purchase_id,expires_at=str(expiry))
    if order.bank_payment_configuration:
        if getattr(order, "bank_checkout_method", None):
            body["payment_method_types[0]"] = order.bank_checkout_method
        else:
            body["payment_method_configuration"] = order.bank_payment_configuration
        # Checkout verifies the account and obtains the customer's debit mandate.
        # Instant verification keeps the bank authorization within this hosted session.
        body["payment_method_options[us_bank_account][verification_method]"] = "instant"
    else:
        body["payment_method_types[0]"]="card"
    for i,deed in enumerate(order.batch["artifacts"]):
        base=f"line_items[{i}]"
        body[base+"[price_data][currency]"]=order.currency
        body[base+"[price_data][product_data][name]"]="SmartDeed "+deed["deedLauncherId"][2:10]
        body[base+"[price_data][unit_amount]"]=str(int(deed["railAmount"]))
        body[base+"[quantity]"]="1"
    for key,value in metadata(order).items():
        body["metadata["+key+"]"]=value
        body["payment_intent_data[metadata]["+key+"]"]=value
    return body


def checked_session(order,session,*,expected_expiry):
    sid=session.get("id")
    bank = order.bank_payment_configuration
    if bank:
        from .vault_bank_policy import bank_configuration_matches
        if not bank_configuration_matches(order, session):
            raise ValueError("Stripe returned a different bank payment configuration")
    if getattr(order,"payment_expires_at",None) is not None and expected_expiry != order.payment_expires_at:
        raise ValueError("Stripe Session expiry differs from the saved card deadline")
    if (not isinstance(sid,str) or not re.fullmatch("cs_"+order.mode+"_[A-Za-z0-9]+",sid)
        or session.get("object")!="checkout.session" or session.get("mode")!="payment"
        or session.get("livemode") is not (order.mode=="live") or session.get("currency")!=order.currency
        or type(session.get("amount_total")) is not int or session["amount_total"]!=order.amount_minor
        or session.get("client_reference_id")!=order.purchase_id or session.get("metadata")!=metadata(order)
        or session.get("expires_at")!=expected_expiry or session.get("status") not in ("open","complete","expired")
        or order.session_id not in (None,sid) or session.get("payment_method_types")!=(["us_bank_account"] if bank else ["card"])):
        raise ValueError("Stripe returned a different card order")
    pi=session.get("payment_intent")
    if pi is not None and (not isinstance(pi,str) or not re.fullmatch("pi_[A-Za-z0-9]+",pi) or order.payment_intent_id not in (None,pi)):
        raise ValueError("Stripe returned a different PaymentIntent")
    if session["status"]=="open":
        url=session.get("url") or ""
        link=urlsplit(url)
        hosted_path=(link.path=="/c/pay/"+sid or (link.path=="/g/pay/"+sid and "?" not in url.split("#",1)[0]))
        if (link.scheme!="https" or link.netloc!="checkout.stripe.com" or not hosted_path
            or session.get("payment_status")!="unpaid"):
            raise ValueError("Stripe Checkout URL is unavailable")
    return session


class VaultCardProvider:
    def __init__(self,settings,*,transport=None):
        if settings.stripe_api_url!="https://api.stripe.com":raise ValueError("Unrecognized Stripe API origin")
        self.settings,self.transport=settings,transport

    def _credential(self):
        return _stripe_restricted_key(self.settings)

    async def _api(self,method,path,*,params=None,data=None,key=None):
        headers={"Authorization":"Bearer "+self._credential(),"Stripe-Version":VERSION}
        if key:headers["Idempotency-Key"]=key
        async with httpx.AsyncClient(base_url="https://api.stripe.com",timeout=12,follow_redirects=False,trust_env=False,transport=self.transport) as client:
            reply=await client.request(method,path,params=params,data=data,headers=headers)
        if reply.status_code not in (200,201):raise ValueError("Stripe could not confirm the original request")
        doc=reply.json()
        if not isinstance(doc,dict):raise ValueError("Stripe returned an invalid observation")
        return doc

    async def account(self):
        account=await self._api("GET","/v1/account")
        if account.get("object")!="account" or account.get("id")!=self.settings.stripe_account_id:raise ValueError("Stripe business differs")
        return account

    async def _resource(self,kind,identifier,pattern,params=None):
        if not isinstance(identifier,str) or not re.fullmatch(pattern,identifier):raise ValueError("Invalid Stripe reference")
        doc=await self._api("GET","/v1/"+kind+"/"+identifier,params=params)
        if doc.get("id")!=identifier or doc.get("livemode") is not (self.settings.stripe_mode=="live"):raise ValueError("Stripe resource differs")
        return doc

    async def retrieve_session(self,session_id):
        return await self._resource("checkout/sessions",session_id,"cs_(?:test|live)_[A-Za-z0-9]+")
    async def retrieve_payment_intent(self,payment_intent_id):
        return await self._resource("payment_intents",payment_intent_id,"pi_[A-Za-z0-9]+",{"expand[]":"latest_charge"})
    async def retrieve_event(self,event_id):
        return await self._resource("events",event_id,"evt_[A-Za-z0-9]+")
    async def retrieve_dispute(self,dispute_id):
        return await self._resource("disputes",dispute_id,"dp_[A-Za-z0-9]+")
    async def check_bank_configuration(self,order):
        config = await self._resource("payment_method_configurations", order.bank_payment_configuration, "pmc_[A-Za-z0-9]+")
        enabled = {name for name, value in config.items() if isinstance(value, dict) and value.get("available") is True}
        if getattr(order, "bank_checkout_method", None):
            usable = config.get("is_default") is True and "us_bank_account" in enabled
        else:
            usable = enabled == {"us_bank_account"}
        if config.get("object") != "payment_method_configuration" or config.get("active") is not True or not usable:
            raise ValueError("Original bank payment configuration is unavailable")
    async def retrieve_refund(self,refund_id):
        if not isinstance(refund_id,str) or not re.fullmatch("re_[A-Za-z0-9]+",refund_id):raise ValueError("Invalid Stripe refund")
        # Refund objects do not universally expose livemode. Verify their owned PaymentIntent separately.
        doc=await self._api("GET","/v1/refunds/"+refund_id)
        if doc.get("id")!=refund_id or doc.get("object")!="refund":raise ValueError("Stripe refund differs")
        return doc

    def _key(self,order,purpose):
        return "solslot-vault-card-"+purpose+"-"+hashlib.sha256("|".join([order.account_id,order.mode,order.network,order.purchase_id]).encode()).hexdigest()
    async def create_session(self,order,params):
        if self.settings.stripe_account_id!=order.account_id or self.settings.stripe_mode!=order.mode:raise ValueError("Stripe account or mode changed")
        account=await self.account()
        if account.get("charges_enabled") is not True:raise ValueError("This Stripe account cannot receive card payments")
        if order.bank_payment_configuration:
            await self.check_bank_configuration(order)
        end = getattr(order, "payment_expires_at", None)
        if end is not None and (time.time() >= card_intake_deadline(order.expires_at, end) or params.get("expires_at") != str(end)):
            raise ValueError("Original card Session cannot be created after intake closes")
        from .vault_card_field import authorization as field
        if getattr(order, 'release_id', None) == field.RELEASE:
            deadline = field.buyer_deadline(self.settings, order.purchase_id)
            if deadline is None or not field.INTAKE_FROM <= time.time() < deadline:
                raise ValueError("The original buyer window is closed")
        return await self._api("POST","/v1/checkout/sessions",data=params,key=self._key(order,"checkout"))
    async def refund_payment(self,order,payment_intent_id,*,bank_charge_id=None):
        if order.payment_intent_id!=payment_intent_id or self.settings.stripe_account_id!=order.account_id or self.settings.stripe_mode!=order.mode:
            raise ValueError("Refund does not match its original payment")
        await self.account()
        pi=await self.retrieve_payment_intent(payment_intent_id)
        if (pi.get("status")!="succeeded" or pi.get("amount")!=order.amount_minor or pi.get("amount_received")!=order.amount_minor
            or pi.get("currency")!=order.currency or pi.get("metadata")!=metadata(order)):raise ValueError("Original payment does not match the refund")
        if order.bank_payment_configuration:
            from .vault_bank_payment import checked_charge
            session = await self.retrieve_session(order.session_id)
            charge = checked_charge(order,pi,session)
            require(bank_charge_id and charge and charge.get("id") == bank_charge_id
                    and session.get("payment_status") == "paid" and charge.get("status") == "succeeded"
                    and charge.get("paid") is True and charge.get("disputed") is False
                    and charge.get("refunded") is False and type(charge.get("amount_refunded")) is int
                    and charge["amount_refunded"] == 0, "Bank charge needs review before refund")
        data={"payment_intent":payment_intent_id,"amount":str(order.amount_minor),
              "metadata[rail]":"solslot_vault_card","metadata[purchase_id]":order.purchase_id}
        return await self._api("POST","/v1/refunds",data=data,key=self._key(order,"refund"))

    async def find_dispatched_session(self, order, dispatch, *, now):
        """Look up the original provider receipt after admission closes without creating a session."""
        if (self.settings.stripe_account_id, self.settings.stripe_mode) != (order.account_id, order.mode):
            raise ValueError('Stripe account or mode changed')
        expiry = dispatch['session_expires_at']
        payment_end = getattr(order, 'payment_expires_at', None)
        lookup_end = min(expiry, order.expires_at - 120)
        if payment_end is not None:
            if expiry != payment_end:
                raise EvidenceMismatch('Saved card dispatch and payment cutoff disagree')
            lookup_end = order.expires_at + V3_RECOVERY_GRACE_SECONDS
        if not dispatch['first_dispatch'] <= now < lookup_end:
            return None
        await self.account()
        params = {'created[gte]': dispatch['first_dispatch'] - 300, 'created[lte]': min(now, expiry), 'limit': 100}
        found = None
        for _ in range(10):
            page = await self._api('GET', '/v1/checkout/sessions', params=params)
            if page.get('object') != 'list' or not isinstance(page.get('data'), list):
                raise ValueError('Invalid original Checkout Session search')
            for item in page['data']:
                if item.get('client_reference_id') == order.purchase_id:
                    candidate = checked_session(order, item, expected_expiry=expiry)
                    if found is not None:
                        raise EvidenceMismatch('More than one Checkout Session matches the original order')
                    found = candidate
            if page.get('has_more') is False:
                if found is None:
                    return None
                return checked_session(order, await self.retrieve_session(found['id']), expected_expiry=expiry)
            if not page['data'] or not isinstance(page['data'][-1].get('id'), str):
                break
            params['starting_after'] = page['data'][-1]['id']
        raise ValueError('Original Checkout Session lookup is incomplete')

    async def recover_session(self,order,store,*,now):
        dispatch=store.dispatch(order.purchase_id)
        if not dispatch or not dispatch['first_dispatch']<=now<dispatch['first_dispatch']+23*3600:
            raise ValueError("Previous dispatch requires manual reconciliation")
        from .vault_card_field import authorization as field
        deadline = card_intake_deadline(order.expires_at, getattr(order, "payment_expires_at", None))
        if getattr(order, 'release_id', None) == field.RELEASE:
            deadline = min(deadline, field.buyer_deadline(self.settings, order.purchase_id) or 0)
        if getattr(order,"payment_expires_at",None) is not None and not order.session_id and now >= deadline:
            original = await self.find_dispatched_session(order, dispatch, now=now)
            if original is None:
                raise ValueError("Original card Session requires read-only reconciliation")
            return store.bind_session(order.purchase_id, original['id'], original.get('payment_intent'))
        if order.session_id:
            await self.account()
            session=await self.retrieve_session(order.session_id)
        else:
            # A replay after the original parameter expiry cannot create a fresh valid Session.
            session=await self.create_session(order,dispatch['params'])
        checked_session(order,session,expected_expiry=dispatch['session_expires_at'])
        return store.bind_session(order.purchase_id,session['id'],session.get('payment_intent'))
