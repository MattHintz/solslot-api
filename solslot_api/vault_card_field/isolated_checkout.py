"""One authenticated field checkout on isolated order journals."""
from dataclasses import dataclass
from pathlib import Path
import time

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from solslot_api import credential_auth as auth
from solslot_api.vault_card_checkout import CardClick


@dataclass(frozen=True)
class CardRoute:
    release: str
    purchase: str
    batch: str
    vault: str
    vault_coin: str
    collection: str
    generation: str
    owner: str
    origin: str
    intake_end: int


def check_isolation(card_databases, bank_databases, card_coins, bank_reserved, *, fee_puzzle, minimum_amount):
    """Each participant passes actual opened database paths and native primary coin records."""
    if set(card_databases) != set(bank_databases) or set(card_databases) != {
            "purchases", "delivery", "funding", "signer0", "signer1", "sender"}:
        raise ValueError("Incomplete journal inventory")
    def identity(path):
        stat = Path(path).stat()
        return stat.st_dev, stat.st_ino
    for signer in ("signer0", "signer1"):
        if identity(card_databases[signer]) != identity(bank_databases[signer]):
            raise ValueError("Preserve the validator's original one-time signing ledger")
    writes = ("purchases","delivery","funding","sender")
    files = [identity(paths[name]) for paths in (card_databases,bank_databases) for name in writes]
    files.extend(identity(bank_databases[name]) for name in ("signer0","signer1"))
    if len(set(files)) != len(files):
        raise ValueError("Writable databases must be separate, including hard links")
    if len(card_coins) != 6 or len({c.name() for c in card_coins}) != 6:
        raise ValueError("Six separate exact card funding inputs required")
    if any(c.puzzle_hash != fee_puzzle or c.amount <= minimum_amount + 2 for c in card_coins):
        raise ValueError("Exact company puzzle and fee budget required")
    if any(c.name() in bank_reserved or c.parent_coin_info in bank_reserved for c in card_coins):
        raise ValueError("A funding input overlaps the original bank authority")


def create_facade(route, settings, *, original_session_transport, card_transport, opening, clock=time.time, intake=None):
    """Static single-purchase entry. Only the original session service receives a website cookie.

    The two transports are fixed at startup. Test injects ASGI transports. Deployed versions
    would require independently authenticated local Unix sockets and owner-controlled paths.
    The card process has a fresh private session key distinct from the site's session key.
    """
    if (settings.network != "testnet11" or settings.stripe_mode != "test" or settings.deployment_generation_id != route.generation
            or len(settings.vault_session_jwt_secret) < 32):
        raise ValueError("Card process belongs to a different network or deployment")
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    external = f"/customer/field-card/{route.release}/{route.vault}/card/{route.collection}"
    canonical = f"/customer/purchases/{route.vault}/card/{route.collection}"
    callback = f"/stripe/field-card/{route.release}/webhook"
    private_headers = {"Cache-Control": "private, no-store"}

    async def request_bound_token(request):
        cookie = request.cookies.get(auth.VAULT_SESSION_COOKIE)
        if not cookie:
            raise HTTPException(401, "Sign in to the verified vault.")
        async with httpx.AsyncClient(transport=original_session_transport, base_url="https://original.invalid",
                                     follow_redirects=False, timeout=5, trust_env=False) as original:
            try:
                original.cookies.set(auth.VAULT_SESSION_COOKIE, cookie)
                proof = await original.get("/customer/session/" + route.vault)
            except httpx.HTTPError:
                raise HTTPException(503, "Original session unavailable") from None
        if proof.status_code != 200:
            raise HTTPException(proof.status_code if proof.status_code in (401, 403) else 503, "Vault session unavailable")
        try:
            row = proof.json()
            now = int(clock())
            expiry = row["sessionExpiresAt"]
            if (row["schema"] != "solslot.current-customer-session.v1" or row["network"] != "testnet11"
                    or row["generationId"] != route.generation or row["vault"]["vaultLauncherId"] != route.vault
                    or row["vault"]["currentCoinId"] != route.vault_coin or row["vault"].get("identityVerified") is not True
                    or row["owner"] != route.owner
                    or row["authType"] != "chia_bls" or row["ownerPublicKey"] != route.owner
                    or type(expiry) is not int or expiry <= now or type(row["checkedAt"]) is not int
                    or not 0 <= now-row["checkedAt"] <= 60):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise HTTPException(409, "Verify the current vault again.") from None
        # Manual claims keep the *absolute* original expiry as a cap, even across a second boundary.
        # They exist only in this request and this isolated process. They never reach the browser.
        claims = {"iss":auth.VAULT_SESSION_ISSUER, "aud":auth.VAULT_SESSION_AUDIENCE,
                  "sub":route.owner, "scope":"vault", "iat":now, "exp":min(now+105,expiry),
                  "vaultLauncherId":route.vault, "authType":"chia_bls", "network":"testnet11",
                  "protocolVersion":"solslot-v2", "generationId":route.generation}
        return auth.pyjwt.encode(claims, settings.vault_session_jwt_secret, algorithm="HS256")

    def forward(result):
        return Response(content=result.content, status_code=result.status_code, media_type="application/json",
                        headers=private_headers)

    def closed():
        return HTTPException(503, "New card checkout is temporarily unavailable.", headers=private_headers)

    def closed_receipt(reply):
        # A closed gate still permits the verified owner to read an existing non-actionable receipt.
        # The private worker can produce a quote for this same purchase ID before an order exists.
        if reply.status_code != 200:
            raise closed()
        try:
            row = reply.json()
            matches = (
                row["schema"], row["network"], row["mode"], row["generationId"],
                row["vaultLauncherId"], row["collectionId"], row["purchaseId"], row["batchHash"],
            ) == (
                "solslot.vault-card-order.v1", "testnet11", "test", route.generation,
                route.vault, route.collection, route.purchase, route.batch,
            )
            if (not matches or row["reservationRequested"] is not True or row.get("checkoutUrl") is not None
                    or not (row["paymentReceived"] is True or row["state"] in {
                        "AWAITING_RESERVATION", "PROCESSING", "DELIVERED", "EXPIRED", "REFUNDED", "REVIEW_REQUIRED",
                    })):
                raise closed()
        except (KeyError, TypeError, ValueError):
            raise closed() from None
        return forward(reply)

    async def buyer(request, click=None):
        if request.query_params.multi_items() not in ([], [("purchase",route.purchase)]) or (click and request.url.query):
            raise HTTPException(404, "Other purchase")
        if click:
            if (request.headers.getlist("origin") != [route.origin]
                    or request.headers.get("sec-fetch-site") == "cross-site"):
                raise HTTPException(403, "Wrong origin")
            if (click.purchaseId, click.batchHash) != (route.purchase, route.batch):
                raise HTTPException(409, "Order changed")
        token = await request_bound_token(request)
        async with httpx.AsyncClient(transport=card_transport, base_url="https://field.invalid",
                                     follow_redirects=False, timeout=110, trust_env=False) as internal:
            if click:
                now = int(clock())
                ready = opening()
                if not ready:
                    # A stale or closed operational selection cannot initiate or resume a provider action.
                    raise closed()
                if (now >= route.intake_end
                        or (intake is not None and not intake.admit(click.intent, now, preflight_ready=ready))):
                    # Opening the original paid-provider URL after intake is a read. The private
                    # checkout also enforces the durable buyer deadline immediately before creation.
                    if click.intent != "checkout" or intake is None:
                        raise HTTPException(409, "New checkout closed")
                    previous = await internal.get(canonical, params={"purchase": route.purchase},
                                                  headers={"authorization": "Bearer " + token})
                    saved = previous.json() if previous.status_code == 200 else {}
                    if (saved.get("purchaseId") != route.purchase or saved.get("state") != "CHECKOUT_OPEN"
                            or type(saved.get("paymentExpiresAt")) is not int or now >= saved["paymentExpiresAt"]):
                        raise HTTPException(409, "New checkout closed")
                if not opening():
                    raise closed()
                result = await internal.post(canonical+"/checkout", json=click.model_dump(),
                                             headers={"authorization":"Bearer "+token, "origin":route.origin})
            else:
                if not opening():
                    # Query the saved receipt only. Never fall back to a new quote on a closed selection.
                    saved = await internal.get(canonical, params={"purchase": route.purchase},
                                               headers={"authorization": "Bearer " + token})
                    return closed_receipt(saved)
                result = await internal.get(canonical, params=list(request.query_params.multi_items()),
                                            headers={"authorization":"Bearer "+token})
                # The dedicated order page can open before the first buyer click has saved an order.
                # Only the precomputed reference can use the ordinary quote; GET remains read-only.
                if request.query_params.get("purchase") == route.purchase and result.status_code == 404:
                    original = await internal.get(canonical, headers={"authorization": "Bearer " + token})
                    if original.status_code == 200:
                        quote = original.json()
                        if (quote.get("purchaseId"), quote.get("batchHash"), quote.get("vaultLauncherId"),
                                quote.get("collectionId")) == (route.purchase, route.batch, route.vault, route.collection):
                            result = original
                # The operator can withdraw readiness while the authenticated read is in flight.
                if not opening():
                    return closed_receipt(result)
        return forward(result)

    @app.get(external)
    async def review(request: Request):
        return await buyer(request)

    @app.post(external+"/checkout")
    async def click(request: Request, body: CardClick):
        return await buyer(request, body)

    @app.post(callback)
    async def webhook(request: Request):
        signatures = request.headers.getlist("stripe-signature")
        if len(signatures) != 1 or len(signatures[0]) > 4096:
            raise HTTPException(401, "Missing or ambiguous event signature")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 262144:
                raise HTTPException(413, "Event too large")
            body.extend(chunk)
        async with httpx.AsyncClient(transport=card_transport, base_url="https://field.invalid",
                                     follow_redirects=False, timeout=10, trust_env=False) as internal:
            result = await internal.post("/stripe/vault-card/webhook", content=bytes(body),
                                         headers={"stripe-signature":signatures[0]})
        return forward(result)
    return app
