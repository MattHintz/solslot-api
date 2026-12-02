"""Isolated, two-operation Testnet customer application. No login or payment worker."""

from pathlib import Path
from dataclasses import asdict
import json
import sqlite3
import re
import time

from chia_rs import SpendBundle
from fastapi import FastAPI, HTTPException, Request
from starlette.responses import JSONResponse

from .config import get_settings
from .credential_auth import VAULT_SESSION_COOKIE
from .generation_customer_portfolio_routes import router as exchange_routes
from .generation_deed_swap_scope import NativeDeedSwapGate
from .generation_sponsor_transport import CompanyFeeClient
from .generation_verified_deed_transfer import confirmed_transfer_child, saved_transfer, transfer_table
from .generation_verified_transfer_routes import VerifiedTransferGate, router as transfer_routes
from .isolated_swap_owner import OriginalOwner, OriginalSessionReaders, _SCOPE_KEY, denied
from .sols_swap_funding import digest


def response(status, code):
    return JSONResponse({"detail": {"code": code}}, status_code=status, headers={"Cache-Control": "no-store"})


async def closed(scope, receive, send):
    if scope["type"] == "websocket":
        return await send({"type": "websocket.close", "code": 1008})
    if scope["type"] == "lifespan":
        while True:
            received = await receive()
            if received["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            if received["type"] == "lifespan.shutdown":
                return await send({"type": "lifespan.shutdown.complete"})
    await response(404, "SWAP_CUSTOMER_ROUTE_CLOSED")(scope, receive, send)


class OriginalOwnerGate:
    def __init__(self, app, *, probe, settings, index, provider, store, transfer, swap, sender_key):
        self.app, self.probe, self.settings = app, probe, settings
        self.index, self.provider, self.store = index, provider, store
        self.transfer, self.swap, self.sender_key = transfer, swap, sender_key
        self.transfer_hash = digest(asdict(transfer))

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        sender = scope.get("solslot.verified_deed_transfer") is self.transfer
        recipient = scope.get("solslot.native_deed_swap") is self.swap
        if sender == recipient or not self.transfer.live() or not self.swap.is_open(time.time()):
            return await closed(scope, receive, send)
        req = Request(scope)
        if req.method == "POST" and (
            req.headers.getlist("origin") != ["https://solslot.com"]
            or req.headers.get("sec-fetch-site") == "cross-site"
        ):
            return await response(403, "SWAP_CUSTOMER_ORIGIN_REQUIRED")(scope, receive, send)
        # Reject duplicate tokens and never forward a Bearer header or any unrelated browser cookie.
        cookies = [
            part.split("=", 1)[1]
            for line in req.headers.getlist("cookie")
            for part in line.split(";")
            if part.strip().startswith(VAULT_SESSION_COOKIE + "=")
        ]
        if (
            len(cookies) != 1
            or req.headers.get("authorization")
            or len(cookies[0]) > 4096
            or not re.fullmatch(r"[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+", cookies[0])
        ):
            return await response(401, "SWAP_ORIGINAL_SESSION_REQUIRED")(scope, receive, send)
        owner = OriginalOwner(
            probe=self.probe,
            cookie=cookies[0],
            vault=self.transfer.source if sender else self.swap.vault,
            owner_key=self.sender_key if sender else self.swap.sponsor.owner,
            auth_type="chia_bls" if sender else "evm",
            settings=self.settings,
            index=self.index,
            provider=self.provider,
            ends=self.swap.ends,
        )
        try:
            await owner.refresh()
            prior = saved_transfer(self.store, self.transfer_hash, None, owner=self.sender_key)
            if sender:
                prefix = (
                    "/customer/vaults/"
                    + self.transfer.source
                    + "/verified-deed-transfers/"
                    + self.transfer.deed
                    + "/"
                )
                selector = scope["path"][len(prefix) :].split("/")[0]
                if selector != "review" and (prior is None or prior["operation"] != selector):
                    raise denied(404, "SWAP_TRANSFER_REVIEW_NOT_FOUND")
            else:
                if not (prior and prior["status"] == "CONFIRMED" and prior["height"] and prior["sealed"]):
                    raise denied(409, "SWAP_TRANSFER_CONFIRMATION_REQUIRED")
                sealed = SpendBundle.from_json_dict(json.loads(prior["sealed"]))
                if confirmed_transfer_child(sealed, self.transfer.custody_coin) != self.swap.custody_coin:
                    raise denied(409, "SWAP_TRANSFER_CHILD_CHANGED")
        except HTTPException as exc:
            return await response(exc.status_code, exc.detail["code"])(scope, receive, send)
        except (KeyError, TypeError, ValueError, sqlite3.Error):
            return await response(503, "SWAP_TRANSFER_JOURNAL_UNAVAILABLE")(scope, receive, send)
        # All downstream authorization comes from both original authenticated reads and native custody checks.
        # Browser tokens have no use inside the financial handler, and are never journaled.
        headers = [
            (key, value)
            for key, value in scope["headers"]
            if key.lower() not in (b"cookie", b"authorization")
        ]
        await self.app({**scope, _SCOPE_KEY: owner, "headers": headers}, receive, send)


def isolated_customer(*, settings, index, provider, store, fee_client, probe, transfer, swap, sender_key):
    """Compose with the reviewed grants and existing independently authenticated node and fee clients."""
    from .generation_storage import generation_path

    journal_path = Path(store.path)
    if (
        not journal_path.is_absolute()
        or journal_path.name != "sponsored-swap.sqlite"
        or generation_path(str(journal_path), transfer.generation) != str(journal_path)
        or not isinstance(probe, OriginalSessionReaders)
    ):
        raise ValueError("Original owner verifier and independent generation-bound journal required")
    if (
        settings.network != "testnet11"
        or settings.deployment_generation_id != transfer.generation
        or swap.generation != transfer.generation
        or swap.vault != transfer.recipient
        or swap.deed != transfer.deed
        or swap.custody_coin == transfer.custody_coin
        or not swap.allow_wallet
        or swap.sponsor is None
        or swap.sponsor.coin == transfer.sponsor.coin
        or swap.sponsor.owner != transfer.sponsor.owner
        or transfer.ends != swap.ends
        or transfer.begins != swap.begins
        or not 0 < swap.ends - swap.begins <= 7200
        or not re.fullmatch(r"0x[0-9a-f]{96}", sender_key)
        or settings.generation_customer_public_origin != "https://solslot.com"
        or settings.vault_session_jwt_secret
        or any(
            getattr(settings, key, True)
            for key in (
                "vault_card_checkout_enabled",
                "vault_card_delivery_enabled",
                "protocol_fee_funding_enabled",
                "alpha_writes_enabled",
                "minting_enabled",
                "stripe_delivery_worker_enabled",
                "generation_customer_purchase_enabled",
                "generation_customer_purchase_worker_enabled",
            )
        )
        or not isinstance(fee_client, CompanyFeeClient)
        or fee_client.provider is not provider
        or fee_client.ends != swap.ends
        or fee_client.requests.store is not store
        or fee_client._grants != {"TRANSFER": transfer.sponsor, "SWAP": swap.sponsor}
        or provider.config.network != "testnet11"
        or not provider.config.primary_required
    ):
        raise ValueError("Isolated customer authority does not match both closed-payment Testnet scopes")
    transfer_table(store)
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    app.include_router(transfer_routes)
    app.include_router(exchange_routes)
    app.state.sols_swap_store = store
    app.state.generation_swap_sponsor = fee_client
    app.state.original_vault_probe = probe
    app.dependency_overrides[get_settings] = lambda: settings
    verified = OriginalOwnerGate(
        app,
        probe=probe,
        settings=settings,
        index=index,
        provider=provider,
        store=store,
        transfer=transfer,
        swap=swap,
        sender_key=sender_key,
    )
    # Unrelated routes never enter FastAPI, including its broader portfolio router.
    transfers = VerifiedTransferGate(verified, closed, transfer)
    return NativeDeedSwapGate(verified, transfers, swap)
