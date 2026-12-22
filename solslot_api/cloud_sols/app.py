"""SOLS-only OAuth service. All listing, receipts and settlement stay with the order API."""

import asyncio
import re
import secrets
import time
from dataclasses import dataclass

from chia.util.bech32m import encode_puzzle_hash
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from . import market, oauth
from .network import Mainnet
from .vault import Vault, require, selected

WAIT = {"AWAITING_REVIEW", "PROCESSING", "UNSIGNED"}
# For a maker offer without a preliminary split, SUBMITTED means Chia
# recorded the off-chain offer. It says nothing about a fill or payment.
RECORDED = {"SIGNED", "SUBMITTED"}


@dataclass(repr=False)
class Pending:
    vault: Vault
    quote: market.Terms
    rid: str = ""
    tx: str = ""
    offer: str = ""
    phase: str = "unknown"
    order: str = ""
    confirm: str = ""

    @property
    def until(self):
        return self.quote.expiry


class Runtime:
    def __init__(self, chain, source=market.published):
        self.chain = chain
        self.market = market.Market(chain, source)

    async def ready(self, intent):
        if intent != "sols":
            return False
        try:
            async with asyncio.timeout(10):
                await self.market.quotes()
                await self.chain.check()
                return True
        except Exception:  # noqa: BLE001 - deny the request without disclosing provider data
            return False

    async def account(self, s, wallet):
        v = await selected(s, wallet, self.chain)
        return {"address": encode_puzzle_hash(v.primary, "xch")}


class Context:
    def __init__(self, req):
        self.db = oauth.store(req)
        self.key = oauth.cookie_key(req, oauth.SESSION)
        self.s = self.db.sessions.get(self.key)
        self.runtime = req.app.state.runtime
        self.market = self.runtime.market
        self.live()

    def live(self):
        s = self.s
        if (
            not s
            or self.db.sessions.get(self.key) is not s
            or s.client != oauth.CLIENT
            or s.expires <= time.monotonic() + 1
            or s.scopes != oauth.SCOPES["sols"]
        ):
            raise oauth.GrantLost
        require(s.selected in s.granted)

    async def provider(self, op, params):
        self.live()
        result = await oauth.graphql(self.s.token, op, params)
        self.live()
        return result

    async def validate(self):
        self.live()
        v = await selected(self.s, self.s.selected, self.runtime.chain)
        self.live()
        return v

    async def options(self, v):
        self.s.previews.clear()
        quotes = await self.market.quotes()
        balances = await asyncio.gather(*(market.enough(self.s, v, q) for q in quotes))
        choices = []
        for q, funded in zip(quotes, balances, strict=True):
            q.check(int(time.time()))
            ticket = secrets.token_urlsafe(32) if funded else None
            if ticket:
                self.s.previews[ticket] = (v, q)
            choices.append(
                {
                    "asset": q.asset,
                    "paid": str(q.paid),
                    "sols": str(q.received),
                    "token": market.TOKENS[q.asset],
                    "expires": q.expiry,
                    "ticket": ticket,
                }
            )
        return {
            "step": "choose_token",
            "choices": choices,
            "address": encode_puzzle_hash(v.primary, "xch"),
        }

    async def offer(self, v, ticket):
        require(type(ticket) is str and ticket in self.s.previews)
        prior, q = self.s.previews[ticket]
        require(prior == v and await market.enough(self.s, v, q))
        await self.market.recheck(q)
        require(
            10 < q.expiry - int(time.time()) < self.s.expires - time.monotonic() - 2
        )
        # Consume all sibling choices before the one non-idempotent provider call.
        self.s.previews.clear()
        st = Pending(v, q)
        self.s.participation = st
        created = (await self.provider(market.MAKE, q.offer(v, int(time.time()))))[
            "createOffer"
        ]
        row = created["signatureRequest"]
        require(
            row["autoSubmit"] is False
            and row["wallet"] == {"id": v.wallet}
            and row["status"] in WAIT | RECORDED
            and re.fullmatch(r"SignatureRequest_[A-Za-z0-9_-]{1,128}", row["id"])
            # A maker request has no WalletOffer until the vault has signed.
            and created["offer"] is None
            and re.fullmatch(
                r"WalletTransaction_[A-Za-z0-9_-]{1,128}", row["transaction"]["id"]
            )
        )
        st.rid, st.tx, st.phase = row["id"], row["transaction"]["id"], "review"
        return {"step": "review_in_chia", "expires": st.until}

    async def check(self, st, release=False):
        require(st.phase in ("review", "reviewed"))
        row = (await self.provider(market.READ, {"id": st.rid}))["signatureRequest"]
        require(
            row["id"] == st.rid
            and row["transaction"]["id"] == st.tx
            and row["wallet"] == {"id": st.vault.wallet}
            and row["autoSubmit"] is False
        )
        if row["status"] == "CANCELLED":
            self.s.participation = None
            return {"step": "cancelled"}
        status = row["status"]
        o = row["transaction"]["offer"]
        if status in WAIT or (status == "SIGNED" and o is None):
            require(not release and st.phase == "review" and o is None)
            st.quote.check(int(time.time()))
            return {"step": "review_in_chia", "expires": st.until}
        require(status in RECORDED and isinstance(o, dict))
        require(
            re.fullmatch(r"WalletOffer_[A-Za-z0-9_-]{1,128}", o["id"])
            and (not st.offer or st.offer == o["id"])
            and o["wallet"] == {"id": st.vault.wallet}
            and o["state"] == "OPEN"
            and o["isCreator"] is True
            and o["isRequestOnly"] is False
        )
        require(await self.validate() == st.vault)
        oid = await self.market.review(st.quote, st.vault, o["bech32"])
        require(not st.order or st.order == oid)
        self.live()
        if release:
            st.phase = "released"
            st.confirm = ""
            return {"step": "ready_to_list", "orderId": oid, "offer": o["bech32"]}
        st.offer, st.order = o["id"], oid
        st.phase = "reviewed"
        st.confirm = secrets.token_urlsafe(32)
        return {
            "step": "confirm_order",
            "ticket": st.confirm,
            "orderId": oid,
            "asset": st.quote.asset,
            "token": market.TOKENS[st.quote.asset],
            "paid": str(st.quote.paid),
            "sols": str(st.quote.received),
            "expires": st.until,
            "address": encode_puzzle_hash(st.vault.primary, "xch"),
        }

    async def dispatch(self, body):
        self.live()
        require(type(body) is dict)
        st = self.s.participation
        if st and st.until <= int(time.time()):
            self.s.participation = st = None
        if st:
            if body == {"do": "check"}:
                return await self.check(st)
            require(
                st.phase == "reviewed"
                and st.confirm
                and body == {"do": "release", "ticket": st.confirm}
            )
            return await self.check(st, True)
        if body == {"do": "quotes"}:
            return await self.options(await self.validate())
        require(body.keys() == {"do", "ticket"} and body["do"] == "review")
        return await self.offer(await self.validate(), body["ticket"])


def create(runtime=None, gate=None):
    app = FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False
    )
    if runtime is None or gate is None:
        return app
    app.state.gate = gate
    app.state.runtime = runtime
    app.add_middleware(oauth.CallbackPrivacy)
    app.include_router(oauth.router)

    @app.get(oauth.PREFIX + "/availability", dependencies=[Depends(oauth.client)])
    async def ready():
        return JSONResponse(
            {"open": await runtime.ready("sols")}, headers=oauth.HEADERS
        )

    @app.post(oauth.PREFIX + "/action", dependencies=[Depends(oauth.client)])
    async def action(request: Request):
        try:
            async with asyncio.timeout(30):
                require(not request.query_params and len(await request.body()) <= 512)
                ctx = Context(request)
                async with ctx.s.lock:
                    result = await ctx.dispatch(await request.json())
                    ctx.live()
                    return JSONResponse(result, headers=oauth.HEADERS)
        except oauth.GrantLost:
            return await oauth.disconnect(request, oauth.CLIENT)
        except Exception:  # noqa: BLE001 - deny the request without disclosing provider data
            raise HTTPException(
                409,
                detail="Review your offer in Chia before trying again.",
                headers=oauth.HEADERS,
            ) from None

    return app


def application():
    import os

    # The gateway must enforce same-origin routing, private logging and request limits.
    if os.environ.get("SOLSLOT_CNI_SOLS_GENERATION") != oauth.GENERATION:
        return create()
    return create(Runtime(Mainnet()), lambda req: True)
