"""Mainnet Chia Cloud Wallet login. No order, chain, signer or ledger dependencies."""

import os
import re
from collections import deque
from time import monotonic

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from . import oauth

PRIMARY = """query SolslotLoginAddress($id:ID!) {
  wallet(id:$id){ id state vaultAddresses{index address} }
}"""


class Login:
    async def ready(self, intent):
        return intent == "login"

    async def account(self, session, wallet):
        # Only display an address reported by the selected consented wallet.
        # Never use this session as proof of ownership for a payment or native vault.
        if session.scopes != oauth.SCOPES["login"] or wallet not in session.granted:
            raise oauth.GrantLost
        item = (await oauth.graphql(session.token, PRIMARY, {"id": wallet}))["wallet"]
        if item["id"] != wallet or item["state"] != "READY":
            raise oauth.GrantLost
        (primary,) = [
            x
            for x in item["vaultAddresses"]
            if type(x["index"]) is int and x["index"] == 0
        ]
        if not re.fullmatch(
            r"xch1[023456789acdefghjklmnpqrstuvwxyz]{58}", primary["address"]
        ):
            raise oauth.Unavailable
        return {"address": primary["address"]}


def application():
    app = FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False
    )
    if os.environ.get("SOLSLOT_CNI_LOGIN_GENERATION") != oauth.GENERATION:
        return app
    app.state.intent = "login"
    app.state.runtime = Login()
    starts = deque()

    def gate(request: Request):
        # An explicit allowlist also prevents accidental route expansion.
        path = request.url.path
        verb = request.method
        if (path, verb) not in allowed:
            return False
        if path == oauth.PREFIX + "/start":
            now = monotonic()
            while starts and starts[0] <= now - 60:
                starts.popleft()
            if len(starts) >= 60:
                raise HTTPException(429, headers=oauth.HEADERS)
            starts.append(now)
        elif request.scope["query_string"]:
            return False
        return True

    allowed = {
        (oauth.PREFIX + "/" + part, method)
        for method, parts in (
            ("GET", ("session", "callback", "availability")),
            ("POST", ("start", "select", "disconnect")),
        )
        for part in parts
    }
    app.state.gate = gate
    app.add_middleware(oauth.CallbackPrivacy)
    app.include_router(oauth.router)

    @app.get(oauth.PREFIX + "/availability", dependencies=[Depends(oauth.client)])
    async def available():
        return JSONResponse(
            {"network": "mainnet", "login": True, "open": False}, headers=oauth.HEADERS
        )

    return app
