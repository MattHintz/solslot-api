"""Read-only Solslot identity adapters. No signing keys, refresh calls or shared cookie jar."""
from __future__ import annotations

import asyncio
import base64
import json
import re
import time
from dataclasses import dataclass

import httpx
from fastapi import HTTPException, Request


CUSTOMER_URL = "https://solslot.com/protocol-api/mainnet/customer/registration/session"
ADMIN_URL = "https://solslot.com/genesis-admin/mainnet/api/admin/auth/session"
VALUATION_ADMIN_URL = "https://solslot.com/genesis-admin/mainnet/api/valuation/admin/auth/session"
LOOPBACK_CUSTOMER_URL = "http://127.0.0.1:18977/customer/registration/session"
LOOPBACK_ADMIN_URL = "http://127.0.0.1:18967/admin/auth/session"
VAULT_COOKIE = "solslot_vault_session_v2"
_JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_NO_STORE = {"Cache-Control": "private, no-store"}


def _unavailable() -> HTTPException:
    return HTTPException(503, "Session verification is temporarily unavailable.", headers=_NO_STORE)


def _denied(status: int) -> HTTPException:
    return HTTPException(status, "A current administrator session is required.", headers=_NO_STORE)


def _digest(value: object) -> bool:
    return (isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]{64}", value) is not None
            and int(value[2:], 16) != 0)


def _owner(value: object, kind: object, *, admin: bool = False) -> bool:
    if not isinstance(value, str) or kind not in ("evm", "chia_bls"):
        return False
    if admin and kind == "chia_bls":
        if not value.startswith("chia_bls:"):
            return False
        value = value.removeprefix("chia_bls:")
    pattern = r"0x[0-9a-fA-F]{40}" if kind == "evm" else r"0x[0-9a-f]{96}"
    return re.fullmatch(pattern, value) is not None and int(value[2:], 16) != 0


def _unique_object(pairs: list[tuple]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Ambiguous response")
    return obj


def _object(payload: bytes) -> dict:
    obj = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(obj, dict):
        raise ValueError("Unexpected response")
    return obj


async def _read(url: str, credential: dict[str, str]) -> dict:
    # Isolate each request. Never pass client-selected destinations, extra cookies,
    # forwarding headers, or upstream response bodies into the community API.
    headers = {"Host": "solslot.com", "Accept": "application/json", "Accept-Encoding": "identity",
               "Cache-Control": "no-store", **credential}
    try:
        async with asyncio.timeout(8), httpx.AsyncClient(
            timeout=6, trust_env=False, follow_redirects=False,
        ) as client:
            async with client.stream("GET", url, headers=headers) as response:
                if response.status_code in (401, 403):
                    raise _denied(response.status_code)
                if (response.status_code != 200
                        or response.headers.get("content-type", "").split(";")[0].strip().lower()
                        != "application/json"
                        or "no-store" not in {v.strip().lower() for v in
                                              response.headers.get("cache-control", "").split(",")}
                        or response.headers.get("content-encoding", "identity") != "identity"):
                    raise _unavailable()
                body = bytearray()
                async for part in response.aiter_bytes():
                    if len(body) + len(part) > 32_768:
                        raise _unavailable()
                    body.extend(part)
                return _object(bytes(body))
    except (httpx.HTTPError, TimeoutError, OSError, ValueError, RecursionError):
        raise _unavailable() from None


@dataclass(frozen=True)
class Identity:
    customer_url: str
    admin_url: str
    generation: str
    loopback: bool = False

    @classmethod
    def same_machine(cls, generation: str) -> Identity:
        """Only for the co-located registration and confirmed valuation processes."""
        return cls(LOOPBACK_CUSTOMER_URL, LOOPBACK_ADMIN_URL, generation, loopback=True)

    def __post_init__(self) -> None:
        expected = ((LOOPBACK_CUSTOMER_URL, LOOPBACK_ADMIN_URL),) if self.loopback else (
            (CUSTOMER_URL, ADMIN_URL), (CUSTOMER_URL, VALUATION_ADMIN_URL))
        if (type(self.loopback) is not bool or (self.customer_url, self.admin_url) not in expected
                or not _digest(self.generation)):
            raise ValueError("Configure the exact Solslot session endpoints and mainnet generation.")

    async def vault(self, request: Request) -> str | None:
        """Return the registered launcher. Registration alone confers no holder or ID badge."""
        account = await self.account(request)
        return account[1] if account else None

    async def account(self, request: Request) -> tuple[str, str, str, str] | None:
        """Scope private data to the active generation, launcher and authenticated owner."""
        # Starlette's cookie dict collapses duplicate names. Reject ambiguous credentials.
        values = []
        for line in request.headers.getlist("cookie"):
            for field in line.split(";"):
                name, _, value = field.strip().partition("=")
                if name.strip() == VAULT_COOKIE:
                    values.append(value)
        if len(values) != 1 or len(values[0]) > 4096 or not _JWT.fullmatch(values[0]):
            return None
        try:
            data = await _read(self.customer_url, {"Cookie": f"{VAULT_COOKIE}={values[0]}"})
        except HTTPException as exc:
            if exc.status_code in (401, 403):
                return None
            raise
        vault = data.get("vault")
        checked, expires = data.get("checkedAt"), data.get("sessionExpiresAt")
        now = int(time.time())
        if (data.get("schema") != "solslot.current-customer-session.v1"
                or data.get("network") != "mainnet" or data.get("generationId") != self.generation
                or not _owner(data.get("owner"), data.get("authType"))
                or not isinstance(vault, dict) or vault.get("generationId") != self.generation
                or vault.get("network") != "mainnet" or not _digest(vault.get("vaultLauncherId"))
                or type(checked) is not int or not 0 <= now - checked <= 60
                or type(expires) is not int):
            raise _unavailable()
        if expires <= now:
            return None
        return self.generation, vault["vaultLauncherId"], data["authType"], data["owner"].lower()

    async def admin(self, request: Request) -> str:
        """The confirmed desk verifies signature, expiry, live roster and current seat."""
        headers = request.headers.getlist("authorization")
        if len(headers) != 1 or len(headers[0]) > 8192:
            raise _denied(401)
        scheme, _, token = headers[0].partition(" ")
        if scheme.lower() != "bearer" or not _JWT.fullmatch(token):
            raise _denied(401)
        session = await _read(self.admin_url, {"Authorization": "Bearer " + token})
        owner, slot = session.get("owner"), session.get("authority_slot")
        if (session.get("active") is not True or type(slot) is not int or slot not in range(3)
                or not isinstance(owner, str)):
            raise _unavailable()
        # The authenticated session response omits generation. Only *after* the
        # successful GET, narrow that same token to this deployment and subject.
        try:
            part = token.split(".")[1]
            claims = _object(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        except (ValueError, RecursionError):
            raise _denied(403) from None
        if (claims.get("scope") != "admin" or claims.get("generation_id") != self.generation
                or claims.get("sub") != owner or not _owner(owner, claims.get("auth_type"), admin=True)
                or type(claims.get("authority_slot")) is not int or claims["authority_slot"] != slot
                or type(claims.get("exp")) is not int or claims["exp"] <= int(time.time())):
            raise _denied(403)
        return owner.lower()
