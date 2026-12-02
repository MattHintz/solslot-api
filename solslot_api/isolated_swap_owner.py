"""Request-local owner projection for the isolated Testnet transfer and exchange."""

from dataclasses import dataclass
import re
import time

from fastapi import HTTPException
from eth_keys import keys

from .credential_auth import vault_session_fingerprint, verify_vault_session


HASH = re.compile(r"0x[0-9a-f]{64}\Z")


def denied(status, code):
    return HTTPException(status, detail={"code": code}, headers={"Cache-Control": "no-store"})


@dataclass(frozen=True)
class OwnerView:
    key: str
    auth_type: str
    fingerprint: str | None


class OriginalOwner:
    """Instantiated only by the private application, never from request headers."""

    def __init__(self, *, probe, cookie, vault, owner_key, auth_type, settings, index, provider, ends):
        self.probe, self.cookie = probe, cookie
        self.vault, self.owner_key, self.auth_type = vault, owner_key.lower(), auth_type
        self.settings, self.index, self.provider, self.ends = settings, index, provider, ends
        self.snapshot = self.subject = None

    async def refresh(self):
        snapshot, session = await self.probe.read(self.vault, self.cookie)
        now = int(time.time())
        try:
            vault = snapshot["vault"]
            public = snapshot["ownerPublicKey"]
            verified_owner = (
                public
                if self.auth_type == "chia_bls"
                else keys.PublicKey.from_compressed_bytes(bytes.fromhex(public[2:]))
                .to_checksum_address()
                .lower()
            )
            if not (
                snapshot["schema"] == "solslot.current-customer-session.v1"
                and all(
                    value["network"] == "testnet11"
                    and value["generationId"] == self.settings.deployment_generation_id
                    for value in (snapshot, session, vault)
                )
                and snapshot["authType"] == session["authType"] == self.auth_type
                and snapshot["owner"].lower() == verified_owner == self.owner_key
                and self.vault == vault["vaultLauncherId"] == session["vaultLauncherId"]
                and vault["identityVerified"] is True
                and HASH.fullmatch(vault["currentCoinId"])
                and session["scope"] == "vault"
                and HASH.fullmatch(session["sessionFingerprint"])
                and type(snapshot["checkedAt"]) is int
                and 0 <= now - snapshot["checkedAt"] <= 60
                and type(session["expiresAt"]) is int
                and now < min(session["expiresAt"], self.ends)
                and session["expiresAt"] == snapshot["sessionExpiresAt"]
            ):
                raise ValueError("Unverified or changed owner")
            subject = OwnerView(self.owner_key, self.auth_type, session["sessionFingerprint"])
            if self.subject and (self.subject != subject or self.snapshot["vault"] != vault):
                raise ValueError("Session or custody changed during this request")
        except (ValueError, TypeError, AttributeError, KeyError) as exc:
            raise denied(403, "SWAP_ORIGINAL_OWNER_CHANGED") from exc
        self.snapshot, self.subject = snapshot, subject

    def current_vault_snapshot(self, launcher):
        now = int(time.time())
        if (
            launcher != self.vault
            or self.snapshot is None
            or self.subject is None
            or not 0 <= now - self.snapshot["checkedAt"] <= 60
            or now >= min(self.ends, self.snapshot["sessionExpiresAt"])
        ):
            raise denied(403, "SWAP_ORIGINAL_SESSION_STALE")
        return self.snapshot


_SCOPE_KEY = "solslot.verified_original_swap_request"


def scoped_owner(request):
    value = request.scope.get(_SCOPE_KEY)
    if not isinstance(value, OriginalOwner):
        return None
    if getattr(request.app.state, "original_vault_probe", None) is not value.probe:
        raise denied(403, "SWAP_ORIGINAL_SESSION_UNBOUND")
    return value


async def refresh_original_owner(request):
    owner = scoped_owner(request)
    if owner is not None:
        await owner.refresh()


def owner_view(settings, request, launcher):
    owner = scoped_owner(request)
    if owner is None:
        session = verify_vault_session(settings, request, launcher)
        return OwnerView(session.owner_key, session.auth_type, vault_session_fingerprint(session.session_id))
    if settings is not owner.settings:
        raise denied(403, "SWAP_ORIGINAL_SETTINGS_CHANGED")
    owner.current_vault_snapshot(launcher)
    return owner.subject


class OriginalSessionReaders:
    """Read strictly typed results via the original issuer's authenticated private transport.

    `read_json` is supplied by the enrolled host startup. It must authenticate its remote peer
    before sending the browser cookie and must not accept redirects or arbitrary destinations.
    """

    def __init__(self, read_json):
        self._read_json = read_json

    async def read(self, vault, cookie):
        import asyncio

        if not HASH.fullmatch(vault):
            raise denied(403, "SWAP_ORIGINAL_VAULT_REQUIRED")
        try:
            async with asyncio.timeout(6):
                snapshot = await self._read_json(f"/customer/session/{vault}", cookie)
                session = await self._read_json(f"/customer/identity/enrollments/{vault}/session", cookie)
            if not isinstance(snapshot, dict) or not isinstance(session, dict):
                raise ValueError("Invalid original response")
            return snapshot, session
        except HTTPException:
            raise
        except (OSError, TimeoutError, ValueError, RuntimeError) as exc:
            raise denied(503, "SWAP_ORIGINAL_SESSION_UNAVAILABLE") from exc
