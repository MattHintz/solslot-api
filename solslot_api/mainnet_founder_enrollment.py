"""Check a saved founder invitation against independently selected production release data.

No token issuance, owner-link creation, role selection, or generation state writes.
The dedicated founder profile has no payment or chain-write routes.
"""
from hashlib import sha256
from pathlib import Path
import json
import re
from .genesis_store import GenesisConflict
from .generation_preparation import SOURCE_KEYS

H32=re.compile(r"0x[0-9a-f]{64}\Z")
GIT=re.compile(r"[0-9a-f]{40}\Z")

def _valid(h):
    return isinstance(h,str) and H32.fullmatch(h) and h!="0x"+"00"*32

def selected_mainnet_founder_release(settings,store):
    from .launch_control import _source_manifest_hash

    def fail():
        raise GenesisConflict("The mainnet founder invitation does not match the selected production release.")
    pin=settings.launch_source_evidence_sha256 or ""
    pin=pin.removeprefix("0x")
    if (settings.network!="mainnet" or store.network!="mainnet" or not _valid("0x"+pin)
        or not _valid(settings.deployment_generation_id) or settings.deployment_generation_id!=store.generation_id
        or not settings.launch_source_evidence_path or not settings.launch_release_tag):
        fail()
    try:
        with Path(settings.launch_source_evidence_path).open("rb") as f:
            raw=f.read(2**20+1)
        if len(raw)>2**20 or sha256(raw).hexdigest()!=pin:
            fail()
        e=json.loads(raw)
        manifest=e["sourceManifest"]
        if not isinstance(manifest,dict):
            fail()
        shas=manifest["sourceShas"]
        if (manifest["kind"]!="solslot-release-source-manifest" or
            any(x["network"]!="mainnet" or x["testOnly"] is not False or x["releaseId"]!=settings.launch_release_tag
                for x in (e,manifest)) or e["releaseTag"]!=settings.launch_release_tag or
            e["completeReleaseManifest"] is not True or e["releaseRefsVerified"] is not True or
            not isinstance(shas,dict) or set(shas)!=SOURCE_KEYS or
            not all(isinstance(v,str) and GIT.fullmatch(v) and int(v,16) for v in shas.values()) or
            manifest["manifestHash"]!=_source_manifest_hash(manifest) or manifest["manifestHash"]!=e["manifestHash"]):
            fail()
        if (type(settings.eip712_chain_id) is not int or settings.eip712_chain_id != 8453
            or manifest.get("generationId") != store.generation_id
            or type(manifest.get("evmChainId")) is not int
            or manifest["evmChainId"] != settings.eip712_chain_id):
            fail()
        return {
            "network":"mainnet", "evmChainId":settings.eip712_chain_id,
            "generationId":store.generation_id, "sourceShas":shas,
            "releaseTag":settings.launch_release_tag, "releaseEvidenceHash":"0x"+pin,
        }, manifest["manifestHash"]
    except (KeyError,TypeError,ValueError,OSError):
        fail()


def mainnet_invitation(settings,store,invitation,wallet):
    from solslot_puzzles.genesis_signing import mainnet_genesis_admin_enrollment_typed_data
    selection, release_hash = selected_mainnet_founder_release(settings,store)
    try:
        stored=store.get(invitation["ceremony_id"])
        if (stored["ceremony_id"] != invitation["ceremony_id"] or
            any(stored["draft"].get(k) != v for k,v in selection.items())):
            raise GenesisConflict("Stored founder review differs from the selected mainnet release.")
        from .native_admin_identity import is_native, message
        if is_native(wallet):
            return message("enroll", wallet=wallet, generation=store.generation_id, slot=invitation["slot"],
                commitment=release_hash, fields={"ceremony":stored["ceremony_id"],"nonce":invitation["nonce"],
                "expiresAt":invitation["expires_at"],"release":selection["releaseTag"]})
        return mainnet_genesis_admin_enrollment_typed_data(
            ceremony_id=stored["ceremony_id"],slot=invitation["slot"],wallet=wallet,
            nonce=invitation["nonce"],expires_at=invitation["expires_at"],
            chain_id=settings.eip712_chain_id,generation_id=store.generation_id,
            release_hash=release_hash)
    except (KeyError,TypeError,ValueError) as exc:
        raise GenesisConflict("Invalid founder enrollment review.") from exc

# Exact existing guided-desk routes exposed by this enrollment-only profile.
FOUNDER_ROUTES = {
    "GET": frozenset({"public", "workspace", "audit", "recipient-review", "recovery/status"}),
    "POST": frozenset({"claim", "invitations/prepare", "invitations/accept",
                       "invitations/2", "invitations/3", "owner/enrollment",
                       "auth/challenge", "auth/login", "auth/logout",
                       "recipient-review/prepare", "recipient-review/acknowledge",
                       "recovery/drill", "recovery/complete"}),
}


def validate_founder_profile(settings):
    if (settings.network != "mainnet" or not settings.launch_control_enabled
            or not _valid(settings.deployment_generation_id)
            or settings.eip712_chain_id != 8453
            or not settings.launch_release_tag or not settings.launch_source_evidence_path
            or not Path(settings.launch_source_evidence_path).is_absolute()
            or not _valid("0x" + (settings.launch_source_evidence_sha256 or "").removeprefix("0x"))
            or min(len(settings.launch_owner_claim_token or ""), len(settings.launch_session_secret or "")) < 32
            or settings.launch_owner_claim_token == settings.launch_session_secret
            or settings.launch_cookie_path != "/genesis-admin/mainnet/api/admin"
            or settings.allowed_origins() or not settings.bootstrap_cookie_secure
            or not settings.security_headers_enabled or not settings.hsts_enabled or settings.api_docs_enabled
            or any(getattr(settings, field) for field in (
                "generation_chain_anchor_path", "generation_chain_anchor_hash", "generation_preparation_path",
                "faucet_master_sk_hex", "faucet_mnemonic", "faucet_seed_hex", "vault_card_fee_seed_file"))):
        raise ValueError("Founder enrollment needs a dedicated mainnet release, journal, session and cookie path")
    permitted = {"security_headers_enabled", "hsts_enabled", "protocol_fee_native_admission_enabled",
                 "admin_operation_approvals_enabled", "launch_control_enabled"}
    if any(name.endswith("_enabled") and getattr(settings, name) for name in type(settings).model_fields
           if name not in permitted):
        raise ValueError("Founder enrollment cannot start any other enabled capability")
    if not all(Path(getattr(settings, name)).is_absolute() for name in (
        "genesis_db_path", "challenge_store_path", "public_artifact_path", "bootstrap_manifest_path")):
        raise ValueError("Founder enrollment requires explicitly selected absolute state paths")


class FounderRoutes:
    """Restrict this process to enrollment even if a reverse proxy is misconfigured."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})
        if scope["type"] == "http":
            from starlette.responses import JSONResponse
            path = scope["path"]
            prefix = "/admin/launch/"
            if not path.startswith(prefix) or path[len(prefix):] not in FOUNDER_ROUTES.get(scope["method"], ()):
                return await JSONResponse({"detail": "Only founder enrollment is available."}, status_code=404)(scope, receive, send)
        return await self.app(scope, receive, send)
