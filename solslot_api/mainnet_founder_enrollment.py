"""Check a saved founder invitation against independently selected production release data.

No token issuance, owner-link creation, role selection, or generation state writes.
The installed alpha bootstrapper continues to refuse mainnet.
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

def mainnet_invitation(settings,store,invitation,wallet):
    from .launch_control import _source_manifest_hash
    from solslot_puzzles.genesis_signing import mainnet_genesis_admin_enrollment_typed_data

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
        stored=store.get(invitation["ceremony_id"])
        d=stored["draft"]
        if (stored["ceremony_id"]!=invitation["ceremony_id"] or d["network"]!="mainnet"
            or d["generationId"]!=store.generation_id or d["releaseTag"]!=settings.launch_release_tag
            or d["sourceShas"]!=shas or d["releaseEvidenceHash"]!="0x"+pin
            or d["evmChainId"]!=settings.eip712_chain_id):
            fail()
        return mainnet_genesis_admin_enrollment_typed_data(
            ceremony_id=stored["ceremony_id"],slot=invitation["slot"],wallet=wallet,
            nonce=invitation["nonce"],expires_at=invitation["expires_at"],
            chain_id=settings.eip712_chain_id,generation_id=store.generation_id,
            release_hash=manifest["manifestHash"])
    except (KeyError,TypeError,ValueError,OSError):
        fail()
