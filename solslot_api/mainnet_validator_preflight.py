"""Pre-genesis validator identity. Only /health exists. This app cannot sign a claim.

The operator pins the public roster separately from the founder release. The
real validator's protected local credential loader and SQLite checks are reused.
Neither a test artifact nor a pending payment ever enters this process.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
from types import SimpleNamespace

from chia_rs import G1Element
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal
from .mainnet_founder_enrollment import selected_mainnet_founder_release
from .release_metadata import read_release_metadata
from .validator_ledger import ValidatorLedger
from .validator_service import load_validator_private_key
from solslot_puzzles.zkpassport_bridge_driver import require_genesis_validator_set

MAINNET_GENESIS = "ccd5bb71183532bff220ba46c268991a3ff07eb358e8255a65c30a2dce0e5fbb"

class Roster(BaseModel):
    model_config=ConfigDict(extra="forbid", strict=True)
    kind: Literal["solslot.mainnet.pre-genesis.validators.v1"]
    network: Literal["mainnet"]
    genesisChallenge: Literal["ccd5bb71183532bff220ba46c268991a3ff07eb358e8255a65c30a2dce0e5fbb"]
    generationId: str = Field(pattern=r"^0x[0-9a-f]{64}$")
    releaseTag: str = Field(min_length=1)
    releaseEvidenceSha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    evmChainId: Literal[1,8453]
    validatorPubkeys: list[str] = Field(min_length=3,max_length=3)
    bridgePolicyHash: str = Field(pattern=r"^0x[0-9a-f]{64}$")
    threshold: Literal[2]

def validate_inputs(profile_dir: Path, pinned_roster: str):
    raw=(profile_dir / "roster.json").read_bytes()
    if len(raw)>16384 or sha256(raw).hexdigest()!=pinned_roster:
        raise ValueError("Validator roster differs from operator selection")
    roster=Roster.model_validate_json(raw)
    keys=tuple(bytes.fromhex(k.removeprefix("0x")) for k in roster.validatorPubkeys)
    if any(k!="0x"+b.hex() for k,b in zip(roster.validatorPubkeys,keys)):
        raise ValueError("Validator identity encoding differs")
    if any(G1Element.from_bytes(k)==G1Element() for k in keys) or len(set(keys))!=3:
        raise ValueError("Validator identities must be three different nonidentity BLS points")
    if roster.bridgePolicyHash!="0x"+require_genesis_validator_set(keys,2).policy_hash.hex():
        raise ValueError("Bridge policy does not match validator roster")
    settings=SimpleNamespace(network="mainnet",deployment_generation_id=roster.generationId,eip712_chain_id=roster.evmChainId,
        launch_release_tag=roster.releaseTag,launch_source_evidence_path=str(profile_dir / "sources.json"),
        launch_source_evidence_sha256=roster.releaseEvidenceSha256)
    selected,manifest_hash=selected_mainnet_founder_release(settings, SimpleNamespace(network="mainnet",generation_id=roster.generationId))
    metadata=read_release_metadata(str(profile_dir / "release.json"))
    if not metadata or (metadata.apiCommit,metadata.protocolCommit)!=(selected["sourceShas"]["api"],selected["sourceShas"]["protocol"]):
        raise ValueError("Installed validator differs from selected API or protocol")
    return roster,metadata,manifest_hash

def build_app(profile_dir: Path, pinned_roster: str, slot: int, credential: Path, state_dir: Path):
    if type(slot) is not int or slot not in (0,1,2):
        raise ValueError("Invalid validator slot")

    def current():
        value,meta,manifest=validate_inputs(profile_dir,pinned_roster)
        # Never turn a pre-genesis endpoint into a post-genesis signing service.
        if os.path.lexists(profile_dir/"public-artifact.json"):
            raise ValueError("Genesis artifact present; use the matching post-genesis runtime")
        custody=SimpleNamespace(seed_file=str(credential),roster_pubkeys=value.validatorPubkeys,signer_index=slot)
        pub="0x"+bytes(load_validator_private_key(custody).get_g1()).hex()
        return value,meta,manifest,pub

    @asynccontextmanager
    async def lifespan(app):
        value,_,_,_=current()
        state=state_dir/value.generationId/f"validator-{slot}"
        state.mkdir(parents=True,mode=0o700,exist_ok=True)
        ledger=ValidatorLedger(str(state/"validator.db"))
        try:
            if not ledger.healthcheck(): raise ValueError("Validator ledger failed initial check")
            app.state.ledger=ledger
            yield
        finally: ledger.close()

    app=FastAPI(lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
    @app.get("/health")
    def health():
        try:
            roster,meta,manifest,pub=current()
            if not app.state.ledger.healthcheck(): raise ValueError("Ledger check failed")
        except Exception as exc:
            # Return no filesystem or credential details across the service boundary.
            raise HTTPException(503,"Pre-genesis identity unavailable") from exc
        return {"purpose":"pre-genesis-validator-identity","network":"mainnet","genesisChallenge":MAINNET_GENESIS,
                "slot":slot,"publicKey":pub,"generationId":roster.generationId,"evmChainId":roster.evmChainId,
                "releaseManifestHash":manifest,"rosterSha256":pinned_roster,"apiCommit":meta.apiCommit,
                "protocolCommit":meta.protocolCommit,"bridgePolicyHash":roster.bridgePolicyHash,
                "ledgerReady":True,"artifactReady":False,"signingEnabled":False}
    return app

def application():
    return build_app(Path("/etc/solslot-mainnet-validator"),os.environ["SOLSLOT_MAINNET_ROSTER_SHA256"],
        int(os.environ["SOLSLOT_MAINNET_VALIDATOR_INDEX"]),Path(os.environ["CREDENTIALS_DIRECTORY"])/"validator-seed",
        Path("/var/lib/solslot-mainnet-validator"))
