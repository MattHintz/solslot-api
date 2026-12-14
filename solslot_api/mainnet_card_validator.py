"""Private validator for a single production Stripe card release.

This application exposes only exact reservation / settlement and evidence readiness.
It never loads the ordinary Testnet validator or exposes arbitrary signing.
"""
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
import sqlite3
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .chia_provider import ChiaProviderConfig, create_chia_provider
from .generation_index import load_generation_read_anchor
from .mainnet_card_validator_reader import MainnetCardReaderProfile
from .vault_card_native import VaultCardNative
from .vault_card_reservations import ReservationRequest, sign_reservation
from .vault_card_settlement import validator_proof
from .validator_ledger import ValidatorLedger
from .validator_quorum import StripeSettlementClaim
from .validator_service import load_validator_private_key, sign_current_stripe_settlement

from pydantic import BaseModel, ConfigDict


class SettlementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    claim: StripeSettlementClaim
    claimHash: str = Field(pattern=r"^0x[0-9a-f]{64}$")


class MainnetCardValidator(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SOLSLOT_MAINNET_CARD_VALIDATOR_", env_file=None, extra="forbid", frozen=True)
    network: Literal["mainnet"] = "mainnet"
    stripe_mode: Literal["live"] = "live"
    stripe_api_url: Literal["https://api.stripe.com"] = "https://api.stripe.com"
    vault_card_reservations_enabled: Literal[True] = True
    vault_card_settlement_enabled: Literal[True] = True
    stripe_settlement_enabled: Literal[False] = False
    credential_policy_version: int = Field(ge=2)
    generation_chain_anchor_path: str
    generation_chain_anchor_hash: str = Field(pattern=r"^0x[0-9a-f]{64}$")
    generation_preparation_path: str
    generation_preparation_hash: str = Field(pattern=r"^0x[0-9a-f]{64}$")
    deployment_generation_id: str = Field(pattern=r"^0x[0-9a-f]{64}$")
    vault_card_release_file: str
    vault_card_release_sha256: str = Field(pattern=r"^0x[0-9a-f]{64}$")
    stripe_account_id: str
    stripe_restricted_key_file: str
    primary_url: str
    primary_ca: str
    primary_client_cert: str
    primary_client_key: str
    signer_index: int = Field(ge=0, le=2)
    roster_pubkeys: tuple[str, str, str]
    seed_file: str
    ledger_db_path: str

    @model_validator(mode="after")
    def validate_pins(self):
        import re
        url = urlsplit(self.primary_url)
        if (url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment
                or len(set(self.roster_pubkeys)) != 3 or any(not re.fullmatch(r"0x[0-9a-f]{96}", k) for k in self.roster_pubkeys)):
            raise ValueError("Independent authenticated mainnet node and complete unique roster required")
        paths = [self.generation_chain_anchor_path,self.generation_preparation_path,self.vault_card_release_file,
                 self.stripe_restricted_key_file,self.primary_ca,self.primary_client_cert,self.primary_client_key,self.seed_file,self.ledger_db_path]
        if not all(Path(p).is_absolute() and Path(p).resolve()==Path(p) for p in paths) or len(set(paths)) != len(paths):
            raise ValueError("Distinct protected mainnet validator paths required")
        ledger = Path(self.ledger_db_path)
        if (ledger.parent.name != self.deployment_generation_id[2:] or ledger.parent.parent.name != 'generations'
                or ledger.parent.parent.parent.name != 'stripe-card-mainnet-validator'
                or ledger.name != 'validator-'+str(self.signer_index)+'.sqlite3'):
            raise ValueError("Mainnet validator journal requires its own generation and signer identity")
        MainnetCardReaderProfile(self.stripe_account_id,self.deployment_generation_id,self.generation_chain_anchor_hash,Path(self.stripe_restricted_key_file))
        return self


def validator_mint(settings, order, anchor):
    from solslot_puzzles.generation_mint import GenerationMint
    from solslot_puzzles.payment_artifacts_v3 import STRIPE_PAYMENT_PROVIDER_ID
    from .generation_preparation import read_generation_preparation
    from .vault_card_native import verified_read_anchor
    from .vault_card_store import h

    if type(settings) is not MainnetCardValidator:
        raise ValueError("Private mainnet validator profile missing")
    native = VaultCardNative.configured(settings)
    anchor = verified_read_anchor(settings, anchor)
    mint, = (v for v in anchor.economic_components if isinstance(v, GenerationMint))
    prep = read_generation_preparation(settings, include_mainnet=True)
    order.check()
    if (native.scope.schemaVersion != 'solslot.vault-card-release.v2' or native.scope.mode != "live"
            or native.scope.network != 'mainnet' or native.release_id != order.release_id or settings.signer_index not in native.scope.signerIndices
            or order.generation_id != h(mint.generation) or order.generation_id != h(anchor.issuance.generation)
            or prep.generation_id != order.generation_id or mint.inventory_version != 6 or mint.primary_batch_bindings is None
            or mint.provider_id != STRIPE_PAYMENT_PROVIDER_ID or tuple(h(k) for k in mint.validator_pubkeys) != settings.roster_pubkeys
            or h(mint.protocol_puzzle_hash) != order.primary_proceeds_puzzle_hash
            or h(mint.treasury_puzzle_hash) != order.technology_fee_puzzle_hash):
        raise ValueError("Mainnet card validator release differs from confirmed mint")
    return mint, prep


def _bound_connection(s, database, **kwargs):
    if database != s.ledger_db_path:
        raise ValueError("Unexpected validator journal")
    import os
    import stat
    parent=Path(database).parent
    if (parent.resolve()!=parent or parent.stat().st_uid not in (0,os.geteuid()) or parent.stat().st_mode & 0o022
            or Path(database).is_symlink()):
        raise ValueError("Unprotected mainnet validator ledger location")
    fd=os.open(database,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0,os.geteuid()) or st.st_mode & 0o077:
            raise ValueError("Unprotected mainnet validator ledger")
    finally:
        os.close(fd)
    connection = sqlite3.connect(database, **kwargs)
    try:
        connection.execute('BEGIN IMMEDIATE')
        names = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        target = (s.network,s.deployment_generation_id,s.signer_index,s.roster_pubkeys[s.signer_index])
        if "mainnet_card_validator_identity" not in names:
            if names:
                raise ValueError("Existing journal is not bound to this mainnet validator")
            connection.execute('CREATE TABLE mainnet_card_validator_identity (network TEXT, generation TEXT,slot INTEGER, pubkey TEXT)')
            connection.execute('INSERT INTO mainnet_card_validator_identity VALUES (?,?,?,?)',target)
        if connection.execute('SELECT * FROM mainnet_card_validator_identity').fetchall() != [target]:
            raise ValueError("Retained validator journal is bound to another signer")
        connection.commit()
        return connection
    except BaseException:
        connection.close()
        raise


def build_app(settings=None):
    s = settings if settings is not None else MainnetCardValidator()
    if type(s) is not MainnetCardValidator:
        raise ValueError("Dedicated mainnet validator required")

    @asynccontextmanager
    async def lifespan(app):
        from .generation_chain_evidence import resolve_generation_chain
        from .native_admin_identity import check_primary_network
        from .mainnet_card_validator_reader import _ReadOnlyProvider
        anchor = load_generation_read_anchor(s,include_mainnet=True)
        native = VaultCardNative.configured(s)
        if s.signer_index not in native.scope.signerIndices or native.scope.schemaVersion != 'solslot.vault-card-release.v2':
            raise ValueError("Exact card release and designated signer required")
        provider = create_chia_provider(ChiaProviderConfig(network='mainnet',primary_url=s.primary_url,fallback_url='https://api.coinset.org',
            primary_required=True,primary_ca_cert_path=s.primary_ca,primary_client_cert_path=s.primary_client_cert,primary_client_key_path=s.primary_client_key))
        await provider.start()
        ledger = None
        try:
            await check_primary_network(provider,'mainnet')
            chain = await resolve_generation_chain(anchor,provider=provider)
            if chain.network != 'mainnet':
                raise ValueError("Production genesis missing")
            observed = await native.from_primary(anchor,provider)
            validator_mint(s,observed.order,anchor)
            load_validator_private_key(s)
            await _ReadOnlyProvider(MainnetCardReaderProfile(s.stripe_account_id,s.deployment_generation_id,s.generation_chain_anchor_hash,Path(s.stripe_restricted_key_file))).account()
            ledger = ValidatorLedger(s.ledger_db_path,_connector=lambda database,**opts: _bound_connection(s,database,**opts))
            if not ledger.healthcheck():
                raise RuntimeError("Validator signature journal unavailable")
            app.state.provider, app.state.ledger = provider, ledger
            yield
        finally:
            if ledger: ledger.close()
            await provider.close()

    app = FastAPI(title='Mainnet card validator',lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
    @app.middleware("http")
    async def local_validator_only(request,call_next):
        # Uvicorn's Unix-domain connection has no IP peer. Reject any TCP route,
        # including localhost and any proxy forwarding an untrusted IP address.
        from starlette.responses import Response
        if request.scope.get("client") is not None:
            return Response(status_code=403)
        return await call_next(request)

    prefix="/v1/generation/vault-card"
    def ledger():
        if not app.state.ledger.healthcheck():
            raise HTTPException(503,'Validator journal unavailable')
        return app.state.ledger

    @app.get(prefix+'/ready')
    async def ready():
        ledger()
        proof=await validator_proof(s,app.state.provider)
        o=proof.evidence.order
        return dict(releaseId=proof.release,purchaseId=o.purchase_id,batchHash=o.batch_hash,reservedCoinIds=list(o.reserved_coin_ids),
                    network=o.network,signerIndex=s.signer_index,validatorPubkey=s.roster_pubkeys[s.signer_index])

    @app.post(prefix+'/reservation')
    async def reservation(request: ReservationRequest):
        return await sign_reservation(s,ledger(),app.state.provider,request)

    @app.post(prefix+'/settlement')
    async def settlement(request: SettlementRequest):
        journal=ledger()
        proof=await validator_proof(s,app.state.provider)
        signature=await sign_current_stripe_settlement(s,journal,request.claim,request.claimHash,proof=proof,provider=app.state.provider)
        return dict(claimHash=request.claim.canonical_hash(),signerIndex=s.signer_index,validatorPubkey=s.roster_pubkeys[s.signer_index],signature=signature)
    return app


async def run():
    """Only accept the service manager's protected local socket, behind the enrolled mTLS proxy."""
    import os
    import socket
    import stat
    import uvicorn
    from pathlib import Path

    with socket.socket(fileno=os.dup(3)) as listener:
        name = listener.getsockname() if listener.family == socket.AF_UNIX else None
        if (not isinstance(name,str) or not Path(name).is_absolute() or Path(name).resolve()!=Path(name)
                or not stat.S_ISSOCK(os.lstat(name).st_mode) or os.lstat(name).st_mode & 0o007
                or os.stat(Path(name).parent).st_mode & 0o022
                or listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)!=1):
            raise RuntimeError("A protected, listening Unix socket is required")
        await uvicorn.Server(uvicorn.Config(build_app(),access_log=False,proxy_headers=False)).serve(sockets=[listener])


if __name__=='__main__':
    import asyncio
    asyncio.run(run())
