"""Configuration owned exclusively by an isolated validator signer."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Literal, Any

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from .generation_sols_batch_assets import BatchCatPolicy


MAX_IDENTITY_PROOF_AGE_SECONDS = 7 * 24 * 60 * 60

_HEX32_RE = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_PUBKEY_RE = re.compile(r"^(0x)?[0-9a-fA-F]{96}$")


class ValidatorSettings(BaseSettings):
    """Fail-closed signer settings.

    The signer uses a dedicated prefix and intentionally does not read an env
    file. Systemd supplies non-secret configuration and a path to a credential
    file; the seed itself never enters the process environment.
    """

    model_config = SettingsConfigDict(
        env_prefix="SOLSLOT_VALIDATOR_",
        env_file=None,
        extra="ignore",
    )

    deployment_environment: Literal["staging-alpha", "production-alpha"] | None = None

    signer_index: int = Field(..., ge=0, le=2)
    seed_file: str
    ledger_db_path: str = "./state/validator_signatures_v2.db"
    public_artifact_path: str = "./state/public_artifact_v4.json"
    release_metadata_path: str = "./release.json"
    identity_deployment_amendment_path: str = ""
    identity_deployment_artifact_path: str = ""
    identity_deployment_plan_hash: str = ""
    identity_network_amendment_path: str = ""
    identity_network_artifact_path: str = ""
    identity_network_plan_hash: str = ""

    vault_card_settlement_enabled: bool = False
    vault_card_reservations_enabled: bool = False
    vault_card_release_file: str = ''
    vault_card_release_sha256: str = Field(default='', pattern=r'^(|0x[0-9a-f]{64})$')
    vault_bank_approved_scope_sha256: str = Field(default='', pattern=r'^(|0x[0-9a-f]{64})$')
    generation_sols_batch_enabled:bool=False
    generation_sols_batch_cat_policy: BatchCatPolicy | None = None
    payment_oracle_allowed_cat_asset_ids: list[str] = Field(default_factory=list)
    generation_customer_identity_enabled:bool=False
    generation_customer_identity_recovery_enabled:bool=False
    generation_customer_purchase_atomic_enabled: bool = False
    generation_customer_purchase_enabled:bool=False
    generation_customer_purchase_issuer_enabled:bool=False
    generation_customer_purchase_issuer_key_path:str=''
    generation_customer_purchase_policy_path:str=''
    generation_customer_purchase_policy_hash:str=Field(default='',pattern=r'^(|0x[0-9a-f]{64})$')
    generation_customer_purchase_prior_policy_path:str=''
    generation_customer_purchase_prior_policy_hash:str=Field(default='',pattern=r'^(|0x[0-9a-f]{64})$')
    generation_customer_purchase_cutover_path: str = ''
    generation_customer_purchase_cutover_hash: str = Field(default='',pattern=r'^(|0x[0-9a-f]{64})$')
    generation_customer_identity_recovery_expires_at:int=Field(default=0,ge=0)
    generation_customer_identity_profile_path:str=''
    generation_customer_identity_profile_hash:str=Field(default='', pattern=r'^(|0x[0-9a-f]{64})$')
    deployment_generation_id:str|None=Field(default=None,pattern=r'^0x[0-9a-f]{64}$')
    generation_preparation_path:str|None=None
    generation_preparation_hash:str|None=None
    generation_chain_anchor_path:str|None=None
    generation_chain_anchor_hash:str|None=None
    generation_primary_url:str|None=None
    generation_primary_ca_cert_path:str|None=None
    generation_primary_client_cert_path:str|None=None
    generation_primary_client_key_path:str|None=None
    generation_primary_readonly_gateway:bool=False

    network: Literal["testnet11", "mainnet"] = "testnet11"
    coinset_base_url: str = "https://testnet11.api.coinset.org"
    evm_rpc_url: str
    evm_chain_id: int = 11155111
    enrollment_activation: dict[str, Any] | None = None
    evm_min_confirmations: int = Field(12, ge=12, le=12)
    proof_max_age_seconds: int = Field(MAX_IDENTITY_PROOF_AGE_SECONDS, ge=3600, le=MAX_IDENTITY_PROOF_AGE_SECONDS)
    claim_clock_skew_seconds: int = Field(90, ge=10, le=300)

    bridge_policy_hash: str
    roster_pubkeys: list[str] = Field(min_length=3, max_length=3)
    evm_forwarder_address: str
    evm_verifier_adapter_address: str
    evm_attestation_emitter_address: str
    credential_policy_version: int = Field(2, ge=2)
    base_sepolia_rpc_url: str = ""
    base_sepolia_spoke_address: str = ""
    base_sepolia_usdc_address: str = ""
    base_return_puzzle_hash: str = ""
    base_sepolia_min_confirmations: int = Field(12, ge=12, le=100)
    stripe_settlement_enabled: bool = False
    stripe_account_id: str = ""
    stripe_mode: Literal["test", "live"] = "test"
    stripe_restricted_key_file: str = ""
    stripe_api_url: str = "https://api.stripe.com"

    @field_validator("evm_chain_id", mode="before")
    @classmethod
    def _enrollment_chain(cls, value: Any) -> int:
        # BaseSettings receives numeric environment values as text.
        if isinstance(value, str) and value in ("11155111", "84532", "8453"):
            return int(value)
        if type(value) is int and value in (11155111, 84532, 8453):
            return value
        raise ValueError("enrollment chain must be Ethereum Sepolia or an explicitly selected Base deployment")

    @field_validator("bridge_policy_hash")
    @classmethod
    def _hex32(cls, value: str) -> str:
        if not _HEX32_RE.fullmatch(value):
            raise ValueError("bridge_policy_hash must be a 32-byte hex value")
        return "0x" + value.removeprefix("0x").lower()

    @field_validator("roster_pubkeys")
    @classmethod
    def _pubkeys(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for value in values:
            if not _PUBKEY_RE.fullmatch(value):
                raise ValueError("roster_pubkeys entries must be 48-byte hex values")
            normalized.append("0x" + value.removeprefix("0x").lower())
        if len(set(normalized)) != 3:
            raise ValueError("roster_pubkeys must contain three distinct keys")
        return normalized

    @field_validator(
        "evm_forwarder_address",
        "evm_verifier_adapter_address",
        "evm_attestation_emitter_address",
    )
    @classmethod
    def _address(cls, value: str) -> str:
        if not _ADDRESS_RE.fullmatch(value):
            raise ValueError("EVM addresses must be 0x-prefixed 20-byte values")
        return value.lower()

    @model_validator(mode="after")
    def _permit_deployment(self) -> "ValidatorSettings":
        if self.network == 'mainnet':
            if self.generation_sols_batch_enabled:
                evidence = (self.deployment_generation_id, self.generation_primary_url,
                            self.generation_chain_anchor_path, self.generation_chain_anchor_hash,
                            self.generation_preparation_path, self.generation_preparation_hash,
                            self.generation_sols_batch_cat_policy)
                if (self.generation_primary_readonly_gateway
                        or not all(evidence) or self.enrollment_activation is not None
                        or self.generation_sols_batch_cat_policy.network != self.network
                        or self.generation_sols_batch_cat_policy.generation_id != self.deployment_generation_id
                        or not Path(self.ledger_db_path).is_absolute()
                        or any(getattr(self, k) for k in type(self).model_fields
                               if k.endswith('_enabled') and k != 'generation_sols_batch_enabled')):
                    raise ValueError('Mainnet batch signing requires independent mainnet generation evidence and ledger')
                return self
            if (not self.generation_customer_identity_enabled or self.enrollment_activation is not None
                    or self.generation_primary_readonly_gateway or self.coinset_base_url == 'https://testnet11.api.coinset.org'
                    or not all((self.generation_primary_ca_cert_path, self.generation_primary_client_cert_path,
                                self.generation_primary_client_key_path))
                    or any(getattr(self,k) for k in type(self).model_fields if k.endswith('_enabled')
                        and k not in {'generation_customer_identity_enabled', 'generation_customer_identity_recovery_enabled'})):
                raise ValueError('Mainnet validator requires the isolated current identity signer and Mainnet native reader')
        if self.vault_card_settlement_enabled and (self.network!='testnet11' or self.stripe_mode!='test'
                or self.stripe_settlement_enabled or not self.generation_customer_identity_enabled
                or not all((self.vault_card_release_file,self.vault_card_release_sha256,self.stripe_restricted_key_file,self.stripe_account_id))):
            raise ValueError("Private card signing requires independent current Testnet authority")
        if self.generation_customer_identity_recovery_enabled and not self.generation_customer_identity_enabled:
            raise ValueError('identity signature recovery requires the current identity boundary')
        if self.generation_customer_identity_recovery_enabled and not self.generation_customer_identity_recovery_expires_at:
            raise ValueError('identity signature recovery requires a finite expiry')
        if self.generation_primary_readonly_gateway:
            from .generation_primary_reader import PRIMARY_READER_URL
            if (not (self.generation_customer_identity_enabled or self.generation_customer_purchase_enabled)
                    or self.generation_primary_url != PRIMARY_READER_URL
                    or not self.generation_primary_ca_cert_path
                    or self.generation_primary_client_cert_path
                    or self.generation_primary_client_key_path):
                raise ValueError('private native reader must use its exact TLS and generation boundary')
        if bool(self.generation_customer_purchase_cutover_path)!=bool(self.generation_customer_purchase_cutover_hash):
            raise ValueError('checkout cutover requires both its path and hash')
        if bool(self.generation_customer_purchase_prior_policy_path)!=bool(self.generation_customer_purchase_prior_policy_hash):
            raise ValueError('prior purchase policy requires both its path and hash')
        if self.generation_customer_purchase_enabled:
            if (not self.generation_customer_identity_enabled or self.enrollment_activation is not None
                    or not all((self.generation_customer_purchase_policy_path,self.generation_customer_purchase_policy_hash))):
                raise ValueError('current purchase signing requires the current identity boundary and frozen finite issuer policy')
        if self.generation_customer_purchase_issuer_enabled and (
                not self.generation_customer_purchase_enabled or self.signer_index!=2
                or not self.generation_customer_purchase_issuer_key_path.startswith('/run/')):
            raise ValueError('finite issuer forwarding requires private signer two and its fixed runtime credential')
        if self.generation_customer_identity_enabled:
            if (self.enrollment_activation is not None or self.evm_chain_id != 8453
                    or not all((self.deployment_generation_id, self.generation_preparation_path,
                        self.generation_preparation_hash, self.generation_chain_anchor_path,
                        self.generation_chain_anchor_hash, self.generation_primary_url,
                        self.generation_customer_identity_profile_path,
                        self.generation_customer_identity_profile_hash))):
                raise ValueError('current identity signer requires an exact profile and independent native generation source')
            return self
        if self.enrollment_activation is None:
            if self.evm_chain_id != 11155111:
                # This is only a completeness check. Startup and every identity
                # sign request authenticate the full Chia amendment history.
                evidence = (self.identity_deployment_amendment_path, self.identity_deployment_artifact_path,
                            self.identity_deployment_plan_hash, self.identity_network_amendment_path,
                            self.identity_network_artifact_path, self.identity_network_plan_hash)
                if self.evm_chain_id != 8453 or not all(evidence):
                    raise ValueError("Base enrollment requires complete activation evidence")
            return self
        from solslot_puzzles.enrollment_activation import validate_enrollment_activation
        value = self.enrollment_activation
        if self.evm_chain_id not in (84532, 8453) or self.deployment_environment is None:
            raise ValueError("permit signer requires an explicit alpha environment and Base deployment")
        try:
            checked = validate_enrollment_activation(value, source_shas=value["sourceShas"],
                ceremony_id=value["deploymentId"], emitter=self.evm_attestation_emitter_address,
                validator_pubkeys=[bytes.fromhex(k[2:]) for k in self.roster_pubkeys],
                environment=self.deployment_environment)
        except (KeyError, TypeError) as exc:
            raise ValueError("permit signer activation evidence is incomplete") from exc
        if checked["bridgePolicyHash"] != self.bridge_policy_hash or checked["evmChainId"] != self.evm_chain_id:
            raise ValueError("permit signer bridge policy or identity chain differs from activation")
        self.enrollment_activation = checked
        return self

    @model_validator(mode="after")
    def _https_endpoints(self) -> "ValidatorSettings":
        if not self.coinset_base_url.startswith("https://"):
            raise ValueError("coinset_base_url must use HTTPS")
        if not self.evm_rpc_url.startswith("https://"):
            raise ValueError("evm_rpc_url must use HTTPS")
        if self.base_sepolia_rpc_url and not self.base_sepolia_rpc_url.startswith(
            "https://"
        ):
            raise ValueError("base_sepolia_rpc_url must use HTTPS")
        if not self.stripe_api_url.startswith("https://"):
            raise ValueError("stripe_api_url must use HTTPS")
        for value, label in (
            (self.base_sepolia_spoke_address, "base_sepolia_spoke_address"),
            (self.base_sepolia_usdc_address, "base_sepolia_usdc_address"),
        ):
            if value and not _ADDRESS_RE.fullmatch(value):
                raise ValueError(f"{label} must be a 20-byte EVM address")
        if self.base_return_puzzle_hash and not _HEX32_RE.fullmatch(
            self.base_return_puzzle_hash
        ):
            raise ValueError("base_return_puzzle_hash must be a 32-byte hash")
        if self.base_sepolia_rpc_url and not self.base_return_puzzle_hash:
            raise ValueError(
                "Base settlement requires the reviewed return puzzle hash"
            )
        if self.stripe_settlement_enabled:
            if not self.stripe_account_id.startswith("acct_"):
                raise ValueError(
                    "Stripe settlement requires a configured Stripe account ID"
                )
            if not self.stripe_restricted_key_file:
                raise ValueError(
                    "Stripe settlement requires a restricted read-key file"
                )
        return self


@lru_cache(maxsize=1)
def get_validator_settings() -> ValidatorSettings:
    return ValidatorSettings()


__all__ = ["ValidatorSettings", "get_validator_settings"]
