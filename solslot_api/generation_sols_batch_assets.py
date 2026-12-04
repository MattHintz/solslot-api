"""Deployment policy for CAT tenders. Price publication, token custody and batch acceptance are separate permissions."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator

Digest = Annotated[StrictStr, Field(pattern=r"^0x[0-9a-f]{64}$")]


class BatchCatAsset(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    asset_id: Digest = Field(alias="assetId")
    decimals: Annotated[StrictInt, Field(ge=0, le=18)]


class BatchCatPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    network: Literal["testnet11"]
    generation_id: Digest = Field(alias="generationId")
    assets: Annotated[tuple[BatchCatAsset, ...], Field(min_length=1, max_length=32)]

    @model_validator(mode="after")
    def distinct_ids(self):
        ids = [a.asset_id for a in self.assets]
        if len(set(ids)) != len(ids) or "0x" + "00" * 32 in [*ids, self.generation_id]:
            raise ValueError(
                "Batch CAT IDs must be unique and all identifiers must be nonzero"
            )
        return self


def configured_batch_cats(settings, pool):
    """Read exact CAT units from an operator-reviewed policy bound to the anchored generation."""
    policy = getattr(settings, "generation_sols_batch_cat_policy", None)
    if policy is None:
        return {}  # Existing oracle or vault-token settings never opt a deployment into batch trading.
    from chia_rs.sized_bytes import bytes32

    if not isinstance(policy, BatchCatPolicy):
        raise ValueError("SOLS_BATCH_CAT_POLICY_INVALID")
    if (
        settings.network != policy.network
        or settings.deployment_generation_id != policy.generation_id
        or bytes32.from_hexstr(policy.generation_id) != pool.generation
    ):
        raise ValueError("SOLS_BATCH_CAT_GENERATION_CHANGED")
    oracle_assets = getattr(settings, "payment_oracle_allowed_cat_asset_ids", ())
    approved = {}
    rules = pool.permanent.permanent_rules
    for entry in policy.assets:
        asset = bytes32.from_hexstr(entry.asset_id)
        if (
            entry.asset_id not in oracle_assets
            or asset in (rules.sols_tail_hash, rules.sgt_tail_hash, bytes32.zeros)
            or asset in approved
        ):
            raise ValueError("SOLS_BATCH_CAT_NOT_APPROVED")
        approved[asset] = entry.decimals
    return approved


def active_batch_cats(settings, pool, routes):
    """Require one active local settlement route per configured CAT with exactly its reviewed units."""
    configured = configured_batch_cats(settings, pool)
    candidates = {}
    for r in routes:
        if (
            r.active == 1
            and r.source_chain_id == pool.generation == r.destination_chain_id
            and r.asset_id == r.remote_asset_id
            and r.asset_id in configured
        ):
            candidates.setdefault(r.asset_id, []).append(r.decimals)
    return {
        asset: decimals
        for asset, decimals in configured.items()
        if candidates.get(asset) == [decimals]
    }


def require_batch_tender(asset, active, price):
    from chia_rs.sized_bytes import bytes32

    expected_id = bytes32.zeros if asset is None else asset
    expected_decimals = 12 if asset is None else active.get(asset)
    if (
        expected_decimals is None
        or price.asset_id != expected_id
        or price.asset_decimals != expected_decimals
    ):
        raise ValueError("BATCH_PAYMENT_ASSET_PRICE_OR_ROUTE_CHANGED")
