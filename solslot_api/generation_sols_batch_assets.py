"""Deployment policy for CAT tenders. Price publication, token custody and batch acceptance are separate permissions."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator

Digest = Annotated[StrictStr, Field(pattern=r"^0x[0-9a-f]{64}$")]


# The policy reader also recognizes historical deployments. Only the three
# reviewed local CATs below are eligible for new Mainnet batch settlements.
MAINNET_SOLS_TENDERS = frozenset({
    "0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e",  # Ethereum USDC
    "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",  # Base USDC
    "0x634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c",  # Ethereum USDT
})


MAINNET_BATCH_CAT_IDS = MAINNET_SOLS_TENDERS | {
    "0xae1536f56760e471ad85ead45f00d680ff9cca73b8cc3407be778f1c0c606eac",  # Bytecash
}


class BatchCatAsset(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    asset_id: Digest = Field(alias="assetId")
    decimals: Annotated[StrictInt, Field(ge=0, le=18)]


class BatchCatPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    network: Literal["testnet11", "mainnet"]
    generation_id: Digest = Field(alias="generationId")
    assets: Annotated[tuple[BatchCatAsset, ...], Field(min_length=1, max_length=32)]

    @model_validator(mode="after")
    def distinct_ids(self):
        ids = [a.asset_id for a in self.assets]
        if len(set(ids)) != len(ids) or "0x" + "00" * 32 in [*ids, self.generation_id]:
            raise ValueError(
                "Batch CAT IDs must be unique and all identifiers must be nonzero"
            )
        if self.network == "mainnet" and any(
            asset.asset_id not in MAINNET_BATCH_CAT_IDS or asset.decimals != 3 for asset in self.assets
        ):
            raise ValueError("Mainnet batch CATs require exact approved asset IDs and precision")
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
    if settings.network == "mainnet":
        from chia.types.blockchain_format.program import Program
        from solslot_puzzles.protocol_statutes_v1 import BridgeRoute

        from .sunnymeade_issuance.mint_preflight import GENERATION
        if settings.deployment_generation_id != GENERATION:
            return {}
        # A local settlement CAT is distinct from the EVM deposit or bridge
        # receipt. Reject shadow routes sharing either the route ID or asset.
        records = tuple(routes)
        if any(type(row) is not BridgeRoute for row in records):
            return {}
        result = {}
        for asset, precision in configured.items():
            if "0x" + asset.hex() not in MAINNET_SOLS_TENDERS or precision != 3:
                continue
            key = Program.to([b"SOLSLOT_SUNNYMEADE_LOCAL_CAT_V1", pool.generation, asset]).get_tree_hash()
            exact = BridgeRoute(key, pool.generation, pool.generation, asset, asset, precision, 1)
            peers = [row for row in records if row.route_id == key or row.asset_id == asset]
            if (peers == [exact] and type(peers[0].active) is int
                    and type(peers[0].decimals) is int):
                result[asset] = precision
        return result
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
