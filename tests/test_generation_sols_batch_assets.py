"""Synthetic asset IDs and isolated test oracle signatures only."""

import json
from types import SimpleNamespace as NS
import pytest
from pydantic import ValidationError
from chia.types.blockchain_format.program import Program
from chia_rs import AugSchemeMPL
from chia_rs.sized_bytes import bytes32
from solslot_api.generation_sols_batch_assets import (
    BatchCatPolicy,
    configured_batch_cats,
    active_batch_cats,
    require_batch_tender,
)
from solslot_api.generation_sols_batch_validators import generation_settings
from solslot_api.generation_sols_batch_observer import GenerationSolsBatchObserver
from solslot_api.payment_quotes import SNAPSHOT_SCHEMA
from solslot_puzzles.payment_artifacts_v2 import (
    OracleObservationV1,
    build_oracle_round,
    oracle_operator_set_root,
    oracle_round_signature_message,
    oracle_round_to_json,
)


def bh(n):
    return bytes32(bytes([n]) * 32)


def hx(b):
    return "0x" + b.hex()


G, A, S, T = map(bh, (1, 2, 3, 4))
POOL = NS(
    generation=G, permanent=NS(permanent_rules=NS(sols_tail_hash=S, sgt_tail_hash=T))
)


def document():
    return dict(
        network="testnet11",
        generationId=hx(G),
        assets=[dict(assetId=hx(A), decimals=3)],
    )


def settings(doc=True):
    return NS(
        network="testnet11",
        deployment_generation_id=hx(G),
        generation_preparation_path="",
        generation_preparation_hash="",
        generation_chain_anchor_path="",
        generation_chain_anchor_hash="",
        generation_sols_batch_cat_policy=BatchCatPolicy.model_validate(document())
        if doc
        else None,
        payment_oracle_allowed_cat_asset_ids=[hx(A)],
    )


def route(**changes):
    return NS(
        **{
            **dict(
                active=1,
                source_chain_id=G,
                destination_chain_id=G,
                asset_id=A,
                remote_asset_id=A,
                decimals=3,
            ),
            **changes,
        }
    )


@pytest.mark.parametrize(
    "change",
    [
        "zero",
        "ticker",
        "erc20",
        "generation",
        "mainnet",
        "decimal",
        "boolean",
        "numeric_string",
        "duplicate",
        "extra",
    ],
)
def test_strict_configuration(change):
    d = document()
    a = d["assets"][0]
    if change == "zero":
        a["assetId"] = hx(bytes32.zeros)
    if change == "ticker":
        a["assetId"] = "wUSDT"
    if change == "erc20":
        a["assetId"] = "0x" + "33" * 20
    if change == "generation":
        d["generationId"] = hx(bytes32.zeros)
    if change == "mainnet":
        d["network"] = "mainnet"
    if change == "decimal":
        a["decimals"] = 19
    if change == "boolean":
        a["decimals"] = True
    if change == "numeric_string":
        a["decimals"] = "3"
    if change == "duplicate":
        d["assets"].append(a.copy())
    if change == "extra":
        a["approval"] = True
    with pytest.raises(ValidationError):
        BatchCatPolicy.model_validate(d)


def test_owner_scoped_environment_settings(monkeypatch):
    from solslot_api.config import Settings
    from solslot_api.validator_settings import ValidatorSettings
    from pydantic import TypeAdapter

    # Inspect the actual coordinator and independently prefixed validator schemas.
    for cls, prefix in (
        (Settings, "SOLSLOT_"),
        (ValidatorSettings, "SOLSLOT_VALIDATOR_"),
    ):
        assert cls.model_config["env_prefix"] == prefix
        assert cls.model_fields["generation_sols_batch_cat_policy"].default is None
        parsed = TypeAdapter(
            cls.model_fields["generation_sols_batch_cat_policy"].annotation
        ).validate_json(json.dumps(document()))
        assert parsed == BatchCatPolicy.model_validate(document())
    monkeypatch.setenv(
        "SOLSLOT_GENERATION_SOLS_BATCH_CAT_POLICY", json.dumps(document())
    )
    assert Settings(
        _env_file=None
    ).generation_sols_batch_cat_policy == BatchCatPolicy.model_validate(document())
    assert (
        generation_settings(settings()).generation_sols_batch_cat_policy
        == settings().generation_sols_batch_cat_policy
    )


@pytest.mark.parametrize(
    "condition",
    [
        "default",
        "other_generation",
        "other_anchor",
        "other_network",
        "no_oracle",
        "sols",
        "sgt",
    ],
)
def test_policy_cannot_inherit_price_or_custody_authority(condition):
    s = settings()
    pool = POOL
    if condition == "default":
        s.generation_sols_batch_cat_policy = None
        s.vault_token_cats = {hx(A): "Stablecoin"}
        assert configured_batch_cats(s, pool) == {}
        return
    if condition == "other_generation":
        s.deployment_generation_id = hx(bh(8))
    if condition == "other_anchor":
        pool = NS(generation=bh(8), permanent=POOL.permanent)
    if condition == "other_network":
        s.network = "mainnet"
    if condition == "no_oracle":
        s.payment_oracle_allowed_cat_asset_ids = []
    if condition in ("sols", "sgt"):
        v = S if condition == "sols" else T
        d = document()
        d["assets"][0]["assetId"] = hx(v)
        s.generation_sols_batch_cat_policy = BatchCatPolicy.model_validate(d)
        s.payment_oracle_allowed_cat_asset_ids = [hx(v)]
    with pytest.raises(ValueError):
        configured_batch_cats(s, pool)


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [route(active=0)],
        [route(decimals=6)],
        [route(asset_id=bh(9))],
        [route(remote_asset_id=bh(9))],
        [route(destination_chain_id=bh(9))],
        [route(source_chain_id=bh(9))],
        [route(), route()],
        [route(), route(decimals=6)],
    ],
)
def test_unknown_inactive_foreign_or_ambiguous_catalog_and_settlement_are_closed(rows):
    for s in (settings(), generation_settings(settings())):
        active = active_batch_cats(s, POOL, rows)
        assert active == {}
        with pytest.raises(ValueError):
            require_batch_tender(A, active, NS(asset_id=A, asset_decimals=3))
        require_batch_tender(
            None, active, NS(asset_id=bytes32.zeros, asset_decimals=12)
        )


def test_reconstructed_settlement_requires_matching_independent_policy_and_units():
    coordinator = settings()
    signer = generation_settings(settings())
    signer.payment_oracle_allowed_cat_asset_ids = []
    active = active_batch_cats(coordinator, POOL, [route()])
    assert active == {A: 3}
    for token, dec in ((A, 6), (bh(5), 3), (bytes32.zeros, 12)):
        with pytest.raises(ValueError):
            require_batch_tender(A, active, NS(asset_id=token, asset_decimals=dec))
    require_batch_tender(A, active, NS(asset_id=A, asset_decimals=3))
    with pytest.raises(ValueError):
        active_batch_cats(signer, POOL, [route()])
    assert active_batch_cats(generation_settings(settings()), POOL, [route()]) == active


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "expired",
        "duplicate",
        "wrong_mint_roster",
        "tampered",
        "wrong_decimals",
        "other_asset",
    ],
)
def test_exact_route_only_appears_with_live_two_signature_asset_specific_price(
    tmp_path, fault
):
    keys = tuple(AugSchemeMPL.key_gen(bytes([n]) * 32) for n in (31, 32, 33))
    pubs = [bytes(k.get_g1()) for k in keys]
    now = 1500
    asset = bh(17) if fault == "other_asset" else A
    decimals = 6 if fault == "wrong_decimals" else 3
    obs = tuple(
        OracleObservationV1(bh(n), asset, decimals, 100, now - 10, now + 60, bh(n + 3))
        for n in (50, 51)
    )
    r = build_oracle_round(
        network="testnet11",
        sequence=4,
        asset_id=asset,
        asset_decimals=decimals,
        operator_set_root=oracle_operator_set_root(tuple(pubs)),
        observations=obs,
    )
    msg = oracle_round_signature_message(r.round_hash)
    sigs = [
        dict(signerIndex=i, signature=hx(bytes(AugSchemeMPL.sign(keys[i], msg))))
        for i in (0, 1)
    ]
    if fault == "duplicate":
        sigs[1] = sigs[0].copy()
    if fault == "tampered":
        sigs[0]["signature"] = sigs[1]["signature"]
    path = tmp_path / "snapshot.json"
    path.write_text(
        json.dumps(
            dict(
                schema=SNAPSHOT_SCHEMA,
                generatedAt=now,
                rounds=[dict(round=oracle_round_to_json(r), signatures=sigs)],
            )
        )
    )
    s = settings()
    s.payment_oracle_rounds_path = str(path)
    s.payment_oracle_operator_pubkeys = list(map(hx, pubs))
    # Only the curried inventory binding changes when testing a different minted price roster.
    minted = list(reversed(pubs)) if fault == "wrong_mint_roster" else pubs
    binding = Program.to([0] * 7 + [minted])
    inv = NS(inner=Program.to(1).curry(binding))
    observer = GenerationSolsBatchObserver(None, None, None, None, s)
    active = active_batch_cats(s, POOL, [route()])
    prices = observer.price_catalog(
        inv, active, 120, now + 61 if fault == "expired" else now
    )
    assert (hx(A) in prices) == (fault == "none")
