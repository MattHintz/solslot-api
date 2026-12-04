"""A real funded and confirmed generation must pin the actual vault program."""

import time
from types import SimpleNamespace

import pytest
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from solslot_puzzles import load_puzzle

from solslot_api import generation_genesis_core as genesis
from solslot_api.generation_customer_context import (
    CustomerRegistrationUnavailable,
    current_customer_launch_bindings,
)
from solslot_api.generation_customer_launch import CustomerLaunchConsent
from solslot_api.generation_index import GenerationIndexReconciler, GenerationIndexStore
from solslot_api.vault_token_custody import HolderReadBindings, NAMES, ORIGINAL, PAID
from tests.test_generation_genesis_core import core
from tests.test_generation_genesis_launch import complete


@pytest.mark.asyncio
@pytest.mark.parametrize("module", (*NAMES, "generation_extension_v1.clsp"))
async def test_confirmed_generation_pin_distinguishes_account_read_sale_and_enrollment(
    core, tmp_path, monkeypatch, module
):
    # Choose the synthetic generation's pool program before issuing its signed
    # genesis bundle. Nothing modifies the reader, compiled puzzles or receipts.
    monkeypatch.setattr(
        genesis,
        "load_puzzle",
        lambda name: load_puzzle(module if name == ORIGINAL else name),
    )
    _, _, built = complete(core)
    assert await core.client.push_tx(built.operation.bundle()) == (
        MempoolInclusionStatus.SUCCESS,
        None,
    )
    await core.sim.farm_block()
    prep = tmp_path / "prep.json"
    prep.write_text(core.prep.model_dump_json(by_alias=True))
    settings = SimpleNamespace(
        network="testnet11",
        deployment_generation_id=core.prep.generation_id,
        generation_preparation_path=str(prep),
        generation_preparation_hash=core.prep.manifest_hash,
    )
    store = GenerationIndexStore(
        str(tmp_path / "index.sqlite"), core.prep.generation_id, "0x" + "23" * 32
    )
    index = GenerationIndexReconciler(built.anchor, store, core.provider)
    with pytest.raises(CustomerRegistrationUnavailable):
        current_customer_launch_bindings(
            settings, index, now=int(time.time()), holder_read=True
        )
    await index.run_once()
    now = int(time.time())
    expected = load_puzzle(module).get_tree_hash()

    def binding(**kwargs):
        return current_customer_launch_bindings(settings, index, now=now, **kwargs)

    if module in NAMES:
        holder = binding(holder_read=True)
        assert isinstance(holder, HolderReadBindings)
        assert holder.vault_module == expected
        with pytest.raises(ValueError, match="original creation bindings"):
            CustomerLaunchConsent(holder, None, "", "", None, None, 0).validate()
        with pytest.raises(CustomerRegistrationUnavailable):
            current_customer_launch_bindings(
                settings, index, now=now + 31, holder_read=True
            )
    else:
        with pytest.raises(ValueError, match="Unsupported token custody"):
            binding(holder_read=True)
    for active, opts in (
        (module == ORIGINAL, {}),
        (module == PAID, {"paid_sale": True}),
    ):
        if active:
            assert binding(**opts).vault_module == expected
        else:
            with pytest.raises(CustomerRegistrationUnavailable):
                binding(**opts)
    with pytest.raises(
        CustomerRegistrationUnavailable, match="conflicting custody scope"
    ):
        binding(holder_read=True, paid_sale=True)
