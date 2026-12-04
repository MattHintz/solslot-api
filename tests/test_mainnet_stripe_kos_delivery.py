"""Test exact execution identity for production and immutable earlier deliveries."""
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock, call, sentinel

import pytest
from chia_rs.sized_bytes import bytes32

from solslot_api.kos_exact_execution import (
    ExactExecutionAction, ExactExecutionRequest, delivery_execution_claim,
)
from solslot_api.protocol_submission import ProtocolSubmissionError
from solslot_api.stripe_delivery_worker import StripeDeliveryWorker, StripeDeliveryManualReview


def identity(byte):
    return bytes32(bytes([byte]) * 32)


def setup(network="mainnet", rail="stripe"):
    req = ExactExecutionRequest(ExactExecutionAction.DELIVER, identity(1), identity(2), identity(3), ())
    op = SimpleNamespace(purchase_id=req.purchase_id.hex(), receipt_hash=req.claim_hash.hex(), payment_rail=rail)
    worker = object.__new__(StripeDeliveryWorker)
    worker.settings = SimpleNamespace(network=network)
    worker.exact_executor = SimpleNamespace(dispatch=AsyncMock(return_value={"accepted": True}))
    return worker, op, req


@pytest.mark.asyncio
async def test_receipt_and_delivery_are_distinct_without_altering_signed_bytes():
    worker, op, req = setup()
    assert await worker._dispatch_retained_delivery(op, req, sentinel.sealed_bundle) == {"accepted": True}
    expected = replace(req, claim_hash=delivery_execution_claim(req.claim_hash))
    assert expected.claim_hash != req.claim_hash
    worker.exact_executor.dispatch.assert_awaited_once_with(expected, sentinel.sealed_bundle)


@pytest.mark.asyncio
async def test_legacy_journal_replays_only_exact_original_request_and_native_bundle():
    worker, op, req = setup()
    worker.exact_executor.dispatch.side_effect = [
        ProtocolSubmissionError("existing", code="KOS_EXISTING_EXECUTION"), {"accepted": True}
    ]
    assert await worker._dispatch_retained_delivery(op, req, sentinel.sealed_bundle) == {"accepted": True}
    assert worker.exact_executor.dispatch.await_args_list == [
        call(replace(req, claim_hash=delivery_execution_claim(req.claim_hash)), sentinel.sealed_bundle),
        call(req, sentinel.sealed_bundle),
    ]


@pytest.mark.asyncio
async def test_other_rejections_and_timeouts_never_select_old_identity():
    for error in (ProtocolSubmissionError("fee mismatch"), TimeoutError("lost connection")):
        worker, op, req = setup()
        worker.exact_executor.dispatch.side_effect = error
        with pytest.raises(type(error)):
            await worker._dispatch_retained_delivery(op, req, sentinel.sealed_bundle)
        assert worker.exact_executor.dispatch.await_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("field,value", [
    ("action", ExactExecutionAction.RECEIPT), ("purchase_id", identity(9)), ("claim_hash", identity(8))
])
async def test_mismatched_retained_stripe_record_cannot_dispatch(field, value):
    worker, op, req = setup()
    with pytest.raises(StripeDeliveryManualReview):
        await worker._dispatch_retained_delivery(op, replace(req, **{field: value}), sentinel.sealed_bundle)
    worker.exact_executor.dispatch.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("network,rail", [("testnet11", "stripe"), ("mainnet", "base_usdc")])
async def test_existing_network_and_payment_handlers_keep_their_original_identity(network, rail):
    worker, op, req = setup(network, rail)
    await worker._dispatch_retained_delivery(op, req, sentinel.sealed_bundle)
    worker.exact_executor.dispatch.assert_awaited_once_with(req, sentinel.sealed_bundle)
