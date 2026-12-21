from unittest.mock import Mock, AsyncMock
from types import SimpleNamespace as NS
from fastapi import HTTPException
import pytest

from solslot_api import customer_committee as cc, holder_fee as fee
from solslot_api.protocol_submission import ProtocolSubmissionError

@pytest.mark.asyncio
@pytest.mark.parametrize('case,tag', [
 ('attach','link'),('endpoint','node'),('cost','check'),('invalid-proof','check'),
 ('blocked','check'),('node-changed','node'),('receipt-moved','node'),
 ('original-invalid','original'),('original-changed','original'),
 ('conflict',None),('expensive',None),('transport',None),('unsigned',None)])
async def test_private_status_without_any_hand_off(case,tag,monkeypatch):
    assert hasattr(fee,'FeeReviewHeld')
    runtime=NS(provider=NS(primary=object()),index=NS(anchor=None),clock=lambda:100)
    journal=NS(pending_for=Mock(return_value=None),reserve=Mock(side_effect=AssertionError('must never reserve')))
    board=NS(journal=journal,accepting=True)
    sentinel='private-input-not-for-conveyance'
    original=object()
    proposal=NS(name=lambda:bytes(32))
    monkeypatch.setattr(cc,'build_holder_operation',AsyncMock(return_value=NS(bundle=lambda:original)))
    channel=NS(checked=True,validate=Mock())
    attach=Mock(return_value=proposal)
    offer=NS(attach=attach)
    constructor=Mock(return_value=channel)
    proof={'spendBundleId':'0x'+bytes(32).hex(),'feeMojos':fee.FEE,'quoteHeight':101}
    network=AsyncMock(return_value=proof)
    review=Mock(return_value=NS(reserve_fee=False,removal_amount=1,addition_amount=1))
    monkeypatch.setattr(fee,'_CommitteeQuote',constructor)
    monkeypatch.setattr(fee,'check_network_fee',network)
    monkeypatch.setattr(fee,'admission_conditions',review)
    if case=='attach':attach.side_effect=ValueError(sentinel)
    if case=='endpoint':constructor.side_effect=ValueError(sentinel)
    if case=='cost':network.side_effect=ValueError(sentinel)
    if case=='invalid-proof':network.side_effect=ProtocolSubmissionError(sentinel)
    if case=='blocked':network.side_effect=ProtocolSubmissionError('Chain rejected')
    if case=='node-changed':channel.validate.side_effect=ValueError(sentinel)
    if case=='receipt-moved':proof['feeMojos']+=1
    if case=='original-invalid':review.side_effect=ProtocolSubmissionError(sentinel)
    if case=='original-changed':review.return_value.reserve_fee=True
    if case=='conflict':network.side_effect=fee.QuoteInputUnavailable(sentinel)
    if case=='expensive':network.side_effect=fee.QuoteOverCap(sentinel)
    if case=='transport':network.side_effect=TimeoutError(sentinel)
    if case=='unsigned':
        offer=None
        monkeypatch.setattr(cc,'check_zero_fee',AsyncMock(side_effect=ValueError(sentinel)))
    with pytest.raises(HTTPException) as stop:
        await cc._deliver(board,runtime,None,dict(expiresAt=400),'synthetic','test','fixture',sponsor=offer)
    response=stop.value
    assert response.status_code==(503 if case=='transport' else 409)
    assert response.detail=={'conflict':'VOTE_INPUT_UNAVAILABLE','expensive':'VOTE_NETWORK_PRICE',
           'transport':'VOTE_ADMISSION_UNAVAILABLE','unsigned':'ZERO_FEE_PREFLIGHT_UNAVAILABLE'}.get(case,'VOTE_FEE_PREFLIGHT_UNAVAILABLE')
    assert (response.headers or {})==({'X-Solslot-Vote-Check':tag} if tag else {})
    assert sentinel not in repr(response.headers)
    journal.reserve.assert_not_called()

def test_opaque_tag():
    assert fee.FeeReviewHeld('private-name').stage=='verification'
