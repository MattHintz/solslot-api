"""Moving-tip reserve admission uses synchronized ancestry, exact coins and fresh native fees."""
import asyncio
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock
from hashlib import sha256
import pytest
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from solslot_api.holder_cash import CashUnavailable
from solslot_api.holder_cash_journal import hx
from solslot_api.holder_reserve_chain import anchored_read, require_descendant, check_inputs
from solslot_api.holder_reserve_collect import FundingReader
from solslot_api.coinset_client import CoinsetClient
from solslot_api import holder_reserve_chain, holder_reserve_collect
from solslot_api import protocol_admission

def digest(k):return bytes32(sha256(str(k).encode()).digest())
def hashes(k):return k,digest(k)
def header(k):return {"success":True,"block_record":{"height":k,"header_hash":hx(digest(k)),"prev_hash":hx(digest(k-1))}}
async def headers(key):
    return next(header(i) for i in range(1,50) if hx(digest(i))==key)

@pytest.mark.asyncio
async def test_advance_during_work_rechecks_only_mutable_inputs(monkeypatch):
    peaks=AsyncMock(side_effect=[hashes(10),hashes(12),hashes(12)]);monkeypatch.setattr(holder_reserve_chain,"_primary_peak",peaks)
    n=NS(get_block_record_primary=AsyncMock(side_effect=headers));check=AsyncMock(side_effect=[None,12])
    assert await anchored_read(n,hashes(9),check)==hashes(12)
    assert [c.args[0] for c in check.await_args_list]==[10,12]
    assert [c.args[0] for c in n.get_block_record_primary.await_args_list]==[hx(digest(i)) for i in (10,12,11)]

@pytest.mark.asyncio
@pytest.mark.parametrize("bad",["same-height-fork","shorter","lower-fork","broken-ancestor","missing","wrong-height","rpc-false","bound","invalid-hash"])
async def test_reject_noncanonical_or_unknown_tip(bad):
    start,end=hashes(10),hashes(12);h=header(12)
    if bad=="same-height-fork":end=10,digest(123)
    if bad=="shorter":end=hashes(9)
    if bad=="bound":end=hashes(45)
    if bad=="lower-fork":start=10,digest(123);method=headers
    else:
        if bad=="broken-ancestor":h["block_record"]["header_hash"]=hx(digest(99))
        if bad=="missing":h.pop("block_record")
        if bad=="wrong-height":h["block_record"]["height"]=True
        if bad=="rpc-false":h["success"]=False
        if bad=="invalid-hash":h["block_record"]["prev_hash"]="garbage"
        async def method(_):return h
    with pytest.raises(CashUnavailable):await require_descendant(NS(get_block_record_primary=method),start,end)

@pytest.mark.asyncio
@pytest.mark.parametrize("fault",["spent","mempool","mistimed","moved","pool","unknown-pending","missing","funding-height"])
async def test_exact_authorities_deed_leaf_still_required(monkeypatch,fault):
    a=Coin(digest(1),digest(2),uint64(10));b=Coin(digest(3),digest(4),uint64(870000))
    records={c.name():{"coin":c.to_json_dict(),"spent":False,"spent_block_index":0,"confirmed_block_index":8} for c in (a,b)}
    rb=records[b.name()]
    if fault=="spent":rb.update(spent=True,spent_block_index=9)
    if fault=="mistimed":rb["confirmed_block_index"]=11
    if fault=="funding-height":rb["confirmed_block_index"]=7
    if fault=="moved":rb["coin"]=a.to_json_dict()
    if fault=="missing":records.pop(b.name())
    async def coin(k):return records.get(bytes32.from_hexstr(k))
    result={"mempool":True,"unknown-pending":None}.get(fault,False)
    node=NS(get_coin_record_by_name_primary=coin,get_pending_spends_primary=AsyncMock(return_value=result))
    e=NS(current_records=(NS(confirmed_height=8,spent_height=0),))
    monkeypatch.setattr(holder_reserve_chain,"current_evidence_unchanged",AsyncMock(return_value=fault!="pool"))
    with pytest.raises((CashUnavailable,ValueError)):await check_inputs(node,e,[(a.name(),8),(b.name(),8)],10,pending_ids={b.name()})

@pytest.mark.asyncio
async def test_repeat_record_cache_lives_for_one_governance_replay():
    c=Coin(digest(1),digest(2),uint64(1));raw={"coin":c.to_json_dict(),"confirmed_block_index":4,"spent_block_index":7,"spent":True}
    n=NS(get_coin_record_by_name_primary=AsyncMock(return_value=raw))
    r=FundingReader(n,10)
    for _ in range(8):assert (await r.get_coin_record_by_name(c.name())).spent
    assert n.get_coin_record_by_name_primary.await_count==1
    with pytest.raises(CashUnavailable):await FundingReader(n,6).get_coin_record_by_name(c.name())
    assert n.get_coin_record_by_name_primary.await_count==2

@pytest.mark.asyncio
@pytest.mark.parametrize("reply",[{},{"success":False,"mempool_items":[]},{"success":True},{"success":True,"mempool_items":{}},{"success":True,"mempool_items":[]},{"success":True,"mempool_items":[{}]}])
async def test_primary_pending_query_requires_explicit_valid_response(reply):
    n=NS(_post=AsyncMock(return_value=reply))
    if reply.get("success") is True and isinstance(reply.get("mempool_items"),list):
        assert await CoinsetClient.has_pending_spends(n,hx(digest(1))) is bool(reply["mempool_items"])
    else:
        with pytest.raises(ValueError):await CoinsetClient.has_pending_spends(n,hx(digest(1)))

@pytest.mark.asyncio
async def test_continued_advances_or_fee_height_mismatch_require_new_check(monkeypatch):
    n=NS(get_block_record_primary=headers)
    monkeypatch.setattr(holder_reserve_chain,"_primary_peak",AsyncMock(side_effect=list(map(hashes,[9,10,11,12]))))
    with pytest.raises(CashUnavailable):await anchored_read(n,hashes(9),AsyncMock(return_value=None))
    monkeypatch.setattr(holder_reserve_chain,"_primary_peak",AsyncMock(return_value=hashes(10)))
    with pytest.raises(CashUnavailable):await anchored_read(n,hashes(10),AsyncMock(return_value=9))

@pytest.mark.asyncio
@pytest.mark.parametrize("fee,used,expected",[(0,0,True),(1,0,False),(0,99,False),(-1,0,False),(True,0,False)])
async def test_zero_fee_admitted_only_when_signed_cost_fits(monkeypatch,fee,used,expected):
    now=2000;monkeypatch.setattr(protocol_admission,"time",NS(time=lambda:now))
    monkeypatch.setattr(holder_reserve_collect,"admission_conditions",lambda *_:NS(cost=20,height_absolute=0,seconds_absolute=0,before_height_absolute=None,before_seconds_absolute=None,spends=[]))
    q={"full_node_synced":True,"peak_height":12,"mempool_size":used,"mempool_max_size":100,
       "last_peak_timestamp":now-1,"node_time_utc":now,"target_times":[300],"estimates":[fee]}
    node=NS(get_fee_estimate=AsyncMock(return_value=q))
    op=holder_reserve_collect.zero_fee_height(node,NS(to_json_dict=dict))
    if expected:assert await op==12
    else:
        with pytest.raises(CashUnavailable):await op
    assert node.get_fee_estimate.await_args.kwargs["require_primary"] is True
