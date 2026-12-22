"""Test Mainnet registration's new exact ceiling without changing existing grants."""
from dataclasses import replace
from hashlib import sha256
import json

import pytest
from chia.types.blockchain_format.coin import Coin
from chia_rs.sized_ints import uint64

from solslot_api.generation_customer_factory import load_customer_policy
from solslot_api.protocol_submission import ProtocolSubmissionError
from tests.test_customer_priority import bid, fixture
from tests.test_public_registration_funding import public_policy

HIGH = 100_000_000_000
BASE = 1_000_000_000


def _policy(path, cap):
    ident = lambda c: "0x" + c * 64
    doc = public_policy(ident("a"), ident("b"), {ident("1"): 2_000_000},
                        {ident("2"): 1_000_000_000, ident("3"): 9_998_998_000_000}, 100)
    doc["maximumFeeMojos"] = cap
    path.write_text(json.dumps(doc))
    key = "0x" + sha256(path.read_bytes()).hexdigest()
    return load_customer_policy(path, key, ident("a"), now=100, network="mainnet")[0]


def test_cap_requires_reviewed_exact_public_policy(tmp_path):
    path = tmp_path / "policy.json"
    previous = _policy(path, BASE)
    digest = "0x" + sha256(path.read_bytes()).hexdigest()
    current = _policy(path, HIGH)
    assert current == replace(previous, fee_cap_mojos=HIGH)
    with pytest.raises(ValueError):
        load_customer_policy(path, digest, current.generation_id, now=100, network="mainnet")
    for fields in (dict(expires_at=200), dict(network="testnet11"),
                   dict(maximum_fee_parent_mojos=HIGH-1), dict(allocated_mojos=10**13+1)):
        with pytest.raises(ValueError):
            replace(current, **fields).validate(current.generation_id, 100)


@pytest.mark.parametrize("bad", [BASE+1, HIGH-1, HIGH+1, True, float(HIGH), "100000000000"])
def test_no_implicit_higher_policy(tmp_path, bad):
    with pytest.raises(ValueError):
        _policy(tmp_path / "policy.json", bad)


def test_caps_do_not_move_between_actions():
    with pytest.raises(ProtocolSubmissionError):
        bid(2*BASE, lane="identity", maximum=HIGH, available=HIGH+1)
    with pytest.raises(ProtocolSubmissionError):
        bid(2*BASE, maximum=BASE, available=HIGH+1)
    assert bid(2*BASE, maximum=HIGH, available=HIGH+1) == 2_400_000_000
    assert bid(100, maximum=HIGH, available=HIGH+1, used=0) == 100
    assert bid(HIGH-1, maximum=HIGH, available=HIGH+1) == HIGH


@pytest.mark.asyncio
@pytest.mark.parametrize("estimate, expected", [
    (101, 121), (BASE+1, 1_200_000_001), (90*BASE, HIGH), (HIGH, HIGH), (HIGH+1, None),
])
async def test_freeze_exact_fee_and_change(estimate, expected):
    sender, protocol, small = fixture()
    sender.policy = replace(sender.policy, maximum_mojos=HIGH, maximum_funding_coin_mojos=10**13)
    parent = Coin(small.parent_coin_info, small.puzzle_hash, uint64(10**12))
    sender.provider.quote = estimate
    if expected is None:
        with pytest.raises(ProtocolSubmissionError) as error:
            await sender._estimate_fee(protocol)
        assert error.value.code == "FEE_CAP_EXCEEDED" and not error.value.submission_attempted
        return
    first = await sender._estimate_fee(protocol)
    assert first == estimate
    final, fee, selected = await sender._converge_fee(
        protocol, parent, first, selection_purpose=None,
        backing_conditions=sender._backing_conditions(protocol), protocol_fee_mojos=0,
    )
    assert fee == expected and parent == selected
    assert sum(c.amount for c in final.removals()) - sum(c.amount for c in final.additions()) == fee
    assert [c.amount for c in final.additions() if c.puzzle_hash == parent.puzzle_hash] == [parent.amount-fee]
    assert await sender._estimate_fee(final) == estimate
