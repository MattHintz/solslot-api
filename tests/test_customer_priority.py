"""Pressure pricing on fresh funded Mainnet bundles. No real network or payment."""
from dataclasses import replace
from types import SimpleNamespace
import time
import secrets

import pytest
from chia.types.blockchain_format.coin import Coin
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from solslot_api.faucet import Faucet
from solslot_api.protocol_submission import (
    ProtocolBundleSubmitter, ProtocolFeePolicy, ProtocolSubmissionError, customer_priority_fee,
)
from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE

BLOCK = 11_000_000_000
CAPACITY = 10 * BLOCK
CAP = 1_000_000_000


def bid(required=100, **kw):
    inputs = dict(lane="registration", cost=10, used=CAPACITY, capacity=CAPACITY,
                  maximum=CAP, available=CAP)
    return customer_priority_fee(required, **{**inputs, **kw})


@pytest.mark.parametrize("free,expected", [(0,120),(BLOCK-1,120),(BLOCK,110),
                                            (2*BLOCK-1,110),(2*BLOCK,100),(CAPACITY,100)])
def test_pressure(free, expected):
    assert bid(used=CAPACITY-free) == expected


@pytest.mark.parametrize("kw", [
    {"lane":"swap"}, {"maximum":CAP+1}, {"lane":"identity","maximum":2*CAP+1},
    {"cost":BLOCK+1}, {"cost":0}, {"required":0}, {"required":True}, {"used":False},
    {"used":CAPACITY+1}, {"available":-1}, {"required":CAP+1}, {"required":1.5},
])
def test_bad_inputs(kw):
    with pytest.raises(ProtocolSubmissionError):
        bid(**kw)


def test_headroom_never_spends_another_coin_or_exceeds_a_cap():
    assert bid(101) == 121
    assert bid(101, available=105) == 104
    assert bid(101, available=101) == 101
    assert bid(101, available=5) == 101  # mandatory amount still requires funding
    assert bid(99, maximum=100) == 100
    assert bid(1_522_387_200, lane="identity", maximum=2*CAP, available=2*CAP+1) == 1_826_864_640
    for amount in (1, 2, 10, 100_001, CAP-1, CAP):
        for free in (0, BLOCK-1, BLOCK, 2*BLOCK, CAPACITY):
            for available in (amount-1, amount, amount+1, amount+17, CAP*3):
                got = bid(amount, used=CAPACITY-free, available=available)
                assert amount <= got <= min(CAP, amount * 120 // 100)
                assert got == amount or got < available


class Quotes:
    def __init__(self):
        self.quote = 100_000_000
        self.free = BLOCK // 2
        self.calls = []
        self.synced = True
        self.network = "mainnet"

    async def get_fee_estimate(self, *, target_times, spend_bundle, require_primary):
        assert require_primary and len(target_times) == 1 and spend_bundle["coin_spends"]
        self.calls.append((target_times[0], len(spend_bundle["coin_spends"])))
        now = int(time.time())
        return dict(estimates=[self.quote], target_times=target_times, full_node_synced=self.synced,
                    peak_height=9_700_000, mempool_size=CAPACITY-self.free, mempool_max_size=CAPACITY,
                    last_peak_timestamp=now-1, node_time_utc=now)

    async def get_network_info_primary(self):
        return dict(network_name=self.network, network_prefix="xch",
                    genesis_challenge=MAINNET_GENESIS_CHALLENGE.hex())


def fixture(lane="registration"):
    faucet = Faucet.from_seed_hex(secrets.token_hex(32), "mainnet")
    burn = int(lane == "identity")
    faucet.public_funding = object() if not burn else None
    faucet.authority = SimpleNamespace(pool_commitment="paired") if burn else None
    policy = ProtocolFeePolicy(enabled=True, native_admission_enabled=True, minimum_mojos=1,
                               maximum_mojos=(burn+1)*CAP, maximum_funding_coin_mojos=3*CAP,
                               target_seconds=60 if burn else 300, native_admission_network="mainnet",
                               customer_priority=lane)
    provider = Quotes()
    sender = ProtocolBundleSubmitter(provider=provider, faucet=faucet, policy=policy)
    puzzle = Program.to((1, [[51, bytes32(b"A"*32), 10], [60, b"test"]]))
    coin = Coin(bytes32(b"B"*32), puzzle.get_tree_hash(), uint64(10+burn))
    protocol = SpendBundle([make_spend(coin, puzzle, Program.to(0))], G2Element())
    parent = Coin(bytes32(b"C"*32), faucet.address_puzzle_hash, uint64(3*CAP))
    return sender, protocol, parent


@pytest.mark.asyncio
@pytest.mark.parametrize("lane,burn,seconds", [("registration",0,300), ("identity",1,60)])
async def test_exact_bundle_and_no_premium_on_later_check(lane,burn,seconds):
    sender, protocol, parent = fixture(lane)
    first = await sender._estimate_fee(protocol)
    assert first == 100_000_000
    conditions = sender._backing_conditions(protocol)
    final, fee, selected = await sender._converge_fee(protocol, parent, first, selection_purpose=None,
                                                      backing_conditions=conditions, protocol_fee_mojos=burn)
    assert selected == parent and fee == 120_000_000
    assert sum(c.amount for c in final.removals()) - sum(c.amount for c in final.additions()) == fee
    assert [c.amount for c in final.additions() if c.puzzle_hash==parent.puzzle_hash] == [parent.amount-fee+burn]
    assert sender.provider.calls == [(seconds,1),(seconds,2),(seconds,2)]
    sender.provider.quote = 110_000_000
    assert await sender._estimate_fee(final) == 110_000_000
    sender.provider.quote = sender.policy.maximum_mojos+1
    with pytest.raises(ProtocolSubmissionError) as err:
        await sender._estimate_fee(final, fresh_capacity=int(parent.amount)+burn)
    assert err.value.code == "FEE_CAP_EXCEEDED" and not err.value.submission_attempted


@pytest.mark.asyncio
async def test_native_floor_offline_and_chain_identity():
    sender, protocol, parent = fixture()
    sender.provider.free = 0
    sender.provider.quote = 0
    required = await sender._estimate_fee(protocol)
    assert required > 1 and required % 5 == 1
    assert await sender._estimate_fee(protocol, fresh_capacity=int(parent.amount)) == required*120//100
    sender.provider.synced = False
    with pytest.raises(ProtocolSubmissionError, match="synced"):
        await sender._estimate_fee(protocol, fresh_capacity=int(parent.amount))
    sender.provider.synced = True
    sender.provider.network = "testnet11"
    with pytest.raises(ProtocolSubmissionError, match="genesis"):
        await sender._estimate_fee(protocol, fresh_capacity=int(parent.amount))


@pytest.mark.asyncio
@pytest.mark.parametrize("changes", [dict(target_seconds=60),dict(estimate_buffer_bps=12000),
                                      dict(maximum_backing_mojos=1), dict(native_admission_enabled=False)])
async def test_no_misconfigured_service_or_double_premium(changes):
    sender, protocol, parent = fixture()
    sender.policy = replace(sender.policy, **changes)
    with pytest.raises(ProtocolSubmissionError):
        await sender._estimate_fee(protocol, fresh_capacity=int(parent.amount))


@pytest.mark.asyncio
async def test_registration_does_not_cover_other_spends():
    sender, protocol, parent = fixture()
    sender.faucet.public_funding = None
    with pytest.raises(ProtocolSubmissionError, match="Ineligible"):
        await sender._converge_fee(protocol, parent, 1, selection_purpose=None,
                                   backing_conditions=sender._backing_conditions(protocol))
    assert not sender.provider.calls
