"""Public registration fee discovery keeps live reservations at final selection."""

from dataclasses import replace
from types import SimpleNamespace

import pytest
from chia_rs import Coin
from chia_rs.sized_ints import uint64

from solslot_api.generation_customer_signer import CustomerFeeFaucet
from solslot_api.faucet import Faucet
from solslot_api.protocol_submission import ProtocolSubmissionError
from tests.test_protocol_submission import b32, coin_record, submitter
from tests.test_generation_customer_policy import policy, PARENT


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault",
    [
        "no",
        "held",
        "mempool",
        "used",
        "excluded",
        "spent",
        "submitter_late",
        "retired",
        "changed",
        "late",
        "mismatch",
        "missing",
        "busy",
        "limit",
        "purpose",
        "broken",
        "expired",
        "other",
    ],
)
async def test_registration_fee_rechecks(fault):
    faucet = Faucet.from_seed_hex("04" * 32, "mainnet")
    coins = [
        Coin(b32(i + 50), faucet.address_puzzle_hash, uint64(100 + i)) for i in range(5)
    ]
    fee = coins[0]
    other = coins[1]
    ids = ["0x" + c.name().hex() for c in coins]
    heads = {name: int(c.amount) for name, c in zip(ids, coins)}
    data = {PARENT: 12, **heads}
    pol = replace(
        policy(),
        network="mainnet",
        expires_at=None,
        allocated_mojos=sum(data.values()),
        seed_amounts=tuple(data.items()),
        allowed_fee_ids=frozenset(heads),
    )
    available = [coin_record(c) for c in coins]
    available.extend([{"coin": {}}, {}, {"other": 1}])
    checks = []
    held = set(ids[1:] if fault not in ("no", "other") else [])
    if fault == "held":
        held.add(ids[0])
    if fault == "mismatch":
        heads[ids[0]] = 999
    if fault == "missing":
        del heads[ids[0]]
    if fault == "used":
        available[0]["spent_block_index"] = 3
    if fault == "spent":
        available[0]["spent"] = True
    if fault == "purpose":
        faucet.restrict_coin_selection_to("separate")
    if fault == "other":
        held.add(ids[0])

    def reservations():
        checks.append(1)
        if fault == "broken":
            raise OSError
        return held

    faucet.add_coin_reservation_source(reservations)
    clock = [1100]
    wrapped = CustomerFeeFaucet(
        faucet,
        pol,
        lambda: clock[0],
        None,
        None,
        public_funding=SimpleNamespace(heads=lambda _: heads),
    )

    async def rows(*a, **kw):
        return available

    async def query(name):
        if fault == "submitter_late":
            sender.add_fee_coin_reservation_source(lambda: [ids[0]])
        if fault == "retired":
            faucet.restrict_coin_selection_to("private")
        if fault == "late":
            held.add(ids[0])
        if fault == "changed":
            heads.pop(ids[0], None)
        if fault == "expired":
            clock[0] = 900
        return [1] if fault == "mempool" else []

    provider = SimpleNamespace(
        get_coin_records_by_puzzle_hash=rows, get_mempool_items_by_coin_name=query
    )
    sender = submitter(provider, wrapped)
    if fault == "busy":
        sender.add_fee_coin_reservation_source(lambda: [ids[0]])
    call = sender._select_fee_coin(
        101 if fault == "limit" else 10,
        excluded_coin_ids={bytes(fee.name())} if fault == "excluded" else set(),
        selection_purpose=None,
    )
    if fault in ("no", "other"):
        assert await call == (fee if fault == "no" else other)
        assert len(checks) == 2
    else:
        with pytest.raises((ValueError, ProtocolSubmissionError)):
            await call
