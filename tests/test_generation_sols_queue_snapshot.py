"""Read-only queue snapshots and late observation races."""
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from tests import test_generation_sols_orders as samples


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["REMOVED_FROM_MATCHING", "EXPIRED"])
async def test_late_coin_observation_does_not_requeue_closed_offer(tmp_path, outcome):
    book = samples.book(tmp_path)
    source = samples.offer()
    old = samples.place(book, source)
    identity = old["orderId"]

    async def lookup(_):
        if outcome == "EXPIRED":
            book.reconcile_timelocks(height=10, chain_time=2001, now=2001)
        else:
            book.remove_from_matching(identity)
        return {"coin_record": {"coin": source._bundle.coin_spends[0].coin.to_json_dict(),
                "confirmed_block_index": 10, "spent_block_index": 0, "spent": False}}

    node = SimpleNamespace(get_coin_record_by_name_primary=lookup)
    result = await book.check_inputs(identity, provider=node, journal=None, now=1100)
    assert result["stage"] == outcome
    assert book.waiting() == ()
    assert (await book.check_inputs(identity, provider=None, journal=None, now=1101)) == result


def test_waiting_uses_one_bounded_snapshot(tmp_path, monkeypatch):
    book = samples.book(tmp_path)
    saved = [samples.place(book, samples.offer(seed=n)) for n in range(2, 10)]
    expected = tuple(sorted(saved, key=lambda row: row["orderId"])[:6])
    connections = []
    original = book.db

    @contextmanager
    def count_connections(*args, **kwargs):
        with original(*args, **kwargs) as db:
            connections.append(1)
            yield db

    monkeypatch.setattr(book, "db", count_connections)
    assert book.waiting(6) == expected
    assert len(connections) == 1
