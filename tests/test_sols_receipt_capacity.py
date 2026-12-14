"""Admit only bounded new work. Keep all original offers, including removed offers."""
import multiprocessing
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from chia_rs.sized_bytes import bytes32

from solslot_api import generation_sols_batches as orders
from solslot_api.generation_storage import GenerationRetentionFull
from tests import test_generation_sols_orders as samples


def submit(book, source, key):
    return book.place(source, payment_asset=None, destination=samples.DEST,
                      now=1000, receipt_key=key)


@pytest.mark.skipif("fork" not in multiprocessing.get_all_start_methods(), reason="Linux multi-process deployment")
def test_one_opening_after_512_accepted_offers(tmp_path, monkeypatch):
    # Extend the fixture's single-byte coin seed without changing signature checks.
    monkeypatch.setattr(samples, "h", lambda n: bytes32(n.to_bytes(32, "big")))
    book = samples.book(tmp_path)
    assert orders.MAX_ORDERS == 512
    key = "0x" + "ab" * 32
    first = samples.offer(seed=1)
    original = submit(book, first, key)
    for i in range(2, 513):
        submit(book, samples.offer(seed=i), key)
    assert len(book.waiting(512)) == 512
    with pytest.raises(ValueError, match="ORDER_RECEIPT_CAPACITY_FULL"):
        submit(book, samples.offer(seed=513), key)
    assert submit(book, first, key) == original
    removed = book.remove_from_matching(original["orderId"], receipt_key=key)
    assert removed["stage"] == "REMOVED_FROM_MATCHING"

    # Chia's native puzzle objects are thread-bound. Each writer runs on its
    # own main thread and opens SQLite for itself, like separate API workers.
    ctx = multiprocessing.get_context("fork")
    start = ctx.Event()
    results = ctx.Queue()

    def place_at_limit(index):
        offer = samples.offer(seed=index)
        assert start.wait(10)
        try:
            submit(book, offer, key)
            results.put("accepted")
        except ValueError as exc:
            results.put(str(exc))

    workers = [ctx.Process(target=place_at_limit, args=(n,)) for n in range(513, 521)]
    try:
        for worker in workers:
            worker.start()
        start.set()
        outcomes = [results.get(timeout=15) for _ in workers]
        for worker in workers:
            worker.join(timeout=5)
            assert worker.exitcode == 0
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join()
        results.close()
    assert sorted(outcomes) == ["ORDER_RECEIPT_CAPACITY_FULL"] * 7 + ["accepted"]
    reopened = samples.book(tmp_path)
    assert len(reopened.waiting(512)) == 512
    assert reopened.existing_receipt(first, key) == removed
    assert submit(reopened, first, key) == removed
    assert bytes(reopened.original(original["orderId"])) == bytes(first)
    with pytest.raises(ValueError, match="ORDER_RECEIPT_ACCESS_REQUIRED"):
        reopened.existing_receipt(first, "0x" + "cd" * 32)
    with reopened.db() as db:
        for table in ("sols_orders", "sols_order_inputs", "sols_order_receipt_claims",
                      "sols_order_timelocks"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 513


@pytest.mark.parametrize("stage, admission", [
    ("FILLED", True), ("EXPIRED", True), ("INPUT_SPENT", True),
    ("REMOVED_FROM_MATCHING", True), ("INPUT_UNAVAILABLE", False),
    ("NEW_UNRECOGNIZED_STAGE", False), ("READY_TO_SETTLE", False),
    ("SETTLEMENT_RECONCILING", False)])
def test_only_terminal_receipts_free_matching_space(tmp_path, monkeypatch, stage, admission):
    book = samples.book(tmp_path)
    monkeypatch.setattr(orders, "MAX_ORDERS", 1)
    old = samples.place(book, samples.offer())
    with book.db(write=True) as db:
        db.execute("UPDATE sols_orders SET stage=? WHERE order_id=?", (stage, old["orderId"]))
    if admission:
        assert samples.place(book, samples.offer(seed=6))["stage"] == "WAITING_FOR_MATCH"
    else:
        with pytest.raises(ValueError, match="ORDER_RECEIPT_CAPACITY_FULL"):
            samples.place(book, samples.offer(seed=6))
    assert book.status(old["orderId"])["stage"] == stage


def test_historical_data_remains_charged_and_inputs_stay_reserved(tmp_path, monkeypatch):
    book = samples.book(tmp_path)
    first = samples.offer()
    old = samples.place(book, first)
    removed = book.remove_from_matching(old["orderId"])
    with pytest.raises(ValueError, match="ORDER_INPUT_ALREADY_LISTED"):
        samples.place(book, samples.offer(expires=1900))
    monkeypatch.setattr(orders, "MAX_RETAINED_BYTES", len(bytes(first)) + 16384)
    with pytest.raises(GenerationRetentionFull):
        samples.place(book, samples.offer(seed=6))
    assert samples.place(book, first) == removed
    assert book.waiting() == ()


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
