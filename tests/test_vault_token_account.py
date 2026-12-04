"""No network calls, no real keys, no customer data or funds."""

from types import SimpleNamespace
import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.util.bech32m import encode_puzzle_hash
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_api.vault_token_chain import TokenUnavailable, assets_for, receive_address
from solslot_api.vault_token_journal import TokensJournal
from solslot_api.vault_tokens import positive
from solslot_api.coinset_client import CoinsetClient
from solslot_api.chia_provider import ChiaProvider


def bh(n):
    return bytes32(bytes([n]) * 32)


def bundle(n):
    p = Program.to(1)
    return SpendBundle(
        [make_spend(Coin(bh(n), p.get_tree_hash(), uint64(n)), p, Program.to([[51, bh(13), n]]))],
        G2Element(),
    )


def test_idempotency_is_durable_owner_scoped_and_not_weakly_memoized(tmp_path):
    p = tmp_path / "private.sqlite"
    owner = ("vault1", "gen1", "owner1")
    b = bundle(1)
    j = TokensJournal(p)
    rec = j.save(owner, "pay A", "original-request", {"expiresAt": 120}, b, 0)
    other = j.match(owner, "pay A", "request-from-second-tab", 12)
    assert other["id"] == rec["id"]
    j.state(owner, rec["id"], "confirmed", 1)
    j = TokensJournal(p)
    assert j.match(owner, "pay A", "request-from-second-tab", 300)["state"] == "confirmed"
    with pytest.raises(ValueError):
        j.match(owner, "pay B", "request-from-second-tab", 300)
    assert j.match(owner, "pay A", None, 300) is None
    for other in [
        ("vault2", "gen1", "owner1"),
        ("vault1", "gen2", "owner1"),
        ("vault1", "gen1", "owner2"),
    ]:
        assert not j.recent(other)
        with pytest.raises(LookupError):
            j.get(other, rec["id"])


def test_exact_input_held_until_signed_reconciled_and_state_is_monotonic(tmp_path):
    j = TokensJournal(tmp_path / "private.sqlite")
    owner = ("vault1", "gen1", "owner1")
    b = bundle(1)
    r = j.save(owner, "intent A", None, {"expiresAt": 120}, b, 0)
    sig = AugSchemeMPL.sign(AugSchemeMPL.key_gen(b"x" * 32), b"test-fixture")
    j.accept(owner, r["id"], SpendBundle(b.coin_spends, sig))
    input_id = "0x" + b.coin_spends[0].coin.name().hex()
    assert j.state(owner, r["id"], "expired", unsigned_only=True)["state"] == "signed"
    assert input_id in j.reservations(500)
    j.state(owner, r["id"], "submitted")
    assert j.state(owner, r["id"], "submission_pending")["state"] == "submitted"
    assert j.state(owner, r["id"], "confirmed", 12)["height"] == 12
    assert j.state(owner, r["id"], "submitted")["state"] == "confirmed"
    assert input_id not in j.reservations(501)
    new = j.save(owner, "intent B", "another-payment", {"expiresAt": 600}, bundle(2), 501)
    assert len(j.reservations(550)) == 1
    assert not j.reservations(600) and j.get(owner, new["id"])["state"] == "expired"


def test_file_permissions(tmp_path):
    path = tmp_path / "bad.sqlite"
    path.touch(mode=0o644)
    with pytest.raises(ValueError, match="private file"):
        TokensJournal(path)
    link = tmp_path / "alias"
    link.symlink_to(path)
    with pytest.raises(OSError):
        TokensJournal(link)


def test_canonical_units_receive_addresses_and_asset_ids():
    rules = SimpleNamespace(sols_tail_hash=bh(2), sgt_tail_hash=bh(3))
    cat = "0x" + bh(4).hex()
    result = assets_for(rules, {cat: "wUSDC.b"})
    assert [(a.id, a.decimals) for a in result] == [("xch", 12), ("0x" + bh(2).hex(), 3), (cat, 3)]
    assert result[-1].symbol == "wUSDC.b" and receive_address(
        encode_puzzle_hash(bh(4), "txch")
    ) == bh(4)
    for value in [
        encode_puzzle_hash(bh(4), "xch"),
        encode_puzzle_hash(bytes32.zeros, "txch"),
        encode_puzzle_hash(bh(4), "txch") + "x",
        "",
    ]:
        with pytest.raises(ValueError):
            receive_address(value)
    for enabled in [
        {cat: "SOLS"},
        {cat: "txch"},
        {"0x" + bh(3).hex(): "SGT2"},
        {"0x" + bh(2).hex(): "X"},
        {cat: "fake-$"},
    ]:
        with pytest.raises(TokenUnavailable):
            assets_for(rules, enabled)
    for amt in ["-1", "0", "01", "10.1", str(2**64)]:
        with pytest.raises(ValueError):
            positive(amt)
    assert positive("0", True) == 0 and positive(str(2**64 - 1)) == 2**64 - 1


@pytest.mark.asyncio
async def test_primary_records_cannot_turn_a_failed_read_into_zero(monkeypatch):
    client = CoinsetClient("https://unit.invalid", provider_label="local-full-node")
    try:
        for response in (
            {"success": False, "coin_records": []},
            {},
            {"success": True},
            {"coin_records": []},
            {"success": True, "coin_records": "bad"},
        ):

            async def bad(*a):
                return response

            monkeypatch.setattr(client, "_post", bad)
            with pytest.raises(ValueError):
                await client.get_coin_records_by_puzzle_hash("0x" + bh(5).hex())

        async def valid(*a):
            return {"success": True, "coin_records": []}

        monkeypatch.setattr(client, "_post", valid)
        assert await client.get_coin_records_by_puzzle_hash("0x" + bh(5).hex()) == []
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_primary_history_enforces_bounds_before_node_io():
    class Memory:
        async def _primary_read(self, kind, invoke):
            class Client:
                async def get_coin_records_by_puzzle_hash(self, hash, **kwargs):
                    return kwargs

            return await invoke(Client())

    reader = Memory()
    h = "0x" + bh(5).hex()
    for start, end in ((0, 4609), (5, 5), (-1, 1), (False, 1)):
        with pytest.raises(ValueError):
            await ChiaProvider.get_recent_coin_records_primary(reader, h, start=start, end=end)
    result = await ChiaProvider.get_recent_coin_records_primary(reader, h, start=1, end=4609)
    assert result == dict(include_spent=True, start_height=1, end_height=4609)
