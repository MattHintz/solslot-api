"""Registration failover with the public RPC contract and simulated vault spends."""
import asyncio
import time
from types import SimpleNamespace

import httpx
import pytest
from chia_rs import SpendBundle

from solslot_api import mainnet_registration_provider as module
from solslot_api.chia_provider import ChiaProviderError
from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE


class Node:
    def __init__(self, label, *, synced=True):
        self.provider_label = label
        self.info = {"success": True, "network_name": "mainnet", "network_prefix": "xch",
                     "genesis_challenge": MAINNET_GENESIS_CHALLENGE.hex()}
        self.synced = synced
        self.header = module.CHECKPOINT_HEADER.hex()
        self.timestamp = int(time.time())
        self.routes = ["/push_tx"]

    async def get_network_info(self):
        return self.info

    async def get_blockchain_state(self):
        return {"success": True, "blockchain_state": {
            "sync": {"synced": self.synced, "sync_mode": not self.synced},
            "peak": {"height": module.CHECKPOINT_HEIGHT + 1, "header_hash": self.header,
                     "timestamp": self.timestamp},
        }}

    async def get_block_record_by_height(self, height):
        return {"success": True, "block_record": {"height": height, "header_hash": self.header}}

    async def get_routes(self):
        return {"success": True, "routes": self.routes}


class Backend:
    def __init__(self, primary):
        self.primary = primary
        self.read_calls = 0

    async def _primary_available(self):
        return True

    async def get_network_info_primary(self):
        self.read_calls += 1
        return self.primary.provider_label

    async def observe_exact_protocol_bundle(self, bundle):
        return {"status": "MEMPOOL", "provider": "local-full-node"}


@pytest.mark.asyncio
async def test_failover_is_pinned_per_operation_and_returns_to_azure():
    now = [0]
    azure = Backend(Node("azure", synced=False))
    coinset = Backend(Node("coinset"))
    provider = module.RegistrationProvider(azure, coinset, monotonic=lambda: now[0])
    async with provider.registration_scope():
        assert await asyncio.gather(*(provider.get_network_info_primary() for _ in range(4))) == ["coinset"] * 4
        azure.primary.synced = True
        now[0] = 11
        assert await provider.get_network_info_primary() == "coinset"
        assert (await provider.observe_exact_protocol_bundle({}))["provider"] == "coinset"
    async with provider.registration_scope():
        assert await provider.get_network_info_primary() == "azure"
    assert azure.read_calls == 1 and coinset.read_calls == 5
    assert not hasattr(provider, "push_tx")
    with pytest.raises(ChiaProviderError, match="pinned"):
        await provider.get_network_info_primary()


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["wrong-network", "wrong-checkpoint", "stale", "unsynced"])
async def test_rejects_bad_fallback_even_when_azure_has_only_status(reason):
    azure = Backend(Node("azure"))
    azure.primary.routes = ["/get_network_info", "/get_blockchain_state"]
    coinset = Backend(Node("coinset"))
    if reason == "wrong-network":
        coinset.primary.info["network_name"] = "testnet11"
    elif reason == "wrong-checkpoint":
        coinset.primary.header = "12" * 32
    elif reason == "stale":
        coinset.primary.timestamp -= 301
    else:
        coinset.primary.synced = False
    provider = module.RegistrationProvider(azure, coinset)
    async with provider.registration_scope():
        with pytest.raises(ChiaProviderError, match="No verified"):
            await provider.get_network_info_primary()
    assert azure.read_calls == coinset.read_calls == 0


@pytest.mark.asyncio
async def test_coinset_receives_only_cost_for_a_signed_bundle(monkeypatch):
    import json
    from chia_rs import G2Element

    requests = []
    now = int(time.time())
    first_height = module.CHECKPOINT_HEIGHT + 1

    def reply(request):
        body = json.loads(request.content)
        requests.append((request.url.path, body))
        if request.url.path == "/get_blockchain_state":
            return httpx.Response(200, json={
                "success": True, "blockchain_state": {
                    "sync": {"synced": True, "sync_mode": False},
                    "peak": {"height": first_height, "header_hash": module.CHECKPOINT_HEADER.hex()},
                },
            })
        return httpx.Response(200, json={
            "success": True, "full_node_synced": True, "peak_height": first_height,
            "node_time_utc": now, "last_peak_timestamp": now, "mempool_size": 0,
            "mempool_max_size": 100_000_000, "target_times": [60], "estimates": [1234],
        })

    monkeypatch.setattr(module, "admission_conditions", lambda *args, **kwargs: SimpleNamespace(cost=25_000_000))
    client = module.RegistrationCoinset(module.COINSET_URL)
    await client.close()
    client._client = httpx.AsyncClient(base_url=module.COINSET_URL, transport=httpx.MockTransport(reply))
    try:
        bundle = SpendBundle([], G2Element()).to_json_dict()
        assert (await client.get_fee_estimate(target_times=[60], spend_bundle=bundle))["estimates"] == [1234]
        assert requests == [
            ("/get_blockchain_state", {}), ("/get_fee_estimate", {"target_times": [60], "cost": 25_000_000}),
        ]
    finally:
        await client.close()
