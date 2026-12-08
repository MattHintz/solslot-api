"""Verified, per-operation Chia failover for Mainnet vault registration."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from functools import partial
import logging
import time

import httpx
from chia_rs import SpendBundle
from chia_rs.sized_bytes import bytes32

from .chia_provider import ChiaProvider, ChiaProviderConfig, ChiaProviderError, _primary_ssl_context
from .coinset_client import CoinsetClient
from .generation_coin_evidence import primary_network_matches
from .protocol_admission import admission_conditions, primary_admission_state

COINSET_URL = "https://api.coinset.org"
# Sols Lot's confirmed genesis transaction anchors both providers to its
# Mainnet history, independently of what network either endpoint claims.
CHECKPOINT_HEIGHT = 9_680_247
CHECKPOINT_HEADER = bytes32.from_hexstr("efb18c410ad59b4edab381996c18674a3b56f0f763158362d55b168137b0cab5")
RECOVERY_INTERVAL = 10
UNAVAILABLE_BACKOFF = 3
MAX_TIP_AGE = 300
logger = logging.getLogger(__name__)

OPERATIONS = frozenset({
    "get_network_info_primary",
    "get_blockchain_state_primary",
    "get_coin_record_by_name_primary",
    "get_coin_records_by_puzzle_hash",
    "get_coin_records_by_puzzle_hash_primary",
    "get_coin_records_by_parent_ids_primary",
    "get_puzzle_and_solution_primary",
    "get_mempool_items_by_coin_name",
    "get_fee_estimate",
    "get_cost_fee_advice",
    "push_tx_confirmed_in_primary_mempool",
    "observe_exact_protocol_bundle",
})

NODE_ERRORS = (ChiaProviderError, httpx.HTTPError, OSError, KeyError, TypeError, ValueError)


class RegistrationCoinset(CoinsetClient):
    """Official public RPC. Preflight sends cost only, even for a signed bundle."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.read_slots = asyncio.Semaphore(4)

    async def _post(self, path, body):
        if path == "/push_tx":
            response = await self._client.post(path, json=body)
        else:
            async with self.read_slots:
                response = await self._client.post(path, json=body)
                if response.status_code in {429, 502, 503, 504}:
                    await asyncio.sleep(1)
                    response = await self._client.post(path, json=body)
        response.raise_for_status()
        document = response.json()
        if not isinstance(document, dict):
            raise ChiaProviderError("Coinset returned an invalid RPC response")
        return document

    async def get_network_info(self):
        info, domain = await asyncio.gather(
            super().get_network_info(), self._post("/get_aggsig_additional_data", {}),
        )
        if domain.get("success") is not True:
            raise ChiaProviderError("Coinset did not prove its signing domain")
        info = {**info, "genesis_challenge": domain.get("additional_data")}
        if info.get("success") is not True or not primary_network_matches(info, "mainnet"):
            raise ChiaProviderError("Coinset is not on Chia Mainnet")
        return info

    async def get_mempool_items_by_coin_name(self, coin_id):
        items = await self._post("/get_mempool_items_by_coin_name", {"coin_name": "0x" + bytes32.from_hexstr(coin_id).hex()})
        if items.get("success") is not True or not isinstance(items.get("mempool_items"), list):
            raise ChiaProviderError("Coinset mempool observation is unavailable")
        return items["mempool_items"]

    async def get_fee_estimate(self, *, target_times, spend_bundle=None, cost=None):
        if spend_bundle is None:
            return await super().get_fee_estimate(target_times=target_times, cost=cost)
        if cost is not None:
            raise ValueError("Provide the spend bundle or its cost")
        bundle = SpendBundle.from_json_dict(spend_bundle)
        height = synced_peak(await self.get_blockchain_state())["height"]
        for _ in range(2):
            cost = admission_conditions(bundle, height, "mainnet", reviewed_network="mainnet").cost
            quote = await super().get_fee_estimate(target_times=target_times, cost=int(cost))
            quoted_height, _, _, _ = primary_admission_state(quote)
            if not height <= quoted_height <= height + 4 or quote.get("target_times") != target_times:
                raise ChiaProviderError("Coinset fee quote differs from the observed chain")
            if quoted_height == height or admission_conditions(
                bundle, quoted_height, "mainnet", reviewed_network="mainnet",
            ).cost == cost:
                return quote
            height = quoted_height
        raise ChiaProviderError("Coinset fee quote changed during validation")


def synced_peak(response):
    chain = response["blockchain_state"]
    sync = chain["sync"]
    peak = chain["peak"]
    if (response.get("success") is not True or sync.get("synced") is not True
            or sync.get("sync_mode") is not False or type(peak["height"]) is not int
            or peak["height"] < CHECKPOINT_HEIGHT):
        raise ChiaProviderError("Registration node is not synced")
    bytes32.from_hexstr(peak["header_hash"])
    return peak


async def verify_node(node, *, require_routes):
    info, state, checkpoint = await asyncio.gather(
        node.get_network_info(), node.get_blockchain_state(),
        node.get_block_record_by_height(CHECKPOINT_HEIGHT),
    )
    if info.get("success") is not True or not primary_network_matches(info, "mainnet"):
        raise ChiaProviderError("Registration node is on the wrong network")
    block = checkpoint["block_record"]
    if (checkpoint.get("success") is not True or block["height"] != CHECKPOINT_HEIGHT
            or bytes32.from_hexstr(block["header_hash"]) != CHECKPOINT_HEADER):
        raise ChiaProviderError("Registration node does not match Sols Lot's confirmed Genesis")
    peak = synced_peak(state)
    timestamp = peak.get("timestamp")
    if timestamp is None:
        previous = peak.get("prev_transaction_block_height")
        if type(previous) is not int or not 0 < peak["height"] - previous <= 64:
            raise ChiaProviderError("Registration node is missing a recent transaction block")
        response = await node.get_block_record_by_height(previous)
        block = response["block_record"]
        if response.get("success") is not True or block["height"] != previous:
            raise ChiaProviderError("Registration node returned the wrong transaction block")
        timestamp = block.get("timestamp")
    if type(timestamp) is not int or not -30 <= time.time() - timestamp <= MAX_TIP_AGE:
        raise ChiaProviderError("Registration node's chain tip is stale")
    if require_routes:
        routes = await node.get_routes()
        if routes.get("success") is not True or "/push_tx" not in routes.get("routes", ()):
            raise ChiaProviderError("Private registration node has only status access")


@dataclass
class RegistrationOperation:
    provider: ChiaProvider | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class RegistrationProvider:
    """Pin each customer request or recovery pass to one verified provider."""

    def __init__(self, azure, coinset, *, monotonic=time.monotonic):
        self.azure = azure
        self.coinset = coinset
        self.monotonic = monotonic
        self.operation = ContextVar("registration_operation", default=None)
        self.probe_lock = asyncio.Lock()
        self.selected = None
        self.refresh_after = 0.0

    @asynccontextmanager
    async def registration_scope(self):
        if self.operation.get() is not None:
            yield
            return
        token = self.operation.set(RegistrationOperation())
        try:
            yield
        finally:
            self.operation.reset(token)

    async def _select(self):
        async with self.probe_lock:
            if self.monotonic() < self.refresh_after:
                if self.selected is not None:
                    return self.selected
                raise ChiaProviderError("No verified Mainnet registration provider is available")
            for provider in (self.azure, self.coinset):
                try:
                    async with asyncio.timeout(6):
                        if not await provider._primary_available():
                            continue
                        await verify_node(provider.primary, require_routes=provider is self.azure)
                except NODE_ERRORS:
                    continue
                if self.selected is not provider:
                    logger.info("Mainnet registration selected %s", provider.primary.provider_label)
                self.selected = provider
                self.refresh_after = self.monotonic() + RECOVERY_INTERVAL
                return provider
            self.selected = None
            self.refresh_after = self.monotonic() + UNAVAILABLE_BACKOFF
        raise ChiaProviderError("No verified Mainnet registration provider is available")

    async def _call(self, method, *args, **kwargs):
        operation = self.operation.get()
        if operation is None:
            raise ChiaProviderError("Mainnet registration requires a pinned chain operation")
        async with operation.lock:
            if operation.provider is None:
                operation.provider = await self._select()
        provider = operation.provider
        try:
            result = await getattr(provider, method)(*args, **kwargs)
        except NODE_ERRORS:
            if self.selected is provider:
                self.refresh_after = 0
            raise
        if method in {"push_tx_confirmed_in_primary_mempool", "observe_exact_protocol_bundle"} and result is not None:
            result = {**result, "provider": provider.primary.provider_label}
        return result

    def __getattr__(self, method):
        if method not in OPERATIONS:
            raise AttributeError(method)
        return partial(self._call, method)

    async def close(self):
        await asyncio.gather(self.azure.primary.close(), self.coinset.primary.close())


def registration_chain_scope(provider):
    """Retain the existing Testnet provider behavior."""
    scope = getattr(provider, "registration_scope", nullcontext)
    return scope()


def create_registration_provider(config: ChiaProviderConfig):
    def pinned(node, url):
        return ChiaProvider(node, node, replace(
            config, primary_url=url, fallback_url=url, primary_retry_count=0,
            submission_retry_count=0,
        ))

    azure = CoinsetClient(config.primary_url, timeout=3, ssl_context=_primary_ssl_context(config),
                         provider_label="local-full-node")
    coinset = RegistrationCoinset(COINSET_URL, timeout=5, provider_label="coinset-fallback")
    return RegistrationProvider(pinned(azure, config.primary_url), pinned(coinset, COINSET_URL))
