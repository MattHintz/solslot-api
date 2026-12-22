"""Mainnet public reads only. The preflight never sends a wallet identifier."""

import asyncio
import time

import httpx
from chia_rs import CoinRecord, CoinSpend

from .vault import MAINNET, binary, require, trace_tip


class Mainnet:
    async def rpc(self, path, **body):
        async with httpx.AsyncClient(trust_env=False, timeout=8) as h:
            r = await h.post("https://api.coinset.org/" + path, json=body)
            r.raise_for_status()
            v = r.json()
            require(v["success"] is True)
            return v

    async def check(self):
        n, st = await asyncio.gather(
            self.rpc("get_network_info"), self.rpc("get_blockchain_state")
        )
        s = st["blockchain_state"]
        require(n["network_name"] == "mainnet" and n["network_prefix"] == "xch")
        if "genesis_challenge" in n:
            require(binary(n["genesis_challenge"]) == MAINNET)
        require(s["sync"]["synced"] is True and s["sync"]["sync_mode"] is False)
        peak = s["peak"]
        require(type(peak["height"]) is int and peak["height"] > 0)
        tx = peak
        if tx["timestamp"] is None:
            height = peak["prev_transaction_block_height"]
            require(0 < height < peak["height"])
            tx = (await self.rpc("get_block_record_by_height", height=height))[
                "block_record"
            ]
            require(tx["height"] == height)
        require(-45 < time.time() - tx["timestamp"] < 300)
        return peak["height"]

    async def get_coin_record_by_name(self, coin):
        row = (await self.rpc("get_coin_record_by_name", name="0x" + coin.hex()))[
            "coin_record"
        ]
        return CoinRecord.from_json_dict(row)

    async def get_puzzle_and_solution(self, coin, height):
        row = (
            await self.rpc(
                "get_puzzle_and_solution", coin_id="0x" + coin.hex(), height=int(height)
            )
        )["coin_solution"]
        return CoinSpend.from_json_dict(row)

    async def tip(self, launcher):
        before = await self.check()
        coin = await trace_tip(self, launcher)
        require(await self.check() >= before)
        return coin
