"""Use only the six company funding outputs committed by the field release."""
from hashlib import sha256
import hmac
import json
import re

from chia_rs import Coin
from solslot_api.vault_card_runtime import CardPrimary

ID = re.compile(r"0x[0-9a-f]{64}")


class IsolatedPrimary(CardPrimary):
    def __init__(self, provider, grant_bytes, *, reviewed_digest, purchase, release, bank_roots, fee_limit,
                 external_advice_limit):
        if not reviewed_digest or not hmac.compare_digest(sha256(grant_bytes).hexdigest(), reviewed_digest):
            raise ValueError("No approved independent funding grant")
        from . import authorization as terms
        self.approved_puzzle = terms.TREASURY
        grant = json.loads(grant_bytes)
        if (grant.get("network") != "testnet11" or grant.get("purchase") != purchase or grant.get("release") != release
                or not ID.fullmatch(purchase) or not ID.fullmatch(release)
                or grant.get("puzzle") != self.approved_puzzle or grant.get("stageCap") != fee_limit
                or grant.get("totalCap") != 5 * fee_limit + 2):
            raise ValueError("Independent funding terms changed")
        coins = [Coin.from_json_dict(d) for d in grant["coins"]]
        if len(coins) != 6 or len({c.name() for c in coins}) != 6:
            raise ValueError("Six distinct new fee inputs required")
        if any("0x"+c.puzzle_hash.hex() != self.approved_puzzle or c.amount <= fee_limit+2
               or c.name() in bank_roots or c.parent_coin_info in bank_roots for c in coins):
            raise ValueError("Funding input overlaps an existing grant or has the wrong terms")
        super().__init__(provider,external_advice_limit=external_advice_limit,
                         funding_inputs=frozenset(c.name().hex() for c in coins))
        self.exact = {c.name():c for c in coins}

    async def push_tx_confirmed_in_primary_mempool(self,raw,**kwargs):
        import os
        if os.getenv('SOLSLOT_ONE_NATIVE_CARD')=='1':
            exact=self.__dict__.get('inventory_sender')
            if exact is None:raise ValueError('Original KOS inventory sender is unavailable')
            return await exact.send(raw,**kwargs)
        return await self.provider.push_tx_confirmed_in_primary_mempool(raw,**kwargs)

    async def get_coin_records_by_puzzle_hash(self, puzzle_hash, *, include_spent):
        if puzzle_hash != self.approved_puzzle or include_spent:
            # This private provider's only eligible *funding* read is this exact list.
            # Native-inventory and recovery lookups use their normal primary record methods.
            return []
        rows = await self.provider.get_coin_records_by_puzzle_hash_primary(puzzle_hash, include_spent=False)
        selected = []
        seen = set()
        for record in rows:
            coin = Coin.from_json_dict(record["coin"])
            identity = coin.name()
            if (self.exact.get(identity) != coin or identity in seen or record.get("spent") is not False
                    or record.get("spent_block_index") != 0 or type(record.get("confirmed_block_index")) is not int
                    or record["confirmed_block_index"] <= 0):
                continue
            pending = await self.primary.get_mempool_items_by_coin_name("0x"+identity.hex())
            if not isinstance(pending,list):
                raise ValueError("Incomplete private pending-spend observation")
            if not pending:
                selected.append(record)
                seen.add(identity)
        return selected
