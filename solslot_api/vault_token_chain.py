"""Owner-bound token discovery on the generation-bound synced primary, without ticker-based coin selection."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import re
from time import time

from chia.types.blockchain_format.program import Program
from chia.util.bech32m import decode_puzzle_hash, encode_puzzle_hash
from chia.wallet.cat_wallet.cat_utils import CAT_MOD
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32

from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.vault_sols_v1 import puzzle_for_vault_sols_inner
from solslot_puzzles.vault_token_transfers import (
    TokenInput,
    token_receive_inner,
    token_full_puzzle,
    token_input_from_parent,
)
from .vault_token_custody import native_token_vault
from .generation_coin_evidence import read_confirmed_coin, primary_network_matches
from .generation_chain_evidence import _records_unchanged
from .generation_customer_context import current_customer_launch_bindings
from .generation_customer_portfolio import _unspent, _sols_balance
from .generation_deed_swap_reader import _parent
from .vault_token_support import hx, network_prefix
from .protocol_admission import (
    primary_admission_state,
    mempool_fee_floor,
    admission_conditions,
    require_absolute_admission,
    require_relative_admission,
)
from .sols_swap_execution import _primary_peak
from .generation_registry_evidence import _spend

MAX_ASSETS = 12
MAX_RECORDS = 512
MAX_INPUTS = 12
ZERO = bytes32.zeros


class TokenUnavailable(ValueError):
    pass


def receive_address(text, network="testnet11"):
    prefix = network_prefix(network)
    if (
        not isinstance(text, str)
        or text != text.strip()
        or not text.startswith(prefix + "1")
    ):
        raise ValueError("Use a receive address for the selected Chia network.")
    ph = decode_puzzle_hash(text)
    if ph == ZERO or encode_puzzle_hash(ph, prefix) != text:
        raise ValueError("Use a valid receive address for the selected Chia network.")
    return ph


@dataclass(frozen=True)
class Asset:
    tail: bytes32 | None
    symbol: str
    name: str
    decimals: int

    @property
    def id(self):
        return hx(self.tail) if self.tail is not None else "xch"


def assets_for(rules, enabled, network="testnet11"):
    network_prefix(network)
    sols, governance = rules.sols_tail_hash, rules.sgt_tail_hash
    if (
        not isinstance(sols, bytes32)
        or not isinstance(governance, bytes32)
        or ZERO in (sols, governance)
        or sols == governance
    ):
        raise TokenUnavailable("The current SOLS issuer could not be verified.")
    rows = [Asset(None, "XCH" if network == "mainnet" else "TXCH",
                  "Chia" if network == "mainnet" else "Test Chia", 12),
            Asset(sols, "SOLS", "Sols", 3)]
    if type(enabled) != dict or len(enabled) > MAX_ASSETS - 2:
        raise TokenUnavailable("The accepted token list could not be verified.")
    permitted = {a.symbol.upper() for a in rows} | {"XCH", "TXCH", "SGT"}
    for raw, symbol in sorted(enabled.items()):
        if (
            not isinstance(raw, str)
            or not re.fullmatch(r"0x[0-9a-f]{64}", raw)
            or not isinstance(symbol, str)
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9.\-]{0,15}", symbol)
            or symbol.upper() in permitted
        ):
            raise TokenUnavailable(
                "An accepted token has an ambiguous name or asset ID."
            )
        tail = bytes32.from_hexstr(raw)
        if tail in (ZERO, sols, governance):
            raise TokenUnavailable(
                "A configured token conflicts with a protocol asset."
            )
        permitted.add(symbol.upper())
        rows.append(Asset(tail, symbol, symbol, 3))
    return rows


@dataclass
class View:
    catalog: dict
    assets: dict
    inputs: dict
    vault: SingletonTip | None


def select(inputs, amount):
    if not amount:
        return []
    valid = sorted(inputs, key=lambda i: (int(i.coin.amount), i.coin.name()))
    # Prefer a single exact-or-covering coin. Otherwise use the fewest largest
    # coins in deterministic order. Never construct a partially funded payment.
    for i in valid:
        if i.coin.amount >= amount:
            return [i]
    total = 0
    take = []
    for i in reversed(valid):
        take.append(i)
        total += int(i.coin.amount)
        if total >= amount:
            return take
        if len(take) >= MAX_INPUTS:
            break
    raise ValueError(
        "There are insufficient confirmed spendable coins for the amount and fee."
    )


class TokenChain:
    def __init__(self, runtime, *, clock=time):
        self.rt = runtime
        self.node = runtime.provider
        self.clock = clock
        self.network = runtime.settings.network
        self.prefix = network_prefix(self.network)

    async def require_network(self):
        p = self.node
        if (
            self.rt.settings.network != self.network
            or p.config.network != self.network
            or not p.config.primary_required
        ):
            raise TokenUnavailable("Vault payments require the generation-bound synced primary.")
        info = await p.get_network_info_primary()
        if not primary_network_matches(info, self.network) or info.get("success") is False:
            raise TokenUnavailable("The active chain differs from the vault network.")

    async def bindings(self, snap):
        await self.require_network()
        p = self.node
        b = current_customer_launch_bindings(
            self.rt.settings, self.rt.index, now=int(self.clock())
        )
        ev = self.rt.index.evidence
        (history,) = tuple(
            h
            for h in ev.economic_components.values()
            if isinstance(h.state, GenerationPool)
        )
        pool = history.state
        if not await _records_unchanged((ev.registry.current, history.current), p):
            raise TokenUnavailable(
                "The asset registry or reserve changed. Refresh your holdings."
            )
        if (
            b.network != self.network
            or snap["network"] != self.network
            or hx(b.generation) != snap["generationId"]
            or pool.generation != b.generation
            or pool.launcher_id != b.pool_launcher
            or pool.permanent.vault_v2_mod_hash != b.vault_module
        ):
            raise TokenUnavailable(
                "The current pool and vault belong to different generations."
            )
        l = bytes32.from_hexstr(snap["vault"]["vaultLauncherId"])
        current = bytes32.from_hexstr(snap["vault"]["currentCoinId"])
        r = read_confirmed_coin(
            await p.get_coin_record_by_name_primary(hx(current)), current
        )
        if (
            r.spent_height
            or hx(r.coin.puzzle_hash) != snap["vault"]["currentPuzzleHash"]
            or r.confirmed_height != snap["vault"]["confirmedHeight"]
        ):
            raise TokenUnavailable("The vault has changed. Refresh your holdings.")
        tip = await native_token_vault(
            snap,
            l,
            r,
            p,
            b.pool_launcher,
            b.bridge_policy,
            pinned_module=b.vault_module,
            network=self.network,
        )
        return pool.config(), l, r, tip

    async def verify_review(self, snapshot, terms):
        config, launcher, observed, tip = await self.bindings(snapshot)
        current = {
            a.id: a
            for a in assets_for(
                config.permanent_rules, self.rt.settings.vault_token_cats, self.network
            )
        }
        a = current.get(terms["assetId"])
        if a is None or tip is None or (self.network == "mainnet" and a.symbol == "SOLS"):
            raise ValueError("The asset or signing method is no longer enabled.")
        inn = token_receive_inner(tip, network=self.network)
        if (
            terms["network"] != self.network
            or terms["generationId"] != snapshot["generationId"]
            or terms["vaultLauncherId"] != hx(launcher)
            or terms["currentVaultCoinId"] != hx(observed.coin.name())
            or terms["receiveInnerPuzzleHash"] != hx(inn.get_tree_hash())
            or terms["receivePuzzleHash"]
            != hx(token_full_puzzle(inn, a.tail).get_tree_hash())
            or terms["fromAddress"] != encode_puzzle_hash(inn.get_tree_hash(), self.prefix)
            or terms["destinationInnerPuzzleHash"]
            != hx(receive_address(terms["toAddress"], self.network))
        ):
            raise ValueError(
                "The saved transfer no longer matches current vault custody."
            )
        return observed

    async def asset_rows(self, asset, inner, peak, held, changes):
        gate = asyncio.Semaphore(5)
        full = token_full_puzzle(inner, asset.tail).get_tree_hash()
        current = await _unspent(self.node, full, network=self.network)
        start = max(0, peak + 1 - 4608)
        records = await self.node.get_recent_coin_records_primary(
            hx(full), start=start, end=peak + 1
        )
        if not isinstance(records, list):
            raise TokenUnavailable("The token history could not be verified.")
        truncated = len(records) > MAX_RECORDS
        history = []
        if not truncated:
            for raw in records:
                c = Coin.from_json_dict(raw["coin"])
                r = read_confirmed_coin(raw, c.name(), allow_zero=True)
                if (
                    c.puzzle_hash != full
                    or not start <= r.confirmed_height <= peak
                    or r.spent_height > peak
                ):
                    raise ValueError("Token history changed during the read.")
                history.append(r)
            if len({r.coin.name() for r in history}) != len(history):
                raise ValueError("Duplicate token history records.")
        # Show recent receipts even if the wallet spent the deposit externally.
        byid = {r.coin.name(): r for r in current}
        live = set(byid)
        if not truncated and {r.coin.name() for r in history if not r.spent_height} != {
            r.coin.name() for r in current if r.confirmed_height >= start
        }:
            raise ValueError("The two token record views disagree. Check again.")
        for r in sorted(
            history, key=lambda v: (v.confirmed_height, v.coin.name()), reverse=True
        )[:32]:
            old = byid.setdefault(r.coin.name(), r)
            if old != r:
                raise ValueError("Token history differs from its unspent records.")

        async def check(r):
            c = r.coin
            cid = c.name()
            if c.amount == 0:
                return None
            if r.confirmed_height > peak or r.spent_height > peak:
                raise ValueError("A token is ahead of the checked block.")
            async with gate:
                if asset.tail is not None:
                    # Do not count plain mojo dust sent to a CAT outer hash.
                    parent = await _parent(self.node, r)
                    mod, args = Program.from_bytes(
                        bytes(parent.puzzle_reveal)
                    ).uncurry()
                    fs = list(args.as_iter()) if mod == CAT_MOD else []
                    if (
                        len(fs) != 3
                        or fs[0].atom != CAT_MOD.get_tree_hash()
                        or fs[1].atom != asset.tail
                    ):
                        return None
                    native = token_input_from_parent(c, asset.tail, parent)
                else:
                    native = TokenInput(c, None)
                available = (
                    cid in live
                    and hx(cid) not in held
                    and await self.node.get_pending_spends_primary(hx(cid)) is False
                )
            return native, available, r

        records = [
            r
            for r in await asyncio.gather(*(check(r) for r in byid.values()))
            if r is not None
        ]
        total = sum(r.coin.amount for _, _, r in records if r.coin.name() in live)
        usable = [i for i, yes, _ in records if yes]
        deposits = [
            dict(
                coinId=hx(r.coin.name()),
                assetId=asset.id,
                amountMojos=str(r.coin.amount),
                confirmedHeight=r.confirmed_height,
                kind="change" if hx(r.coin.name()) in changes else "deposit",
            )
            for _, _, r in records
        ]
        return full, total, usable, deposits, truncated or start > 0

    async def catalog(self, snap, held=(), changes=(), sends=True):
        for _ in range(3):
            start = await _primary_peak(self.node)
            config, launcher, current, tip = await self.bindings(snap)
            assets = assets_for(
                config.permanent_rules, self.rt.settings.vault_token_cats, self.network
            )
            sols = assets[1]
            restricted, _ = await _sols_balance(self.node, config, launcher, [], network=self.network)
            inner = token_receive_inner(tip, network=self.network) if tip is not None else None
            address = (
                encode_puzzle_hash(inner.get_tree_hash(), self.prefix)
                if inner is not None
                else None
            )
            out = []
            inputs = {}
            deposits = []
            limited = False
            for a in assets:
                # Mainnet sales and SOLS movement have a separate activation.
                view_only = self.network == "mainnet" and a == sols
                receive_enabled = bool(address and sends and not view_only)
                blocked = restricted if a == sols else 0
                if inner is not None:
                    full, total, usable, items, truncated = await self.asset_rows(
                        a, inner, start[0], held, changes
                    )
                    deposits.extend(items)
                    limited |= truncated
                else:
                    full, total, usable = None, 0, []
                spendable = sum(x.coin.amount for x in usable)
                inputs[a.id] = usable
                reason = (
                    "SOLS transfers are not open yet."
                    if view_only
                    else "This vault’s signing method does not support token transfers yet."
                    if not address
                    else "Sending is currently closed."
                    if not sends
                    else "Another transfer is using this vault. Check its receipt first."
                    if hx(current.coin.name()) in held
                    else "These SOLS are held under swap rules. They cannot be sent as a regular token payment."
                    if not spendable and blocked
                    else "Receive this token first, or wait for a pending transfer to confirm."
                    if not spendable
                    else None
                )
                out.append(
                    dict(
                        assetId=a.id,
                        symbol=a.symbol,
                        name=a.name,
                        decimals=a.decimals,
                        receiveAddress=address if receive_enabled else None,
                        receiveInnerPuzzleHash=hx(inner.get_tree_hash())
                        if receive_enabled
                        else None,
                        receivePuzzleHash=hx(full) if receive_enabled else None,
                        balanceMojos=str(total + blocked),
                        spendableMojos=str(spendable),
                        restrictedMojos=str(blocked),
                        pendingMojos=str(total - spendable),
                        canSend=reason is None,
                        canReceive=receive_enabled,
                        reason=reason,
                        restrictedInnerPuzzleHash=hx(
                            puzzle_for_vault_sols_inner(
                                config=config, vault_launcher_id=launcher
                            ).get_tree_hash()
                        )
                        if a == sols
                        else None,
                    )
                )
            end = await _primary_peak(self.node)
            if start != end:
                await require_descendant(self.node, start, end)
                continue
            return View(
                dict(
                    network=self.network,
                    generationId=snap["generationId"],
                    vaultLauncherId=hx(launcher),
                    currentVaultCoinId=hx(current.coin.name()),
                    checkedHeight=start[0],
                    blockHash=hx(start[1]),
                    receiveInnerPuzzleHash=hx(inner.get_tree_hash())
                    if address and sends
                    else None,
                    assets=out,
                    recentDeposits=sorted(
                        deposits,
                        key=lambda d: (d["confirmedHeight"], d["coinId"]),
                        reverse=True,
                    )[:32],
                    historyLimited=limited,
                ),
                {a.id: a for a in assets},
                inputs,
                tip,
            )
        raise TokenUnavailable(
            "A consistent view of the vault was unavailable. Try checking again."
        )

    async def timing(self):
        q = await self.node.get_fee_estimate(
            target_times=[300], cost=2_000_000, require_primary=True
        )
        _, _, _, when = primary_admission_state(q)
        if not 0 <= int(self.clock()) - when <= 90:
            raise TokenUnavailable(
                "The last transaction block is too old for a fresh review."
            )
        return int(when)

    async def check_inputs(self, bundle):
        await self.require_network()
        anchor = await _primary_peak(self.node)
        height = anchor[0]
        for s in bundle.coin_spends:
            c = s.coin
            n = hx(c.name())
            r = read_confirmed_coin(
                await self.node.get_coin_record_by_name_primary(n), c.name()
            )
            if (
                r.coin != c
                or r.spent_height
                or r.confirmed_height > height
                or await self.node.get_pending_spends_primary(n) is not False
            ):
                raise ValueError("The vault or a selected coin is no longer available.")
        if await _primary_peak(self.node) != anchor:
            raise TokenUnavailable(
                "The chain moved while the inputs were being checked. Retry the saved review."
            )
        return height

    async def height(self, bundle, ids):
        await self.require_network()
        coins = {hx(c.name()): c for c in bundle.additions()}
        if not ids or len(set(ids)) != len(ids) or set(ids) != set(coins):
            raise ValueError(
                "The receipt output IDs differ from the actual transaction."
            )
        for _ in range(2):
            anchor = await _primary_peak(self.node)
            # Every input must have exactly the retained puzzle and solution.
            first = await self.node.get_coin_record_by_name_primary(ids[0])
            if first is None:
                return None
            output = read_confirmed_coin(first, coins[ids[0]].name())
            h = output.confirmed_height
            if output.coin != coins[ids[0]] or h > anchor[0]:
                raise ValueError("The token output differs from the checked chain.")
            async def input_matches(spend):
                raw = await self.node.get_coin_record_by_name_primary(hx(spend.coin.name()))
                if raw is None:
                    return False
                record = read_confirmed_coin(raw, spend.coin.name())
                if not record.spent_height:
                    return False
                actual = await self.node.get_puzzle_and_solution_primary(hx(spend.coin.name()), record.spent_height)
                if actual is None:
                    return False
                if record.coin != spend.coin or record.spent_height != h or _spend(actual, spend.coin) != spend:
                    raise ValueError("A reserved token input was spent by a different transaction.")
                return True
            for offset in range(0, len(bundle.coin_spends), 3):
                if not all(await asyncio.gather(*(input_matches(spend) for spend in bundle.coin_spends[offset:offset+3]))):
                    return None
            raws = await asyncio.gather(
                *(self.node.get_coin_record_by_name_primary(i) for i in ids)
            )
            if any(r is None for r in raws):
                return None
            for i, raw in zip(ids, raws):
                rec = read_confirmed_coin(raw, coins[i].name())
                if rec.coin != coins[i] or rec.confirmed_height != h:
                    raise ValueError(
                        "This receipt's exact outputs did not settle in the same block."
                    )
            end = await _primary_peak(self.node)
            if end == anchor:
                return h
            await require_descendant(self.node, anchor, end)
        return None

    async def validate_signature(self, bundle, expires):
        await self.require_network()
        anchor = await _primary_peak(self.node)
        when = await self.timing()
        con = admission_conditions(bundle, anchor[0], self.network, reviewed_network=self.network)
        require_absolute_admission(con, height=anchor[0], peak_time=when)
        await require_relative_admission(
            con, bundle, provider=self.node, height=anchor[0], peak_time=when, network=self.network
        )
        if con.before_seconds_absolute != expires or when >= expires:
            raise ValueError("The signed transfer window changed.")

    async def admit(self, bundle, fee, expires):
        await self.require_network()
        quote = await self.node.get_fee_estimate(
            target_times=[300], spend_bundle=bundle.to_json_dict(), require_primary=True,
        )
        height, used, capacity, peak_time = primary_admission_state(quote)
        conditions = admission_conditions(bundle, height, self.network, reviewed_network=self.network)
        require_absolute_admission(conditions, height=height, peak_time=peak_time)
        await require_relative_admission(
            conditions, bundle, provider=self.node, height=height, peak_time=peak_time, network=self.network,
        )
        estimates = quote.get("estimates")
        if (peak_time >= expires or conditions.before_seconds_absolute != expires
                or quote.get("target_times") != [300] or not isinstance(estimates, list)
                or len(estimates) != 1 or type(estimates[0]) is not int or estimates[0] < 0
                or max(estimates[0], mempool_fee_floor(int(conditions.cost), used, capacity)) > fee):
            raise ValueError("The signed fee or expiry does not satisfy current primary admission")

    async def push(self, bundle):
        return await self.node.push_tx_confirmed_in_primary_mempool(
            bundle.to_json_dict(),
            required_coin_id=hx(bundle.coin_spends[0].coin.name()),
            required_spend_bundle_id=hx(bundle.name()),
            timeout_seconds=10,
            poll_seconds=1,
        )


async def require_descendant(node, earlier, later):
    """Do not splice a consistent token read across forks or an unbounded advance."""
    if earlier == later:
        return
    height, digest = later
    if not 0 < height - earlier[0] <= 32:
        raise TokenUnavailable("The token chain changed. Refresh the review.")
    for expected in range(height, earlier[0], -1):
        raw = await node.get_block_record_primary(hx(digest))
        try:
            row = raw["block_record"]
            if (raw["success"] is not True or type(row["height"]) is not int
                    or row["height"] != expected or bytes32.from_hexstr(row["header_hash"]) != digest):
                raise ValueError
            digest = bytes32.from_hexstr(row["prev_hash"])
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise TokenUnavailable("The original token block could not be verified.") from exc
    if digest != earlier[1]:
        raise TokenUnavailable("The original token block is no longer on the active chain.")
