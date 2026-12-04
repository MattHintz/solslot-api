"""Read-only native authority and exact-bundle submission for the private R1 candidate."""

from dataclasses import dataclass
from pathlib import Path
from inspect import isawaitable
from .verified_peer_purchase_evidence import require_native_deed, restricted_deeds
from time import time
from chia_rs import Coin, G1Element
from chia_rs.sized_bytes import bytes32
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    puzzle_for_pk,
    puzzle_for_synthetic_public_key,
)
from solslot_puzzles import load_puzzle
from solslot_puzzles.holder_resale import MODULE
from solslot_puzzles.generation_vault import vault_inner
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from .generation_customer_launch import CustomerLaunchBindings
from .generation_customer_context import current_customer_launch_bindings
from .generation_customer_vault import resolve_native_identity_vault
from .generation_customer_portfolio import PrimarySingletonReader, _unspent
from .generation_coin_evidence import read_confirmed_coin
from .generation_deed_swap_reader import _parent
from .generation_deed_swap_execution import _require_admission
from .sols_market import _singleton_tip
from .sols_swap_execution import execution_confirmation_height, _primary_peak
from .protocol_admission import primary_admission_state
from .faucet import AGG_SIG_ME_DATA


def h(x):
    return "0x" + bytes(x).hex()


@dataclass(frozen=True)
class SaleBindings(CustomerLaunchBindings):
    def validate(self):
        if any(
            not isinstance(x, bytes32) or x == bytes32.zeros
            for x in (
                self.generation,
                self.preparation_manifest,
                self.pool_launcher,
                self.bridge_policy,
            )
        ):
            raise ValueError("missing sale generation binding")
        if self.vault_module != load_puzzle(MODULE).get_tree_hash():
            raise ValueError("sale program not active")
        return self


def sale_inner(**kwargs):
    _, args = vault_inner(**kwargs).uncurry()
    return load_puzzle(MODULE).curry(*args.as_iter())


class PaidSaleProgramUnavailable(ValueError):
    """A verified generation is bound to the original vault program."""


class SecondaryChain:
    """Construct only with a real published-collection registry and primary Testnet provider."""

    signature_domain = AGG_SIG_ME_DATA["testnet11"]

    def __init__(self, runtime, purchase_journals=()):
        self.runtime = runtime
        self.journals = tuple(Path(x).resolve() for x in purchase_journals)

    def native_only(self, deed, generation):
        require_native_deed(self.journals, deed, generation)

    def restricted(self, deeds, generation):
        return restricted_deeds(self.journals, deeds, generation)

    def clock(self):
        return int(time())

    def bindings(self):
        r = self.runtime
        if (
            r.provider.config.network != "testnet11"
            or not r.provider.config.primary_required
        ):
            raise ValueError("primary required")
        now = self.clock()
        try:
            return current_customer_launch_bindings(r.settings, r.index, now=now, paid_sale=True)
        except ValueError as primary:
            # Only a separately verified original binding identifies this deployment.
            # A stale node, bad generation or missing evidence remains an unknown state.
            try:
                original = current_customer_launch_bindings(r.settings, r.index, now=now)
            except ValueError:
                raise primary
            if original.vault_module != load_puzzle(MODULE).get_tree_hash():
                raise PaidSaleProgramUnavailable("This collection generation has no paid resale program.") from primary
            raise

    async def ready(self):
        binding = self.bindings()
        network = await self.runtime.provider.get_network_info_primary()
        if network.get("network_name") != "testnet11":
            raise ValueError("network changed")
        await _primary_peak(self.runtime.provider)
        return binding.generation

    async def quote_time(self):
        # Use the chain clock for bounded wallet validity. The final admission
        # re-estimates the exact signed aggregate. An old peak must not consume the signing window.
        q = await self.runtime.provider.get_fee_estimate(
            target_times=[300], cost=1_000_000, require_primary=True
        )
        _, _, _, peak_time = primary_admission_state(q)
        if not 0 <= self.clock() - peak_time <= 60:
            raise ValueError(
                "The current block is too old for a new wallet review. Please retry."
            )
        return peak_time

    async def vault(self, launcher):
        b = self.bindings()
        r = await resolve_native_identity_vault(
            bindings=b,
            launcher=bytes32.from_hexstr(launcher),
            provider=self.runtime.provider,
            inner_factory=sale_inner,
        )
        if not r.identity_verified or r.generation != b.generation:
            raise ValueError("verification is no longer current")
        return SingletonTip(r.launcher, r.inner, r.coin, r.parent_spend).validate()

    async def deed(self, launcher, seller):
        self.bindings()
        p = self.runtime.provider
        (history,) = (
            x
            for x in self.runtime.index.evidence.economic_components.values()
            if isinstance(x.state, GenerationMint)
        )
        entries = [
            item
            for t in history.transitions
            if t.edition is not None
            for item in t.before.inventories(t.edition)
            if h(item.terms.deed_launcher_id) == launcher
        ]
        t = await _singleton_tip(PrimarySingletonReader(p), launcher)
        if (
            len(entries) != 1
            or t is None
            or h(entries[0].coin.name()) not in {r.coin_id for r in t.lineage}
        ):
            raise ValueError("mint provenance unavailable")
        r = read_confirmed_coin(
            await p.get_coin_record_by_name_primary(t.live.coin_id),
            bytes32.from_hexstr(t.live.coin_id),
        )
        if r.spent_height:
            raise ValueError("deed has moved")
        return HeldSmartDeedTip(
            history.state.launcher_id,
            bytes32.from_hexstr(launcher),
            puzzle_for_p2_vault(seller.launcher_id),
            r.coin,
            await _parent(p, r),
        ).validate()

    async def funding(self, owner_key, minimum, coin_id=None):
        pk = G1Element.from_bytes(owner_key)
        rows = []
        for ph in {
            puzzle_for_pk(pk).get_tree_hash(),
            puzzle_for_synthetic_public_key(pk).get_tree_hash(),
        }:
            rows.extend(await _unspent(self.runtime.provider, ph))
        found = sorted(
            (
                r.coin
                for r in rows
                if int(r.coin.amount) >= minimum
                and (coin_id is None or h(r.coin.name()) == coin_id)
            ),
            key=lambda c: (c.amount, c.name()),
        )
        if not found:
            raise ValueError(
                "no confirmed wallet funding coin covers this price and fee"
            )
        return found[0]

    async def push(self, bundle, fee, expires, *, before_broadcast=None):
        node = self.runtime.provider
        raw = bundle.to_json_dict()
        seen = await node.observe_exact_protocol_bundle(raw)
        if seen is not None:
            if seen.get("status") not in ("CONFIRMED", "MEMPOOL"):
                raise ValueError("Unexpected node response")
            return
        await _require_admission(
            node,
            {"feeTargetSeconds": 300, "feeMojos": str(fee), "spendBundle": raw},
            bundle,
            expires,
        )
        # Re-read the current purchase journals after all slow node checks. A node
        # observation above is read-only and can progress even when recovery is busy.
        if before_broadcast:
            extra = before_broadcast()
            if isawaitable(extra):
                await extra
        result = await node.push_tx_confirmed_in_primary_mempool(
            raw,
            required_coin_id=h(bundle.coin_spends[0].coin.name()),
            required_spend_bundle_id=h(bundle.name()),
            timeout_seconds=10,
            poll_seconds=1,
        )
        if result.get("status") not in ("CONFIRMED", "MEMPOOL"):
            raise ValueError("The node has not acknowledged this sale")

    async def height(self, bundle, outputs):
        if not outputs:
            raise ValueError("empty expected outputs")
        node = self.runtime.provider
        heights = [
            await execution_confirmation_height(node, bundle, x, concurrent_inputs=True)
            for x in outputs
        ]
        return heights[0] if heights[0] and len(set(heights)) == 1 else None
