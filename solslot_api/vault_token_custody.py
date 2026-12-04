"""Read-only, allowlisted reconstruction of an enrolled vault and its token custody."""

import time
from dataclasses import dataclass
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_LAUNCHER_HASH,
    puzzle_for_singleton,
)
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia_rs.sized_bytes import bytes32
from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_vault import vault_inner
from solslot_puzzles.vault_driver import (
    AUTH_TYPE_BLS,
    one_leaf_merkle_root,
    puzzle_hash_for_p2_vault,
)
from solslot_puzzles.vault_token_transfers import SUPPORTED_VAULT_MODS
from .generation_coin_evidence import read_confirmed_coin
from .generation_customer_launch import CustomerLaunchBindings
from .generation_registry_evidence import _spend
from .holder_cash_journal import hx

ORIGINAL = "vault_singleton_inner_generation_v1.clsp"
PAID = "vault_holder_resale_v1.clsp"
NAMES = (ORIGINAL, "vault_singleton_inner_v2.clsp", PAID)


def reviewed_modules():
    # Compiled artifacts must match the separate, fixed native signing allowlist.
    modules = tuple(load_puzzle(n) for n in NAMES)
    if frozenset(m.get_tree_hash() for m in modules) != SUPPORTED_VAULT_MODS or len(
        SUPPORTED_VAULT_MODS
    ) != len(modules):
        raise ValueError("Unsupported token custody program.")
    return modules


def factory_for_vault_module(module_hash):
    matches = [m for m in reviewed_modules() if m.get_tree_hash() == module_hash]
    if len(matches) != 1:
        raise ValueError("Unsupported token custody program.")

    def inner(**args):
        _, tail = vault_inner(**args).uncurry()
        return matches[0].curry(*tail.as_iter())

    return inner


@dataclass(frozen=True)
class HolderReadBindings(CustomerLaunchBindings):
    """Account capabilities only. This class is never admitted for fresh issuance/enrollment."""

    def validate(self):
        if any(
            not isinstance(v, bytes32) or v == bytes32.zeros
            for v in (
                self.generation,
                self.preparation_manifest,
                self.pool_launcher,
                self.bridge_policy,
                self.vault_module,
            )
        ):
            raise ValueError("Missing holder generation binding.")
        factory_for_vault_module(self.vault_module)
        return self


async def account_snapshot(rt, launcher, owner):
    """Existing private registration or canonical readback of an enrolled alternate-program holder."""
    try:
        result = rt.current_vault_snapshot(launcher)
    except (ValueError, KeyError):
        from .generation_customer_context import current_customer_launch_bindings
        from .generation_customer_vault import trace_current_customer_vault

        b = current_customer_launch_bindings(
            rt.settings, rt.index, now=int(time.time()), holder_read=True
        )
        if b.vault_module == load_puzzle(ORIGINAL).get_tree_hash():
            raise ValueError("A current registration is required for this vault.")
        if (
            hx(b.generation) != rt.settings.deployment_generation_id
            or rt.settings.network != "testnet11"
        ):
            raise ValueError("The account generation changed.")
        l = bytes32.from_hexstr(launcher)
        rec = owner.vault_record
        if rec.launcher_id != l or rec.auth_type not in (1, 3):
            raise ValueError("Vault enrollment changed.")
        p = rt.provider
        parent = read_confirmed_coin(
            await p.get_coin_record_by_name_primary(launcher), l
        )
        if (
            parent.coin.puzzle_hash != SINGLETON_LAUNCHER_HASH
            or parent.coin.amount != 1
            or not parent.spent_height
        ):
            raise ValueError("Vault creation is unconfirmed.")
        spend = _spend(
            await p.get_puzzle_and_solution_primary(launcher, parent.spent_height),
            parent.coin,
        )
        outputs, _ = compute_additions_with_cost(spend, max_cost=5_000_000)
        odd = [coin for coin in outputs if coin.amount % 2]
        if len(odd) != 1 or odd[0].amount != 1:
            raise ValueError("The vault origin changed.")
        eve = read_confirmed_coin(
            await p.get_coin_record_by_name_primary(hx(odd[0].name())), odd[0].name()
        )
        if (
            eve.coin != odd[0]
            or eve.confirmed_height != parent.spent_height
            or rec.full_puzhash != eve.coin.puzzle_hash
            or rec.p2_vault_puzhash != puzzle_hash_for_p2_vault(l)
        ):
            raise ValueError("The vault launch is not atomic.")
        live = await trace_current_customer_vault(
            bindings=b,
            launcher=l,
            owner_pubkey=rec.owner_pubkey,
            auth_type=rec.auth_type,
            initial_coin=odd[0],
            provider=p,
            inner_factory=factory_for_vault_module(b.vault_module),
        )
        if (
            read_confirmed_coin(await p.get_coin_record_by_name_primary(launcher), l)
            != parent
        ):
            raise ValueError("The vault origin changed during verification.")
        result = dict(
            network="testnet11",
            generationId=hx(b.generation),
            vault=live.public(),
            p2VaultPuzzleHash=hx(puzzle_hash_for_p2_vault(l)),
            owner=owner.owner_key,
            ownerPublicKey=hx(rec.owner_pubkey),
            authType=owner.auth_type,
        )
    if (
        result["owner"].lower() != owner.owner_key.lower()
        or result["authType"] != owner.auth_type
        or result["vault"]["vaultLauncherId"] != launcher
        or result["generationId"] != rt.settings.deployment_generation_id
        or result["network"] != "testnet11"
    ):
        raise PermissionError("The enrolled vault owner changed.")
    return result


async def native_token_vault(
    snapshot, launcher, record, provider, pool_id, bridge_policy, *, pinned_module
):
    if snapshot["authType"] != "chia_bls":
        return None
    key = bytes.fromhex(snapshot["ownerPublicKey"].removeprefix("0x"))
    if snapshot["owner"].lower() != hx(key):
        raise ValueError("The enrolled owner and current vault key differ.")
    _, fields = vault_inner(
        vault_launcher_id=launcher,
        owner_pubkey=key,
        auth_type=AUTH_TYPE_BLS,
        members_merkle_root=one_leaf_merkle_root(key),
        pool_launcher_id=pool_id,
        identity_attest_root=bytes32.from_hexstr(
            snapshot["vault"]["identityAttestRoot"]
        ),
        zkpassport_bridge_policy_hash=bridge_policy,
    ).uncurry()
    args = tuple(fields.as_iter())
    matches = [
        (m.get_tree_hash(), i)
        for m in reviewed_modules()
        if puzzle_for_singleton(launcher, i := m.curry(*args)).get_tree_hash()
        == record.coin.puzzle_hash
    ]
    if len(matches) != 1 or matches[0][0] != pinned_module:
        raise ValueError(
            "The confirmed vault and the pool's supported custody program differ."
        )
    parent_id = record.coin.parent_coin_info
    parent = read_confirmed_coin(
        await provider.get_coin_record_by_name_primary(hx(parent_id)), parent_id
    )
    if parent.spent_height != record.confirmed_height:
        raise ValueError("The vault parent differs from the current singleton.")
    spend = _spend(
        await provider.get_puzzle_and_solution_primary(
            hx(parent_id), parent.spent_height
        ),
        parent.coin,
    )
    return SingletonTip(launcher, matches[0][1], record.coin, spend).validate()
