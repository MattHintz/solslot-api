"""Reopen an original, same-generation custody vault using its customer's own signature.

Genesis may create a customer-compatible custody singleton before the registration
service exists. Its origin is the immutable preparation plus a verified launcher
spend. Keep that origin separate from retail launch receipts and administrator roles.
"""
import asyncio
from dataclasses import dataclass
from hashlib import sha256

from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH, puzzle_for_singleton
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from eth_keys import keys
from solslot_puzzles.vault_driver import AUTH_TYPE_BLS, AUTH_TYPE_SECP256K1, puzzle_for_p2_vault

from .generation_customer_vault import h, trace_current_customer_vault
from .generation_registry_evidence import _spend
from .mainnet_registration_provider import NODE_ERRORS
from .public_registration_funding import PublicRegistrationError
from .state import VaultRecord
from .vault_chain_evidence import read_vault_coin


@dataclass(frozen=True)
class GenesisVault:
    launcher: bytes32
    funding_parent: bytes32
    initial: Coin
    public_key: bytes
    owner: str
    auth: int
    auth_name: str


class GenesisCustomerVaults:
    def __init__(self, preparation):
        from .generation_customer_runtime import normalized_owner
        if preparation.network != 'mainnet':
            raise ValueError('genesis customer discovery requires mainnet')
        self.manifest = bytes32.from_hexstr(preparation.manifest_hash)
        self.by_launcher, self.by_owner, self.observations, self.locks = {}, {}, {}, {}
        for admin in preparation.administrators:
            public = bytes.fromhex(admin.custody_owner_public_key[2:])
            if admin.custody_auth_type == AUTH_TYPE_BLS:
                auth, key_owner = 'chia_bls', h(public)
            elif admin.custody_auth_type == AUTH_TYPE_SECP256K1:
                auth, key_owner = 'evm', keys.PublicKey.from_compressed_bytes(public).to_checksum_address()
            else:
                raise ValueError('unsupported genesis custody proof')
            owner = normalized_owner(key_owner, auth)
            if owner != normalized_owner(admin.wallet.removeprefix('chia_bls:'), auth):
                raise ValueError('genesis enrollment and custody owner differ')
            launcher = bytes32.from_hexstr(admin.custody.launcher_id)
            initial = Coin(launcher, puzzle_for_singleton(launcher, preparation.custody_inner(admin)).get_tree_hash(), 1)
            vault = GenesisVault(launcher, bytes32.from_hexstr(admin.custody.funding_coin_id), initial,
                                 public, owner, admin.custody_auth_type, auth)
            self.by_launcher[h(launcher)] = self.by_owner[(auth, owner)] = vault
            self.locks[launcher] = asyncio.Lock()

    def check_registry(self, registry, vault, *, register):
        other = (registry.get_by_evm(vault.owner) if vault.auth_name == 'evm'
                 else registry.get_by_bls(vault.public_key))
        record = registry.get(vault.launcher)
        if (other is not None and other.launcher_id != vault.launcher) or (record is not None and (
                record.auth_type != vault.auth or bytes(record.owner_pubkey) != vault.public_key
                or record.p2_vault_puzhash != puzzle_for_p2_vault(vault.launcher).get_tree_hash()
                or record.full_puzhash != vault.initial.puzzle_hash
                or (record.owner_evm_address or '').lower() != (vault.owner.lower() if vault.auth_name == 'evm' else ''))):
            raise ValueError('genesis and registered custody differ')
        if register and record is None:
            # The registry is a rebuildable projection used by owner challenges.
            # Only retail creation has a registration bundle receipt and dispatch timestamp.
            registry.record(VaultRecord(vault.launcher, vault.initial.puzzle_hash,
                puzzle_for_p2_vault(vault.launcher).get_tree_hash(), vault.auth, vault.public_key,
                vault.owner if vault.auth_name == 'evm' else None, '', 0.0))

    async def observe(self, runtime, vault, *, fresh=False, register=False):
        from .generation_customer_context import current_customer_launch_bindings
        async with self.locks[vault.launcher]:
            now = int(runtime.clock())
            saved = self.observations.get(vault.launcher)
            try:
                bindings = current_customer_launch_bindings(runtime.settings, runtime.index, now=now)
                if bindings.network != 'mainnet' or bindings.preparation_manifest != self.manifest:
                    raise ValueError('genesis preparation changed')
                existing = runtime.store.confirmed_owner(vault.owner, vault.auth_name)
                if existing is not None and existing['vaultLauncherId'] != h(vault.launcher):
                    raise ValueError('conflicting retail registration')
                if fresh or saved is None or not 0 <= now - saved[0] < 30:
                    async with asyncio.timeout(25):
                        provider = runtime.provider
                        async def read(coin_id):
                            return read_vault_coin(await provider.get_coin_record_by_name_primary(h(coin_id)), coin_id)
                        origin = await read(vault.launcher)
                        if origin.coin != Coin(vault.funding_parent, SINGLETON_LAUNCHER_HASH, 1) or not origin.spent_height:
                            raise ValueError('genesis custody launcher changed')
                        spend = _spend(await provider.get_puzzle_and_solution_primary(h(vault.launcher), origin.spent_height),
                                       origin.coin)
                        additions, _ = compute_additions_with_cost(spend, max_cost=5_000_000)
                        initial = await read(vault.initial.name())
                        if ([coin for coin in additions if coin.amount % 2] != [vault.initial] or
                                initial.coin != vault.initial or initial.confirmed_height != origin.spent_height):
                            raise ValueError('genesis custody origin changed')
                        evidence = await trace_current_customer_vault(bindings=bindings, launcher=vault.launcher,
                            owner_pubkey=vault.public_key, auth_type=vault.auth, initial_coin=vault.initial, provider=provider)
                        if await read(vault.launcher) != origin:
                            raise ValueError('genesis custody changed during verification')
                    self.observations[vault.launcher] = (int(runtime.clock()), evidence)
                self.check_registry(runtime.registry, vault, register=register)
                return self.observations[vault.launcher][1]
            except (*NODE_ERRORS, RuntimeError) as exc:
                self.observations.pop(vault.launcher, None)
                raise PublicRegistrationError('CUSTOMER_REGISTRATION_TEMPORARILY_UNAVAILABLE',
                      'We could not verify your existing vault. Please try again. No new vault was requested.') from exc

    def snapshot(self, runtime, vault, bindings):
        from .generation_customer_runtime import customer_binding_profile
        checked, evidence = self.observations.get(vault.launcher, (None, None))
        if checked is None or not 0 <= int(runtime.clock()) - checked <= 60:
            raise ValueError('CURRENT_CUSTOMER_CUSTODY_OBSERVATION_UNAVAILABLE')
        _, profile = customer_binding_profile(runtime.store.generation_id, bindings)
        reference = sha256(b'solslot.mainnet.genesis-customer-vault.v1'
                           + bytes(self.manifest) + bytes(vault.launcher)).digest()
        return dict(schema='solslot.current-customer-session.v1', generationId=runtime.store.generation_id,
            network=bindings.network, checkedAt=checked, vault=evidence.public(), origin='GENESIS',
            owner=vault.owner, authType=vault.auth_name, ownerPublicKey=h(vault.public_key),
            # Public session schema always identifies the registration origin. This reproducible
            # reference is domain-separated from retail receipts and carries no spend authority.
            registrationId=h(reference), profileHash=profile,
            p2VaultPuzzleHash=h(puzzle_for_p2_vault(vault.launcher).get_tree_hash()),
            pollAfterSeconds=30)
