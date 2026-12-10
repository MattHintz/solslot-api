"""Exact native Mainnet custody and owner-signed zero-price gift construction."""
from dataclasses import dataclass
import asyncio
from functools import partial
import re
from time import time

from chia_rs import G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_vault import vault_module
from solslot_puzzles.generation_vault_migration import verified_deed_transfer, verified_deed_transfer_spends
from solslot_puzzles.vault_driver import DEFAULT_IDENTITY_ATTEST_ROOT, puzzle_for_p2_vault

from .faucet import AGG_SIG_ME_DATA
from .generation_coin_evidence import read_confirmed_coin
from .generation_customer_context import current_customer_launch_bindings
from .generation_customer_portfolio import PrimarySingletonReader
from .generation_chain_evidence import _records_unchanged
from .generation_customer_vault import resolve_native_identity_vault
from .generation_deed_swap_reader import _parent
from .sols_market import _singleton_tip
from .sols_swap_execution import _primary_peak
from .vault_token_chain import TokenChain, TokenUnavailable
from .vault_token_support import hx
from .verified_holder_gift_evidence import require_native_deed


def ident(value):
    if not isinstance(value, str) or not re.fullmatch(r'0x[0-9a-f]{64}', value) or not int(value, 16):
        raise ValueError('An exact nonzero vault launcher or SmartDeed ID is required.')
    return value


def vault_signer(tip):
    fields = list(tip.inner.uncurry()[1].as_iter())
    key = fields[1].as_atom()
    if fields[2].as_int() != 1 or len(key) != 48:
        raise ValueError('Mainnet gifts currently require two verified Chia BLS owners.')
    return hx(key)


@dataclass(frozen=True)
class GiftDraft:
    spends: tuple
    complete: object


class GiftChain:
    signature_domain = AGG_SIG_ME_DATA['mainnet']

    def __init__(self, runtime, purchase_journals, *, clock=time):
        self.runtime, self.journals, self.clock = runtime, tuple(purchase_journals), clock
        self.native = TokenChain(runtime, clock=clock)
        if self.native.network != 'mainnet':
            raise ValueError('The dedicated gift chain requires Mainnet.')

    async def native_only(self, deed, generation):
        await asyncio.to_thread(require_native_deed, self.journals, deed, generation)

    def bindings(self):
        b = current_customer_launch_bindings(self.runtime.settings, self.runtime.index, now=int(self.clock()))
        if b.network != 'mainnet' or b.vault_module != vault_module('mainnet').get_tree_hash():
            raise ValueError('The reviewed Mainnet vault program changed.')
        return b

    async def ready(self):
        await self.native.require_network()
        b = self.bindings()
        evidence = self.runtime.index.evidence
        records = [evidence.registry.current]
        for cls in (GenerationPool, GenerationMint):
            histories = [h for h in evidence.economic_components.values() if isinstance(h.state, cls)]
            if len(histories) != 1:
                raise TokenUnavailable('Complete native pool and mint evidence is required.')
            records.append(histories[0].current)
        if not await _records_unchanged(records, self.runtime.provider):
            raise TokenUnavailable('The native generation changed. Refresh the saved gift.')
        await _primary_peak(self.runtime.provider)
        return b.generation

    async def quote_time(self):
        when = await self.native.timing()
        if not 0 <= int(self.clock()) - when <= 60:
            raise TokenUnavailable('The latest transaction block is too old for a two-owner review.')
        return when

    async def vault(self, launcher):
        b = self.bindings()
        current = await resolve_native_identity_vault(bindings=b, launcher=bytes32.from_hexstr(ident(launcher)), provider=self.runtime.provider)
        if (not current.identity_verified or current.network != 'mainnet' or current.generation != b.generation
                or current.root in (bytes32.zeros, DEFAULT_IDENTITY_ATTEST_ROOT)):
            raise ValueError('Both holders need current native identity verification.')
        tip = SingletonTip(current.launcher, current.inner, current.coin, current.parent_spend).validate()
        vault_signer(tip)
        return tip

    async def deed(self, launcher, sender):
        self.bindings()
        p = self.runtime.provider
        histories = [h for h in self.runtime.index.evidence.economic_components.values() if isinstance(h.state, GenerationMint)]
        if len(histories) != 1:
            raise ValueError('The native mint provenance is unavailable.')
        history = histories[0]
        entries = [item for step in history.transitions if step.edition is not None
                   for item in step.before.inventories(step.edition) if hx(item.terms.deed_launcher_id) == launcher]
        tip = await _singleton_tip(PrimarySingletonReader(p), launcher)
        if len(entries) != 1 or tip is None or hx(entries[0].coin.name()) not in {r.coin_id for r in tip.lineage}:
            raise ValueError('The SmartDeed is not in this generation\'s confirmed native issuance.')
        record = read_confirmed_coin(await p.get_coin_record_by_name_primary(tip.live.coin_id), bytes32.from_hexstr(tip.live.coin_id))
        if record.spent_height:
            raise ValueError('The selected SmartDeed already moved.')
        return HeldSmartDeedTip(history.state.launcher_id, bytes32.from_hexstr(launcher),
            puzzle_for_p2_vault(sender.launcher_id), record.coin, await _parent(p, record)).validate()

    async def prepare(self, sender, recipient, deed, at):
        if sender == recipient:
            raise ValueError('Choose a different verified recipient.')
        generation = hx(await self.ready())
        await self.native_only(ident(deed), generation)
        source, destination = await asyncio.gather(self.vault(ident(sender)), self.vault(ident(recipient)))
        owners = [vault_signer(v) for v in (source, destination)]
        if owners[0] == owners[1]:
            raise ValueError('Two distinct owner keys must approve this gift.')
        held = await self.deed(deed, source)
        arguments = dict(generation=bytes32.from_hexstr(generation), sender=source, recipient=destination,
                         deed=held, timestamp=at, network='mainnet')
        spends, target, operation = verified_deed_transfer_spends(**arguments)
        draft = GiftDraft(spends, partial(verified_deed_transfer, **arguments))
        completed, _ = draft.complete()
        await self.native.check_inputs(SpendBundle(list(spends), G2Element()))
        quote = dict(network='mainnet', generationId=generation, action='VERIFIED_DEED_GIFT',
            senderVaultId=sender, recipientVaultId=recipient, senderOwner=owners[0], recipientOwner=owners[1],
            deedId=deed, deedCoinId=hx(held.coin.name()), senderVaultCoinId=hx(source.coin.name()),
            recipientVaultCoinId=hx(destination.coin.name()), destinationDeedCoinId=hx(completed.successors[2].coin.name()),
            destinationInnerPuzzleHash=hx(target.get_tree_hash()), priceMojos='0', networkFeeMojos='0',
            timestamp=at, expiresAt=at+120, operationHash=hx(operation), mintLauncherId=hx(held.mint_launcher_id),
            senderIdentityRoot=hx(list(source.inner.uncurry()[1].as_iter())[4].as_atom()),
            recipientIdentityRoot=hx(list(destination.inner.uncurry()[1].as_iter())[4].as_atom()),
            poolLauncherId=hx(self.bindings().pool_launcher), bridgePolicyHash=hx(self.bindings().bridge_policy))
        return quote, draft

    async def observed(self, bundle, outputs):
        height = await self.native.height(bundle, outputs)
        if height:
            return 'confirmed', int(height)
        seen = await self.runtime.provider.observe_exact_protocol_bundle(bundle.to_json_dict())
        if seen is None:
            return None, None
        if seen.get('status') != 'MEMPOOL':
            raise TokenUnavailable('The exact gift receipt has not been verified against all of its outputs.')
        return 'submitted', None

    async def expired_unspent(self, bundle, expires):
        before = await _primary_peak(self.runtime.provider)
        height = await self.native.check_inputs(bundle)
        when = await self.native.timing()
        after = await _primary_peak(self.runtime.provider)
        return before == after and height == after[0] and when >= expires

    async def push(self, bundle, quote):
        await self.native.check_inputs(bundle)
        await self.native.admit(bundle, 0, quote['expiresAt'])
        if hx(await self.ready()) != quote['generationId']:
            raise ValueError('The gift generation changed.')
        await self.native_only(quote['deedId'], quote['generationId'])
        return await self.native.push(bundle)
