"""Owner-private current-generation holdings from primary-node evidence.

This reader has no funding, signing, reservation or submission interface. An
empty result requires a complete read; missing authority is never a zero. Mint
history supplies the deed universe and immutable terms, not legacy account rows.
"""
from __future__ import annotations

import asyncio
import time

from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD, SINGLETON_MOD_HASH
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_registry import PauseScope
from solslot_puzzles.generation_statutes import GenerationStatutes
from .generation_deed_swap import current_collections
from solslot_puzzles.generation_sgt import SGTOutput
from solslot_puzzles.generation_vault import sgt_owner
from solslot_puzzles.holdings import HoldingKind
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from solslot_puzzles.vault_sols_v1 import puzzle_for_vault_sols_cat
from solslot_puzzles.vault_token_transfers import token_receive_inner, token_full_puzzle
from .vault_token_custody import native_token_vault

from .generation_chain_evidence import current_evidence_unchanged
from .generation_coin_evidence import read_confirmed_coin
from .generation_registry_evidence import _spend
from .sols_market import _singleton_tip

MAX_COINS = 512
MAX_DEEDS = 1000


def h(value):
    return '0x' + value.hex()


def collection_thumbnail(metadata):
    """Use the sealed property's cover, or its first other property image."""
    media = metadata.get('media')
    if not isinstance(media, list):
        return None
    images = []
    seen = set()
    for item in sorted((value for value in media if isinstance(value, dict)),
                       key=lambda value: value.get('role') != 'hero'):
        if (item.get('role') not in ('hero', 'gallery', 'site', 'rendering')
                or not str(item.get('mimeType', '')).startswith('image/')
                or not isinstance(item.get('uris'), list)):
            continue
        url = next((uri for uri in item['uris'] if isinstance(uri, str) and uri.startswith('https://')), None)
        if url and url not in seen:
            images.append({'url': url, 'alt': item.get('alt') if isinstance(item.get('alt'), str) else ''})
            seen.add(url)
    if not images:
        return None
    cover, *alternatives = images
    if alternatives:
        cover['alternatives'] = alternatives
    return cover


class PrimarySingletonReader:
    """Adapt the generic executed-singleton reader without advisory fallback."""
    def __init__(self, provider):
        self.provider = provider

    async def get_coin_record_by_name(self, identity):
        return await self.provider.get_coin_record_by_name_primary(identity)

    async def get_puzzle_and_solution(self, identity, height):
        return await self.provider.get_puzzle_and_solution_primary(identity, height)

    async def get_coin_records_by_parent_ids(self, identities, *, include_spent=False):
        return await self.provider.get_coin_records_by_parent_ids_primary(
            identities, include_spent=include_spent)


async def _unspent(provider, puzzle_hash):
    raw = await provider.get_coin_records_by_puzzle_hash_primary(h(puzzle_hash), include_spent=False)
    if not isinstance(raw, list) or len(raw) > MAX_COINS:
        raise ValueError('portfolio coin evidence exceeds its bound')
    records = []
    for value in raw:
        coin = Coin.from_json_dict(value['coin'])
        record = read_confirmed_coin(value, coin.name(), allow_zero=True)
        if record.spent_height or coin.puzzle_hash != puzzle_hash:
            raise ValueError('portfolio query returned inconsistent custody')
        records.append(record)
    if len({record.coin.name() for record in records}) != len(records):
        raise ValueError('portfolio query returned duplicate coins')
    return records


async def _sols_balance(provider, config, launcher, observed, *, custody_hash=None):
    if custody_hash is None:
        custody_hash = puzzle_for_vault_sols_cat(config=config, vault_launcher_id=launcher).get_tree_hash()
    records = await _unspent(provider, custody_hash)
    total, rejected = 0, 0
    for record in records:
        if record.coin.amount == 0:
            # Zero-value coins cannot add a balance. They can be sent to a
            # public puzzle hash without owning its CAT and must not break it.
            rejected += 1
            continue
        parent = read_confirmed_coin(await provider.get_coin_record_by_name_primary(
            h(record.coin.parent_coin_info)), record.coin.parent_coin_info, allow_zero=True)
        if parent.spent_height != record.confirmed_height:
            raise ValueError('Sols parent is not the confirmed atomic source')
        spend = _spend(await provider.get_puzzle_and_solution_primary(
            h(parent.coin.name()), parent.spent_height), parent.coin)
        mod, args = Program.from_bytes(bytes(spend.puzzle_reveal)).uncurry()
        fields = list(args.as_iter())
        # Anyone can send dust to a CAT puzzle hash. A confirmed spend of a
        # parent using this exact CAT tail proves native CAT lineage admission.
        if (mod != CAT_MOD or len(fields) != 3 or fields[0].as_atom() != CAT_MOD.get_tree_hash()
                or fields[1].as_atom() != config.permanent_rules.sols_tail_hash):
            rejected += 1
            continue
        additions, cost = compute_additions_with_cost(spend, max_cost=250_000_000)
        if cost > 250_000_000:
            raise ValueError('Sols ancestry exceeds the portfolio read budget')
        if record.coin not in additions:
            raise ValueError('Sols custody coin is absent from its executed parent')
        total += record.coin.amount
        observed.extend((parent, record))
    return total, rejected


async def _dashboard_sols(provider, config, snapshot, launcher, record, observed):
    """Count each custody form once. Pending/reserved coins stay out of send quotes."""
    restricted, ignored = await _sols_balance(provider, config, launcher, observed)
    tip = await native_token_vault(snapshot, launcher, record, provider, config.pool_launcher_id,
                                  config.permanent_rules.zkpassport_policy_hash, pinned_module=config.vault_v2_mod_hash)
    if tip is None:
        return 0, restricted, ignored
    portable = token_full_puzzle(token_receive_inner(tip), config.permanent_rules.sols_tail_hash).get_tree_hash()
    if portable == puzzle_for_vault_sols_cat(config=config, vault_launcher_id=launcher).get_tree_hash():
        raise ValueError("Two custody forms resolve to the same address")
    transferable, skipped = await _sols_balance(provider, config, launcher, observed, custody_hash=portable)
    return transferable, restricted, ignored+skipped


async def read_current_portfolio(*, snapshot, evidence, sgt_bindings, provider,
                                 metadata_for_edition, checked_at=None, companion=None):
    generation = bytes32.from_hexstr(snapshot['generationId'])
    launcher = bytes32.from_hexstr(snapshot['vault']['vaultLauncherId'])
    if (snapshot['network'] != 'testnet11' or sgt_bindings.generation != generation
            or evidence.registry.state.generation != generation
            or (await provider.get_network_info_primary()).get('network_name') != 'testnet11'):
        raise ValueError('portfolio generation or primary network changed')
    pools = [history.state for history in evidence.economic_components.values()
             if isinstance(history.state, GenerationPool)]
    mints = [history for history in evidence.economic_components.values()
             if isinstance(history.state, GenerationMint)]
    if len(pools) != 1 or len(mints) != 1:
        raise ValueError('portfolio native authorities are incomplete')
    pool, mint = pools[0], mints[0]
    if (pool.generation != generation or mint.state.generation != generation
            or mint.state.pool_id != pool.launcher_id):
        raise ValueError('portfolio economic authorities differ')
    vault_record = read_confirmed_coin(await provider.get_coin_record_by_name_primary(
        snapshot['vault']['currentCoinId']), bytes32.from_hexstr(snapshot['vault']['currentCoinId']))
    if (vault_record.spent_height or h(vault_record.coin.puzzle_hash) != snapshot['vault']['currentPuzzleHash']
            or vault_record.confirmed_height != snapshot['vault']['confirmedHeight']):
        raise ValueError('portfolio vault changed since its native observation')
    observed = [vault_record]
    transferable, restricted, rejected = await _dashboard_sols(
        provider, pool.config(), snapshot, launcher, vault_record, observed)
    tree, _ = evidence.holdings.state
    owner = sgt_owner(generation, launcher).get_tree_hash()
    sgt = locked = 0
    for identity, holding in tree.holdings.items():
        if holding.owner_hash != owner or holding.kind not in (HoldingKind.HOLDER, HoldingKind.LOCKED_HOLDER):
            continue
        record = read_confirmed_coin(await provider.get_coin_record_by_name_primary(h(identity)), identity)
        expected = SGTOutput(holding.kind, owner, holding.amount, holding.lock_id).full(sgt_bindings)
        if (record.spent_height or record.coin.puzzle_hash != expected.get_tree_hash()
                or record.coin.puzzle_hash != holding.puzzle_hash or record.coin.amount != holding.amount):
            raise ValueError('SGT holding differs from authenticated native ledger')
        observed.append(record)
        if holding.kind == HoldingKind.HOLDER:
            sgt += holding.amount
        else:
            locked += holding.amount

    originals = []
    for transition in mint.transitions:
        if transition.edition is not None:
            edition = transition.edition
            if edition.generation != generation:
                raise ValueError('portfolio edition belongs to another generation')
            originals.extend((edition, offset, item) for offset, item in enumerate(
                transition.before.inventories(edition)))
    if (len(originals) != mint.state.issued_count or len(originals) > MAX_DEEDS
            or len({item.terms.deed_launcher_id for _, _, item in originals}) != len(originals)):
        raise ValueError('portfolio minted universe exceeds its bound or duplicates a deed')
    companion_ids = set()
    if companion:
        companion_ids = {item.terms.deed_launcher_id for _, _, item in companion.entries}
        if any(item.terms.deed_launcher_id in companion_ids for _, _, item in originals):
            raise ValueError('The current and companion issuers claim the same deed')
        originals.extend(companion.entries)
    limit = asyncio.Semaphore(4)
    primary = PrimarySingletonReader(provider)

    async def held(edition, offset, original):
        async with limit:
            terms = original.terms
            structure = Program.to((SINGLETON_MOD_HASH,
                (terms.deed_launcher_id, terms.deed_launcher_puzzle_hash)))
            expected = SINGLETON_MOD.curry(structure, puzzle_for_p2_vault(launcher)).get_tree_hash()
            candidates = await _unspent(provider, expected)
            if not candidates:
                return None
            tip = await _singleton_tip(primary, h(terms.deed_launcher_id))
            if tip is None or h(original.coin.name()) not in {node.coin_id for node in tip.lineage}:
                raise ValueError('portfolio deed lacks its confirmed generation mint ancestry')
            matching = [record for record in candidates if h(record.coin.name()) == tip.live.coin_id]
            if not matching:
                # Unrelated dust is not a minted SmartDeed.
                return None
            if len(matching) != 1 or tip.live.puzzle_hash != h(expected) or matching[0].coin.amount != 1:
                raise ValueError('portfolio singleton custody differs')
            observed.append(matching[0])
            is_companion = terms.deed_launcher_id in companion_ids
            metadata = companion.metadata if is_companion else metadata_for_edition(edition)
            allocation = metadata['deedAllocation'][offset]
            if (allocation['sharePpm'] != terms.share_ppm
                    or int(allocation['parValueMojos']) != edition.rows[offset].sealed_par_mojos):
                raise ValueError('portfolio public metadata differs from minted allocation')
            return {'deedId': allocation['deedId'], 'deedLauncherId': h(terms.deed_launcher_id),
                'deedCoinId': tip.live.coin_id, 'collectionId': metadata['collectionId'],
                'protocolCollectionId': h(edition.collection),
                'collectionSlug': metadata['collectionId'], 'collectionTitle': metadata['title'],
                'collectionSummary': metadata.get('summary'), 'metadataRoot': h(edition.metadata_root),
                'collectionImage': collection_thumbnail(metadata), 'deedNumber': offset + 1,
                'sharePpm': terms.share_ppm, 'parValueMojos': str(edition.rows[offset].sealed_par_mojos),
                **({'issuerGenerationId': h(companion.mint.generation), 'issuerLauncherId': h(companion.mint.launcher_id),
                    'canPreviewDeedSwap': False} if is_companion else {}),
                'assetClass': edition.asset_class, 'chainVerified': True,
                'confirmedHeight': tip.live.confirmed_height, 'custody': 'P2_VAULT'}

    holdings = [item for item in await asyncio.gather(*(held(*item) for item in originals)) if item is not None]
    for record in observed:
        again = read_confirmed_coin(await provider.get_coin_record_by_name_primary(
            h(record.coin.name())), record.coin.name(), allow_zero=True)
        if again != record:
            raise ValueError('portfolio changed during observation')
    if not await current_evidence_unchanged(evidence, provider=provider):
        raise ValueError('portfolio generation authority changed during observation')
    if companion:
        await companion.require_same_tip(provider)
    closed = {'available': False, 'state': 'NOT_YET_AVAILABLE',
        'reason': 'This action is not enabled for the current Testnet release.', 'path': '/'}
    verified = snapshot['vault']['identityVerified']
    checked = int(time.time()) if checked_at is None else checked_at
    capabilities = {name: dict(closed) for name in ('primaryPurchase', 'solsToDeed', 'deedToSols', 'bridge', 'liquidity')}
    if holdings:
        by_deed = {h(item.terms.deed_launcher_id): edition.collection for edition, _, item in originals}
        statutes = next((item for item in evidence.economic_components.values() if isinstance(item.state, GenerationStatutes)), None)
        current_values = {r.collection_id for r in current_collections(statutes)
                          if r.status == 1 and r.valid_after <= checked < r.valid_until} if statutes else set()
        if evidence.registry.state.pause_mask & PauseScope.NEW_OFFERS:
            reason = 'The Testnet exchange is paused. Your SmartDeeds remain in your vault.'
        else:
            for item in holdings:
                item['canPreviewDeedSwap'] = (verified and 'issuerGenerationId' not in item
                    and by_deed[item['deedLauncherId']] in current_values)
            if any(item['canPreviewDeedSwap'] for item in holdings):
                capabilities['deedToSols']['state'] = 'PREVIEW'
                reason = 'Preview the payout and check wallet availability.'
            elif not verified:
                reason = 'Complete your vault’s private ID check to preview a swap.'
            else:
                reason = 'Your SmartDeeds are in this vault. A current, approved collection value is required to quote a swap.'
        capabilities['deedToSols']['reason'] = reason
    return {'schemaVersion': 1, 'network': 'testnet11',
        'vault': {'launcherId': h(launcher), 'authType': snapshot['authType'],
            'identityConfirmed': verified, 'eligibilityReason': None if verified else 'FRESH_ID_REQUIRED'},
        'balances': {'solsMojos': str(transferable+restricted), 'solsCoverage': 'CURRENT_GENERATION_VAULT',
            'solsTransferableCustodyMojos': str(transferable), 'solsRestrictedMojos': str(restricted),
            'sgtMojos': str(sgt), 'sgtLockedMojos': str(locked), 'sgtCoverage': 'CURRENT_GENERATION_LEDGER'},
        'holdings': holdings, 'vouchers': [], 'pendingOperations': [], 'recentActivity': [],
        'opportunities': [], 'capabilities': capabilities,
        'recommendedAction': {'kind': 'EXPLORE' if verified else 'VERIFY_IDENTITY',
            'label': 'Explore properties' if verified else 'Continue private ID check',
            'path': '/' if verified else '/verify-identity'},
        'verification': {'holdingsSource': 'CURRENT_GENERATION_PRIMARY_NODE',
            'generationId': h(generation), 'checkedAt': checked,
            'verifiedHoldingCount': len(holdings), 'rejectedHoldingCandidateCount': rejected,
            'marketOutcome': 'PAUSED', 'mintedDeedsChecked': len(originals)}}
