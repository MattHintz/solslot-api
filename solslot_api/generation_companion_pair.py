"""Read an explicitly registered two-deed Testnet edition from its native mint."""
import asyncio
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Literal

from chia.types.blockchain_format.program import Program
from chia_rs.sized_bytes import bytes32
from pydantic import Field
from solslot_puzzles.generation_economic_reader import decode_initial_economic_inner, reconstruct_economic_successor
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_registry_reader import decode_registry_inner
from solslot_puzzles.property_metadata import commit_metadata
from solslot_puzzles.property_registry_driver import canonicalise_property_id

from .generation_chain_evidence import _history
from .generation_execution import Hash, Model
from .generation_registry_evidence import resolve_registry_tip
from .generation_coin_evidence import read_confirmed_coin


class CompanionPairRegistration(Model):
    schema_id: Literal['solslot.companion-deed-pair.v1'] = Field(alias='schema')
    network: Literal['testnet11']
    hostGeneration: Hash
    vault: Hash
    generation: Hash
    issuer: Hash
    registry: Hash
    governance: Hash
    administrator: Hash
    initialMint: str
    initialRegistry: str
    edition: Hash
    deeds: tuple[Hash, Hash]
    metadata: dict


@dataclass(frozen=True)
class VerifiedCompanionPair:
    mint: GenerationMint
    entries: tuple
    metadata: dict
    terminal_records: tuple

    async def require_same_tip(self, provider):
        for expected in self.terminal_records:
            identity = expected.coin.name()
            current = read_confirmed_coin(await provider.get_coin_record_by_name_primary('0x'+identity.hex()), identity)
            if current.coin != expected.coin or current.confirmed_height != expected.confirmed_height or current.spent_height:
                raise ValueError('The companion authority changed during the read')


async def read_companion_pair(settings, snapshot, provider, *, requested_deed=None):
    path = getattr(settings, 'generation_companion_pair_path', None)
    digest = getattr(settings, 'generation_companion_pair_sha256', None)
    if path is None and digest is None:
        return None
    if not path or not digest or snapshot['network'] != 'testnet11' or settings.network != 'testnet11':
        raise ValueError('The companion edition registration is incomplete')
    with Path(path).open('rb') as src:
        content = src.read(262145)
    if len(content) > 262144 or sha256(content).hexdigest() != digest:
        raise ValueError('The companion edition registration differs from the reviewed copy')
    reg = CompanionPairRegistration.model_validate_json(content)
    if reg.hostGeneration != snapshot['generationId'] or reg.hostGeneration != settings.deployment_generation_id:
        raise ValueError('The companion registration belongs to another deployment')
    if reg.vault != snapshot['vault']['vaultLauncherId'] or (requested_deed and requested_deed not in reg.deeds):
        return None
    if not snapshot['vault']['identityVerified'] or len(set(reg.deeds)) != 2 or reg.generation == reg.hostGeneration:
        raise ValueError('The companion edition needs a verified holder and two distinct external deeds')
    b = bytes32.from_hexstr
    initial_reg = decode_registry_inner(Program.fromhex(reg.initialRegistry), generation=b(reg.generation),
        launcher_id=b(reg.registry), governance_id=b(reg.governance), administrator_id=b(reg.administrator))
    initial_mint = decode_initial_economic_inner(Program.fromhex(reg.initialMint),generation=b(reg.generation),
        registry_id=b(reg.registry),governance_id=b(reg.governance),launcher_id=b(reg.issuer))
    if (not isinstance(initial_mint, GenerationMint) or initial_mint.inventory_version != 5
            or initial_mint.component() not in initial_reg.components):
        raise ValueError('The registered issuer does not commit to the Sepolia payment profile')

    def project(state,spend):
        change = reconstruct_economic_successor(spend,state)
        return change.after, change.successor, change

    confirmed_registry, history = await asyncio.gather(resolve_registry_tip(initial_reg,provider=provider),
        _history(provider,initial_mint.launcher_id,initial_mint,lambda state:state.inner(),project))
    if history.state.component() not in confirmed_registry.state.components:
        raise ValueError('The native registry and mint history disagree')
    matches = [step for step in history.transitions if step.edition is not None and step.edition.commitment == b(reg.edition)]
    if len(matches) != 1:
        raise ValueError('The selected edition has no unique confirmed mint')
    step = matches[0]
    edition, metadata = step.edition, reg.metadata
    entries = tuple((edition, i, row) for i,row in enumerate(step.before.inventories(edition)))
    rows = metadata.get('deedAllocation')
    if (tuple('0x'+row.terms.deed_launcher_id.hex() for _,_,row in entries) != reg.deeds
            or any(row.terms.base_amount_minor != 49 or row.terms.technology_fee_minor != 1
                   or row.terms.share_ppm != 500_000 for _,_,row in entries)
            or metadata.get('generationId') != reg.generation or metadata.get('network') != 'testnet11'
            or metadata.get('purpose') != 'TEST_ONLY' or commit_metadata(metadata).metadata_root != edition.metadata_root
            or canonicalise_property_id(metadata['collectionId']) != edition.collection
            or not isinstance(rows,list) or len(rows) != 2):
        raise ValueError('The two deed proofs or their sealed metadata differ from the registration')
    for i, native in enumerate(edition.rows):
        if rows[i]['sharePpm'] != native.share_ppm or int(rows[i]['parValueMojos']) != native.sealed_par_mojos:
            raise ValueError('The sealed allocation differs from the native deed')
    pair = VerifiedCompanionPair(history.state, entries, metadata,(confirmed_registry.current, history.current))
    await pair.require_same_tip(provider)
    return pair
