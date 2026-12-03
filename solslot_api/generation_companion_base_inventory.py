"""Read-only inventory check for the separately registered Eastmoreland Base Sepolia pair."""
import asyncio

from chia_rs.sized_bytes import bytes32
from solslot_puzzles.property_registry_driver import canonicalise_property_id
from solslot_puzzles.sepolia_primary_payment import USDC_TEST_ASSETS
from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault

from .generation_companion_pair import read_companion_pair
from .generation_coin_evidence import read_confirmed_coin
from .generation_sols_batch_execution import unspent

COLLECTION = 'TEST-EASTMORELAND-SEPOLIA-QA-20261124'
VAULT = '0xee7fc9daeb6b72a140439557ca1bf3cdfa4d946bad3f7afe050ede41a9e26eca'
PAYER = '0x0e61d3bb1148bdd802f747caea112333d156626a'


def h(value):
    return '0x'+value.hex()


class PairUnavailable(ValueError):
    pass


async def check_base_pair(settings, snapshot, provider):
    _, report = await verified_base_inventory(settings, snapshot, provider)
    return report


async def verified_base_inventory(settings, snapshot, provider):
    if settings.network != 'testnet11' or snapshot['vault']['vaultLauncherId'] != VAULT:
        raise PairUnavailable()
    pair = await read_companion_pair(settings, snapshot, provider)
    if pair is None or pair.mint.inventory_version != 5 or pair.metadata['collectionId'] != COLLECTION:
        raise PairUnavailable()
    verified_coins = []
    rows = []
    for edition, _, item in pair.entries:
        terms = item.terms
        if (edition.collection != canonicalise_property_id(COLLECTION) or terms.inventory_version != 5
                or terms.share_ppm != 500_000 or terms.base_amount_minor != 49
                or terms.technology_fee_minor != 1 or terms.subtotal_minor != 50):
            raise PairUnavailable()
        identity = item.coin.name()
        record = read_confirmed_coin(await provider.get_coin_record_by_name_primary(h(identity)), identity)
        # This profile is only for the original unreserved issuance. Returned or
        # superseded inventory would need a new reviewed input set.
        if record.coin != item.coin or record.spent_height:
            raise PairUnavailable()
        verified_coins.append(item.coin)
        rows.append({'deedLauncherId':h(terms.deed_launcher_id),'availableCoinId':h(identity),
                     'confirmedHeight':record.confirmed_height,'amountAtomic':'500000'})
    if len(rows) != 2 or len({row['deedLauncherId'] for row in rows}) != 2:
        raise PairUnavailable()
    await asyncio.gather(pair.require_same_tip(provider), *(unspent(provider,coin) for coin in verified_coins))
    return pair, {'schema':'solslot.base-sepolia-inventory-review.v1', 'network':'testnet11',
            'generationId':settings.deployment_generation_id, 'vaultLauncherId':VAULT,
            'vaultPuzzleHash':h(puzzle_hash_for_p2_vault(bytes32.from_hexstr(VAULT))),
            'collectionId':h(canonicalise_property_id(COLLECTION)),'issuerLauncherId':h(pair.mint.launcher_id),
            'chainId':84532,'token':'0x'+USDC_TEST_ASSETS[84532].hex()[-40:],'assetDecimals':6,
            'payer':PAYER, 'amountAtomic':'1000000', 'items':rows, 'inventoryState':'AVAILABLE',
            'reservationState':'NONE','paymentEnabled':False}
