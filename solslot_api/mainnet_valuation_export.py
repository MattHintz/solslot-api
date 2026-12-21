"""Review and optionally save the exact zero-fee valuation operation on the private desk host."""
import argparse
import asyncio
import json
import os
import re
import tempfile
import time
from chia_rs import G1Element, SpendBundle
from pathlib import Path

from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_transactions import anchor_vote, finalize_vote

from .generation_chain_evidence import current_evidence_unchanged, resolve_generation_chain
from .generation_consents import ConsentRequest
from .generation_execution import _confirmed_coin
from .generation_holder_ballots import build_holder_operation
from .generation_storage import generation_path
from .mainnet_registration_provider import synced_peak
from .mainnet_valuation_status import opening_state
from .native_admin_identity import check_primary_network
from . import mainnet_valuation_sponsorship as sponsorship
from .protocol_admission import (
    admission_conditions, mempool_fee_floor, primary_admission_state, require_absolute_admission,
    require_relative_admission,
)

ACTIONS = {'open': 'OPEN_PROPOSAL', 'cast': 'CAST_VOTE', 'anchor': 'ANCHOR_VOTE', 'finalize': 'FINALIZE_VOTE'}


def package_id(value):
    if not re.fullmatch(r'0x[0-9a-f]{64}', value):
        raise argparse.ArgumentTypeError('expected a full lowercase package identifier')
    return value


async def build_valuation_operation(publication, action, ballot, *, anchor, provider, consents, holders,
                                    pinned_digest, clock=time.time, sponsor=None):
    if action not in ACTIONS or bool(ballot) != (action in ('open', 'cast')):
        raise ValueError('Open and cast require the exact holder package; maintenance uses the confirmed proposal')
    consent = consents.document(publication)
    body = ConsentRequest.model_validate(consent['request'])
    from . import committee_agenda as agenda
    review = consent['review']
    if sponsor is not None:
        sponsorship.require_publication(body)
        if (action != 'open' or sponsor != sponsorship.selected_grant() or review['proposalId'] != sponsor['proposalId']
                or clock() >= sponsor['expiresAt']):
            raise ValueError('The sponsored opening is outside its admitted scope or time')
    required_fee = sponsor['feeMojos'] if sponsor is not None else 0
    if (consents.network != 'mainnet' or anchor.network != 'mainnet' or review['network'] != 'mainnet'
            or body.digest != pinned_digest or review['requestDigest'] != pinned_digest
            or bytes32.from_hexstr(consents.generation_id) != anchor.issuance.generation
            or body.generation_id != consents.generation_id or body.kind != 'PUBLICATION_APPROVAL'
            or not ((body.proposal_kind == 'STATUTES' and body.statutes and body.statutes.record_kind == 'COLLECTION')
                    or agenda.selected(body, review))
            or (body.fee_cap_mojos != required_fee and not
                (action != 'open' and sponsor is None and body.digest == sponsorship.PUBLICATION_DIGEST))):
        raise ValueError('The selected Mainnet collection review does not match the configured zero-fee publication')
    chain = await resolve_generation_chain(anchor, provider=provider)
    stage, _ = opening_state(chain, review, int(clock()))
    if chain.network != 'mainnet' or chain.governance.state.sgt.generation != anchor.issuance.generation:
        raise ValueError('Confirmed chain does not match the selected generation')
    expected_stage = {'open': None, 'cast': 'VOTING', 'anchor': 'CONFIRMING_OPENING', 'finalize': 'AWAITING_FINALIZATION'}
    if stage != expected_stage[action]:
        raise ValueError('The exact proposal has not reached this operation or already completed it')
    if ballot:
        if holders is None or holders.network != 'mainnet' or holders.generation_id != consents.generation_id:
            raise ValueError('The matching private holder journal is required')
        saved = holders.document(ballot)
        request = saved['request']
        if (request['kind'] != ACTIONS[action] or request['proposalId'] != review['proposalId']
                or saved['review']['proposal'] != review['proposal'] or request['feeCapMojos'] != required_fee
                or request.get('consentPackageId') != (publication if action == 'open' else None)):
            raise ValueError('The holder did not authorize this exact zero-fee proposal operation')
        operation = await build_holder_operation(ballot, anchor=anchor, provider=provider, store=holders,
                                                 consents=consents, clock=clock)
    else:
        governance = chain.governance.state
        tip = chain.governance.verified_tip(chain.registry.state.governance_id, governance.inner())
        if action == 'anchor':
            coin, birth = await _confirmed_coin(provider, governance.active.clock_id)
            operation, _ = anchor_vote(governance, tip, coin, birth)
        else:
            operation, _ = finalize_vote(governance, tip)
    if operation.kind != ACTIONS[action] or operation.generation != anchor.issuance.generation:
        raise ValueError('Assembled operation differs from the selected review')
    if not await current_evidence_unchanged(chain, provider=provider):
        raise ValueError('The confirmed governance inputs changed')
    return operation.bundle(), review['proposalId']


class QuoteAdvanced(ValueError):
    """An otherwise valid quotation was superseded by a later peak."""

    def __init__(self, peak):
        super().__init__('The quoted Mainnet peak advanced during preflight')
        self.tip = (peak['height'], peak['header_hash'])


class QuoteOverCap(ValueError):
    """The exact quoted fee exceeds the authority for this bundle."""


class QuoteInputUnavailable(ValueError):
    """A spend is pending, unavailable or already consumed."""


async def check_network_fee(bundle, provider, target_seconds, *, expected_fee, max_cost=None,
                            detect_advance=False, retry_tip=None):
    """Send only the native cost and individual coin IDs to the read provider."""
    actual_fee = sum(c.amount for c in bundle.removals()) - sum(c.amount for c in bundle.additions())
    if actual_fee != expected_fee:
        if expected_fee == 0:
            raise ValueError('The assembled transaction spends a fee outside the approved zero-mojo ceiling')
        raise ValueError('The assembled transaction differs from the approved sponsor payment')
    await check_primary_network(provider, 'mainnet')
    peak = synced_peak(await provider.get_blockchain_state_primary())
    height = peak['height']
    if retry_tip is not None and retry_tip != (height, peak['header_hash']):
        raise QuoteAdvanced(peak)
    conditions = admission_conditions(bundle, height, 'mainnet', reviewed_network='mainnet')
    cost = int(conditions.cost)
    if max_cost is not None and cost > max_cost:
        raise ValueError('The signed opening exceeds the priced native cost limit')
    result = await provider.get_fee_estimate(cost=cost, target_times=[target_seconds], require_primary=True)
    quoted_height, used, capacity, timestamp = primary_admission_state(result)
    if result.get('target_times') != [target_seconds] or not height <= quoted_height <= height + 4:
        raise ValueError('The current Mainnet cost quote is for another height or target')
    if quoted_height != height:
        conditions = admission_conditions(bundle, quoted_height, 'mainnet', reviewed_network='mainnet')
        if int(conditions.cost) != cost:
            raise ValueError('The native cost changed during preflight')
    estimates = result.get('estimates')
    if not isinstance(estimates, list) or len(estimates) != 1 or type(estimates[0]) is not int or estimates[0] < 0:
        raise ValueError('The primary node did not return a valid fee estimate')
    minimum = max(estimates[0], mempool_fee_floor(cost, used, capacity))
    if minimum > expected_fee:
        if expected_fee == 0:
            raise ValueError(f'Current fee preflight requires {minimum} mojos for {cost} cost. The approved cap is zero.')
        raise QuoteOverCap(f'Current fee preflight requires {minimum} mojos, above the approved sponsor payment')
    require_absolute_admission(conditions, height=quoted_height, peak_time=timestamp)
    await require_relative_admission(conditions, bundle, provider=provider, height=quoted_height,
                                     peak_time=timestamp, network='mainnet')
    if not await provider._primary_inputs_clear(bundle.to_json_dict()):
        raise QuoteInputUnavailable('A confirmed input is spent, pending, or unavailable')
    await check_primary_network(provider, 'mainnet')
    final_peak = synced_peak(await provider.get_blockchain_state_primary())
    if detect_advance and final_peak['height'] > quoted_height and quoted_height == height:
        original = await provider.primary.get_block_record_by_height(height)
        if (original.get('success') is True and original['block_record']['height'] == height
                and original['block_record']['header_hash'] == peak['header_hash']):
            raise QuoteAdvanced(final_peak)
    if (detect_advance and expected_fee > 0 and retry_tip is None and
            height + 1 == quoted_height and quoted_height + 1 == final_peak['height']):
        # A new block arrived before the quote and a second during the input
        # checks. Discard the quote. Only a contiguous pair on the same primary
        # can enter the existing single reread in the holder's current action.
        original = await provider.primary.get_block_record_by_height(height)
        middle = await provider.primary.get_block_record_by_height(quoted_height)
        first = original.get('block_record')
        second = middle.get('block_record')
        if (original.get('success') is True and middle.get('success') is True
                and isinstance(first, dict) and isinstance(second, dict)
                and type(first.get('height')) is int and first['height'] == height
                and type(second.get('height')) is int and second['height'] == quoted_height
                and first.get('header_hash') == peak['header_hash'] == second.get('prev_hash')
                and isinstance(second.get('header_hash'), str)
                and re.fullmatch(r'(?:0x)?[0-9a-fA-F]{64}', second['header_hash'])
                and second['header_hash'] == final_peak.get('prev_hash')
                and len({bytes32.from_hexstr(v) for v in
                         (peak['header_hash'], second['header_hash'], final_peak['header_hash'])}) == 3):
            raise QuoteAdvanced(final_peak)
    if final_peak['height'] != quoted_height:
        raise ValueError('The quoted Mainnet peak changed during preflight; check the saved package again')
    if quoted_height == height:
        stable_hash = final_peak['header_hash']
    else:
        original = await provider.primary.get_block_record_by_height(height)
        stable_hash = original['block_record']['header_hash'] if original.get('success') is True else None
    if stable_hash != peak['header_hash']:
        raise ValueError('Mainnet reorganized during preflight; reconcile the saved package again')
    return {'spendBundleId': '0x' + bundle.name().hex(), 'cost': cost, 'feeMojos': actual_fee,
            'quoteHeight': quoted_height, 'quotePeakTimestamp': timestamp, 'targetSeconds': target_seconds}


async def check_zero_fee(bundle, provider, target_seconds):
    return await check_network_fee(bundle, provider, target_seconds, expected_fee=0)


def write_private_bundle(destination, bundle):
    """Create once. A retry can use the same exact bytes without overwriting another review."""
    destination = Path(destination)
    payload = (json.dumps(bundle.to_json_dict(), sort_keys=True, separators=(',', ':')) + '\n').encode()
    output = tempfile.NamedTemporaryFile(dir=destination.parent, prefix='.valuation-', delete=False)
    temporary = Path(output.name)
    try:
        with output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


async def run(options):
    from .config import get_settings
    from .mainnet_valuation_service import create_app
    settings = get_settings()
    if not settings.mainnet_valuation_holder_reviews_enabled:
        raise ValueError('The private Mainnet holder desk must be explicitly enabled')
    required = [settings.generation_consents_db_path]
    if options.ballot:
        required.append(settings.generation_ballots_db_path)
    for value in required:
        path = Path(generation_path(value, settings.deployment_generation_id))
        if not path.is_file() or path.is_symlink():
            raise ValueError('The retained Mainnet journal is unavailable')
    app = create_app()
    async with app.router.lifespan_context(app):
        state = app.state
        holders = state.generation_ballots if options.ballot else None
        wallet_path = getattr(options, 'sponsor_wallet', None)
        grant = sponsorship.selected_grant() if wallet_path is not None else None
        async with asyncio.timeout(180):
            bundle, proposal = await build_valuation_operation(
                options.publication, options.action, options.ballot, anchor=state.generation_index.anchor,
                provider=state.coinset, consents=state.generation_consents, holders=holders,
                pinned_digest=settings.generation_valuation_request_digest, sponsor=grant)
            if grant is None:
                receipt = await check_zero_fee(bundle, state.coinset, settings.protocol_medium_fee_target_seconds)
            else:
                if wallet_path.is_symlink() or not wallet_path.is_file() or wallet_path.stat().st_size > 100_000:
                    raise ValueError('Invalid private Sage sponsor response')
                record = json.loads(wallet_path.read_bytes())
                wallet = SpendBundle.from_json_dict(record['bundle'])
                if len(wallet.coin_spends) != 1:
                    raise ValueError('Exactly one reviewed Sage spend is required')
                pubkey = G1Element.from_bytes(bytes.fromhex(record['publicKey'].removeprefix('0x')))
                bundle = sponsorship.add_wallet_authorization(bundle, grant, wallet,
                    source=wallet.coin_spends[0].coin, public_key=pubkey)
                receipt = await check_network_fee(bundle, state.coinset, settings.protocol_medium_fee_target_seconds,
                    expected_fee=grant['feeMojos'], max_cost=grant['maxCost'])
        with state.generation_admission.request_context():
            if options.ballot and holders.status(options.ballot, int(time.time()))['stage'] != 'READY':
                raise ValueError('Holder signature window ended during preflight')
            if options.action == 'open' and state.generation_consents.status(options.publication, int(time.time()))['stage'] != 'READY':
                raise ValueError('Publication authorization expired during preflight')
            if options.output:
                write_private_bundle(options.output, bundle)
        return {**receipt, 'network': 'mainnet', 'generationId': settings.deployment_generation_id,
                'proposalId': proposal, 'publicationId': options.publication, 'holderPackageId': options.ballot,
                'action': ACTIONS[options.action], 'written': bool(options.output), 'submitted': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=tuple(ACTIONS))
    parser.add_argument('--publication', required=True, type=package_id)
    parser.add_argument('--ballot', type=package_id, help='saved, fully authorized OPEN or CAST holder package')
    parser.add_argument('--output', type=Path, help='create a private Chia SpendBundle JSON at a new file path')
    parser.add_argument('--sponsor-wallet', type=Path, help='private exact signed fee spend for the sponsored opening')
    args = parser.parse_args()
    if bool(args.ballot) != (args.action in ('open', 'cast')):
        parser.error('supply --ballot for open and cast only')
    try:
        print(json.dumps(asyncio.run(run(args)), indent=2))
    except (ValueError, OSError, RuntimeError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()
