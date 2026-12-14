"""Generation-bound SOLS matching alongside the isolated mainnet desk."""
import asyncio
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from solslot_puzzles.generation_pool import GenerationPool

from .faucet import AGG_SIG_ME_DATA, Faucet
from .generation_coin_evidence import primary_network_matches
from .generation_index import GenerationIndexReconciler, GenerationIndexStore
from .generation_operations import GenerationOperationJournal, GenerationOperationReconciler
from .generation_sols_batch_assets import configured_batch_cats
from .generation_sols_batch_observer import GenerationSolsBatchObserver
from .generation_sols_batches import GenerationSolsOrderBook
from .protocol_admission import primary_admission_state
from .protocol_funding_store import ProtocolFundingStore
from .protocol_submission import ProtocolBundleSubmitter, ProtocolFeePolicy


@asynccontextmanager
async def active_batch_service(app, settings, provider, anchor):
    network = 'mainnet'
    if not primary_network_matches(await provider.get_network_info_primary(), network):
        raise ValueError('SOLS batch service requires the primary mainnet node')
    primary_admission_state(await provider.get_fee_estimate(
        target_times=[settings.protocol_medium_fee_target_seconds], cost=1_000_000, require_primary=True))
    pool = next(component for component in anchor.economic_components if isinstance(component, GenerationPool))
    generation = settings.deployment_generation_id
    journal = GenerationOperationJournal(settings.generation_operations_db_path, generation, network=network, sols_batch=True)
    index = GenerationIndexReconciler(anchor, GenerationIndexStore(settings.generation_index_db_path,
        generation, settings.generation_chain_anchor_hash, network=network, sols_batch=True), provider)
    book = GenerationSolsOrderBook(settings.generation_sols_orders_db_path, generation,
        pool.permanent.permanent_rules.sols_tail_hash, configured_batch_cats(settings, pool),
        signature_data=AGG_SIG_ME_DATA[network], network=network)

    # Dedicated fee till. The public order endpoints never receive or use its key.
    faucet = Faucet.from_master_private_key_hex(settings.faucet_master_sk_hex, network)
    funding = ProtocolFundingStore(str(Path(journal.path).with_name('sols-batch-funding.sqlite3')),
        mainnet_sols_generation=generation)
    jobs = []
    try:
        submitter = ProtocolBundleSubmitter(provider=provider, faucet=faucet,
            funding_store=funding, mainnet_sols_batch=True, policy=ProtocolFeePolicy(
                enabled=True, native_admission_enabled=True, native_admission_network=network,
                target_seconds=settings.protocol_medium_fee_target_seconds,
                estimate_buffer_bps=settings.protocol_fee_estimate_buffer_bps,
                minimum_mojos=settings.protocol_minimum_fee_mojos,
                maximum_mojos=settings.protocol_maximum_fee_mojos,
                maximum_funding_coin_mojos=settings.faucet_max_spend_mojos,
                maximum_backing_mojos=settings.protocol_issuance_backing_max_mojos,
                mempool_timeout_seconds=settings.protocol_mempool_timeout_seconds,
                mempool_poll_seconds=settings.protocol_mempool_poll_seconds))
        submitter.add_fee_coin_reservation_source(journal.reserved_input_coin_ids)
        app.state.generation_sols_guard = asyncio.Lock()
        app.state.generation_index = index
        app.state.generation_operations = journal
        app.state.generation_sols_orders = book
        app.state.protocol_submitter = submitter
        jobs.append(asyncio.create_task(index.run(), name='mainnet-sols-index'))
        jobs.append(asyncio.create_task(GenerationOperationReconciler(journal, provider).run(),
                                        name='mainnet-sols-settlement-readback'))
        observer = GenerationSolsBatchObserver(book, index, journal, provider, settings)
        app.state.generation_sols_observer = observer
        jobs.append(asyncio.create_task(observer.run(), name='mainnet-sols-order-book'))
        from .sunnymeade_lifecycle import admitted
        with admitted(app.state, settings, getattr(app.state, 'sunnymeade_bootstrap', None),
                      role='coordinator'):
            yield
    finally:
        app.state.generation_sols_observer = None
        for job in jobs:
            job.cancel()
        for job in jobs:
            with suppress(asyncio.CancelledError):
                await job
        funding.close()
