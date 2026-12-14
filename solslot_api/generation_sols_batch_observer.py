"""Cached catalogue and receipt reconciliation; this worker cannot submit."""
import asyncio
import time
import logging
import sqlite3
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_statutes import GenerationStatutes,RECORDS
from .generation_sols_batch_execution import current_inventory,h
from .payment_quotes import load_authorized_oracle_round
from .generation_sols_batch_assets import active_batch_cats
from chia_rs.sized_bytes import bytes32
logger=logging.getLogger(__name__)


def open_primary_editions(mint_history, governance, *, pool=None):
    """A permanently funded collection cannot enter the primary-sale queue."""
    for transition in mint_history.transitions:
        edition = transition.edition
        if edition is None:
            continue
        if pool is not None:
            from .sunnymeade_sols import eligible_edition
            if not eligible_edition(edition, pool):
                continue
        if governance.reserve_status and governance.funded_key(edition.collection) in governance.closed.keys:
            continue
        yield transition.before.inventories(edition)


class GenerationSolsBatchObserver:
    def __init__(self,book,index,journal,provider,settings,*,clock=time.time):
        self.book,self.index,self.journal,self.provider,self.settings,self.clock=book,index,journal,provider,settings,clock
        self.cursor=0
        self.published_evidence = self.published_catalog = None

    async def run_once(self):
        now=int(self.clock());active=False
        self.book.repair_saved_links(self.journal)
        from .protocol_admission import primary_admission_state
        height,_,_,chain_time=primary_admission_state(await self.provider.get_fee_estimate(target_times=[30],cost=1_000_000,require_primary=True))
        self.book.reconcile_timelocks(height=height,chain_time=chain_time,now=now)
        # Bound work and rotate across every retained waiting or pending order.
        with self.book.db() as db:
            ids=[row[0] for row in db.execute("SELECT order_id FROM sols_orders WHERE stage NOT IN ('FILLED','REMOVED_FROM_MATCHING','EXPIRED','INPUT_SPENT') ORDER BY order_id")]
        selected=(ids[self.cursor:self.cursor+32] if self.cursor<len(ids) else ids[:32])
        self.cursor=(self.cursor+len(selected))%len(ids) if ids else 0
        for identity in selected:
            try:
                async with asyncio.timeout(8):
                    result=await self.book.check_inputs(identity,provider=self.provider,journal=self.journal,now=now)
                    active=active or bool(result['operationId'] and result['stage']!='FILLED')
            except (ValueError,KeyError,TypeError,OSError,RuntimeError,TimeoutError):
                # Keep the saved stage. An unavailable read is not cancellation
                # or permission to replace a retained transaction.
                continue
        evidence=self.index.evidence if self.index.verified else None
        mainnet = self.settings.network == 'mainnet'
        if evidence is None or (mainnet and (evidence.network != 'mainnet'
                or self.index.store.status(now, verified_in_process=True)['status'] != 'READY')):
            self.book.save_catalog({'generationId':self.book.generation_id,'ready':False,'lastCheckedAt':now,
                'errorCode':'GENERATION_CHAIN_NOT_READY','inventory':[]});return active
        pools=[history for history in evidence.economic_components.values() if isinstance(history.state,GenerationPool)]
        statutes=[history for history in evidence.economic_components.values() if isinstance(history.state,GenerationStatutes)]
        mints=[history for history in evidence.economic_components.values() if isinstance(history.state,GenerationMint)]
        if len(pools)!=1 or len(statutes)!=1 or len(mints)!=1:raise ValueError('batch economic bindings incomplete')
        records={kind:() for kind in RECORDS}
        for transition in statutes[0].transitions:
            if transition.statute_kind:records[transition.statute_kind]=transition.statute_records
        from .sunnymeade_sols import active_valuation, check_source
        pool = pools[0].state
        mark = None
        held = ()
        if mainnet:
            try:
                from .sunnymeade_close import check_history
                check_history(statutes[0])
                mark = active_valuation(pool, statutes[0].state, records['COLLECTION'],
                                        evidence.governance.state, now)
                if chain_time < mark.valid_after or chain_time >= mark.valid_until:
                    raise ValueError('SOLS_COLLECTION_TIME_UNCONFIRMED')
                for step in pools[0].transitions:
                    if step.inventory is not None:
                        held = step.inventory
                pool.economics.validate(held)
                from .sunnymeade_reserve_guard import require_collected_inventory, require_single_reserve_input
                require_collected_inventory(evidence.governance.state, held)
                await require_single_reserve_input(pool, self.provider)
            except ValueError as exc:
                self.published_evidence = self.published_catalog = None
                code = str(exc) if str(exc).startswith('SOLS_') else 'SOLS_POOL_UNVERIFIED'
                self.book.save_catalog({'generationId':self.book.generation_id,'ready':False,
                    'lastCheckedAt':now,'errorCode':code,'inventory':[]})
                return active
        rows=[];first_source=None;first_quote=None
        for editions in open_primary_editions(mints[0], evidence.governance.state, pool=pool if mainnet else None):
            for original in editions:
                if len(rows)>=100:break
                try:
                    current,_,_=await current_inventory(original,self.provider)
                    terms=current.terms
                    if mainnet:
                        candidate_quote = check_source(terms, mark, pool, held)
                        if first_quote is None:
                            first_quote = candidate_quote
                    if first_source is None:first_source=current
                    rows.append({'inventoryId':h(original.coin.name()),'currentCoinId':h(current.coin.name()),
                        'deedLauncherId':h(terms.deed_launcher_id),'collectionId':h(terms.collection_id),
                        'baseUsdMinor':str(terms.base_amount_minor),'subtotalUsdMinor':str(terms.subtotal_minor)})
                except ValueError:continue
        assets = {asset: decimals for asset, decimals in active_batch_cats(
            self.settings, pools[0].state, records['ROUTE']).items() if asset in self.book.approved_assets}
        from .generation_sols_policy import current_fee_policy, REVIEWED_FEES
        fees = current_fee_policy(statutes[0].state.values)
        catalog = self.price_catalog(first_source, assets, statutes[0].state.values[1], now)
        ready = bool(rows and catalog and fees == REVIEWED_FEES and not evidence.registry.state.pause_mask & 12)
        error = ('SOLS_FEE_POLICY_REVIEW_REQUIRED' if fees != REVIEWED_FEES else
                 None if catalog else 'SOLS_LIVE_PRICE_UNAVAILABLE')
        if mainnet:
            from .generation_sols_batch_assets import MAINNET_SOLS_TENDERS
            if set(catalog) != MAINNET_SOLS_TENDERS:
                ready = False
                error = 'SOLS_JOINT_ROUTES_INCOMPLETE'
            if not rows:
                error = 'SOLS_AWAITING_ELIGIBLE_INVENTORY'
            elif evidence.registry.state.pause_mask & 12:
                error = 'SOLS_OPERATIONS_PAUSED'
            elif not assets:
                error = 'SOLS_PAYMENT_ROUTE_UNAVAILABLE'
            if not self.index.verified or self.index.evidence is not evidence:
                raise ValueError('SOLS_AUTHORITIES_CHANGED')
        from .generation_sols_matching import suggest_matches
        matches = []
        if ready:
            waiting = self.book.waiting(512)
            if mainnet:
                from .generation_sols_matching import next_primary_match
                matches = next_primary_match(waiting, rows, catalog)
            else:
                for price in catalog.values():
                    matches.extend(suggest_matches(waiting, rows, price, limit=1))
        document = {'generationId':self.book.generation_id,'ready':ready,
            'feePolicy':fees, 'lastCheckedAt':now,'errorCode':error,'inventory':rows,
            'signedPrice':catalog.get(h(bytes32.zeros)), 'signedPricesByAsset':catalog, 'suggestedMatches':matches,
            'anchorHash':self.settings.generation_chain_anchor_hash,'registryCoinId':h(evidence.registry.current.coin.name()),
            'poolCoinId':h(pools[0].current.coin.name()),'statutesCoinId':h(statutes[0].current.coin.name()),
            'nativePaymentReady':h(bytes32.zeros) in catalog,
            'approvedPaymentAssets':[{'assetId':h(asset),'decimals':decimals} for asset,decimals in assets.items()
                                     if h(asset) in catalog]}
        if mainnet:
            if ready and first_quote is not None:
                from .sunnymeade_value import offer_preview
                document['deedReference'] = offer_preview(first_quote, catalog)
            document.update(valuationValidUntil=mark.valid_until,
                            validUntil=min([mark.valid_until, now + 46] +
                               [entry['round']['validUntil'] for entry in catalog.values()]))
        self.book.save_catalog(document)
        self.published_catalog = document
        self.published_evidence = evidence
        return active

    def price_catalog(self, source, assets, maximum_age, now):
        if source is None:
            return {}
        from .generation_sols_batch_execution import signed_price
        bindings = list(source.inner.uncurry()[1].as_iter())[-1]
        keys = tuple(v.as_atom() for v in bindings.at('rrrrrrrf').as_iter())
        prices = {}
        from .generation_sols_batch_assets import MAINNET_SOLS_TENDERS
        tenders = {bytes32.zeros:12, **assets} if self.settings.network == 'testnet11' else {
            asset: decimals for asset, decimals in assets.items()
            if h(asset) in MAINNET_SOLS_TENDERS and decimals == 3}
        for asset, decimals in tenders.items():
            try:
                value = load_authorized_oracle_round(self.settings, asset_id=asset, now=now)
                proof = value.public_evidence()
                proof['signatures'] = proof['signatures'][:2]
                signed_price(proof).verify(keys, asset=asset, decimals=decimals,
                    expires_at=value.round.valid_until, maximum_age=maximum_age, network=self.settings.network)
                prices[h(asset)] = proof
            except (ValueError, OSError, RuntimeError):
                continue
        return prices

    async def run(self):
        while True:
            interval=30
            try:
                async with asyncio.timeout(60):interval=5 if await self.run_once() else 30
            except (ValueError,KeyError,TypeError,OSError,RuntimeError,TimeoutError,sqlite3.Error) as exc:
                self.published_evidence = self.published_catalog = None
                logger.warning('Sols batch observer unavailable (%s)',type(exc).__name__)
                try:
                    self.book.save_catalog({'generationId':self.book.generation_id,'ready':False,
                        'lastCheckedAt':int(self.clock()),'errorCode':'SOLS_CATALOG_RECONCILING','inventory':[]})
                except (ValueError,OSError,RuntimeError,sqlite3.Error):
                    logger.warning('Sols batch observation journal unavailable')
            await asyncio.sleep(interval)
