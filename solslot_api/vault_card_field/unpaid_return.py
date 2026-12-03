"""Recover an unpaid, chain-confirmed field reservation after a precharge crash."""
from chia_rs import SpendBundle

from . import authorization as field
from .. import vault_stripe_protection as cover


async def recover_original_holds(app, settings, order, original_records, fenced, *, now):
    if ((order.release_id, order.purchase_id, order.batch_hash, order.vault_launcher_id) !=
            (field.RELEASE, field.PURCHASE, field.BATCH, field.VAULT)
            or not field.NATIVE_END <= now < field.ACCESS_END):
        raise ValueError('Outside the original field recovery')
    worker = cover.work(app, order, recovery=True)
    journal = worker.submitter.funding_store.cards
    store = cover.records(worker)
    primary = worker.provider.primary
    async with worker.submitter.funding_guard:
        fenced()
        saved = store.get(order.purchase_id)
        items = cover.timeout_items(store, order.purchase_id)
        if (tuple(item.launcher for item in items) != order.deed_launcher_ids
                or tuple(cover.hx(item.release_spend.coin.name()) for item in items) != order.reserved_coin_ids
                or tuple(cover.hx(item.reservation_spend.coin.name()) for item in items) != order.original_coin_ids):
            raise ValueError('Field recovery requires the original two-item reservation')
        peak = await cover.release_peak(primary, order.network)
        if await cover.canonical_time(primary, peak) < order.expires_at:
            return False
        heights = {record.spent_height for record in original_records}
        if len(heights) != 1 or not all(heights):
            return False
        height, = heights
        for item in items:
            if await cover.inspect_item(primary, saved, item, peak) != 'UNSPENT':
                return False
            if await primary.get_mempool_items_by_coin_name(cover.hx(item.release_spend.coin.name())) != []:
                return False
        if await cover.release_peak(primary, order.network) != peak:
            return False
        protocol = SpendBundle.from_json_dict(saved.inventory_bundle)
        original_funding = worker.submitter.funding_store.lookup(
            order.network, cover.hx(protocol.name()),
            {'feeTill': worker.faucet.address_hex, 'purpose': None, 'backingMojos': 0})
        grant = field.funding_coins()
        if (not original_funding or original_funding['protocolSpendBundle'] != saved.inventory_bundle
                or original_funding['feeCoinId'] != cover.hx(grant['reservation'].name())
                or original_funding['spendBundleId'] != cover.hx(SpendBundle.from_json_dict(original_funding['spendBundle']).name())):
            raise ValueError('The original funded reservation cannot be recovered')
        fenced()
        if saved.inventory_state == 'PREPARED':
            saved = store.record_inventory_submitted(order.purchase_id, bundle_id=original_funding['spendBundleId'],
                                                    mempool_observed_at='exact-primary-confirmation')
        if saved.inventory_state == 'SUBMITTED':
            saved = store.record_inventory_confirmed(order.purchase_id, confirmation_height=height)
        if saved.inventory_state != 'CONFIRMED' or saved.inventory_confirmation_height != height:
            raise ValueError('The original confirmation differs')
        from types import SimpleNamespace
        cap = cover.reservation_fee(worker, order, SimpleNamespace(
            maximumFeePerStageMojos=order.maximum_fee_per_stage_mojos,
            maximumTotalFeeMojos=order.maximum_total_fee_mojos))
        if cap != field.FEE_PER_STAGE:
            raise ValueError('Return fee scope differs')
        coins = {role: grant[role] for role in cover.ROLES}
        for coin in coins.values():
            await cover.unspent(worker, coin)
        fenced()
        journal.allocate(cover.bound(order), worker.faucet.address_hex, cap, coins,
                         [item.release_spend.coin for item in items])
    # The permanent no-dispatch fence survives the allocation and any process restart.
    return await cover._return_inventory(app, settings, order, None, now=now, unpaid=True)
