"""Buyer-visible milestones for one authenticated, paid SmartDeed order."""

import asyncio
import json
import math
import sqlite3
import time

import httpx

from .governed_output_index import CONFIRMED, GovernedOutputNotFound, get_governed_output_index
from .stripe_delivery_store import (
    DELIVERY_CONFIRMING, DELIVERY_PREPARED, DELIVERY_SUBMITTED, PAYMENT_VERIFIED,
    RECEIPT_CONFIRMED, RECEIPT_FUNDING_PREPARED, RECEIPT_FUNDING_SUBMITTED,
)


def matches_payment(order, payment, operation):
    if not payment or operation is None:
        return False
    proof = operation.evidence
    return (
        operation.purchase_id == order.purchase_id
        and operation.payment_rail == 'stripe' and operation.delivery_kind == 'smartdeed'
        and proof.get('paymentIntentId') == payment['payment_id']
        and operation.external_payment_id == payment['payment_id'].lower()
        and proof == json.loads(payment['evidence'])
        and proof.get('stripeAccountId') == order.account_id
        and proof.get('livemode') is (order.mode == 'live')
        and proof.get('currency') == order.currency and proof.get('amountMinor') == str(order.amount_minor)
    )


def paid_delivery_progress(order, operation, store, now):
    if operation.state in {
        PAYMENT_VERIFIED, RECEIPT_FUNDING_PREPARED, RECEIPT_FUNDING_SUBMITTED,
        RECEIPT_CONFIRMED, DELIVERY_PREPARED,
    }:
        result = {'phase': 'PREPARING'}
    elif operation.state in {DELIVERY_SUBMITTED, DELIVERY_CONFIRMING}:
        ids = operation.expected_deed_output_coin_ids
        if len(set(ids)) != len(ids) or len(ids) != len(order.deed_launcher_ids):
            return None
        if not operation.delivery_bundle_id:
            return None
        proof = operation.finality
        if operation.state == DELIVERY_CONFIRMING and proof and proof.network == order.network:
            return dict(phase='CONFIRMING', confirmation=dict(
                height=proof.height, observedHeight=proof.peak_height, observedBlockHash=proof.peak_hash,
                required=proof.required_confirmations))
        result = {'phase': 'SUBMITTED'}
    else:
        return None

    if operation.last_error and 'timed out' in operation.last_error.lower():
        result['delayed'] = True
        return result
    elapsed = now - int(operation.evidence['observedAt'])
    try:
        durations = store.recent_delivery_seconds(order, operation.evidence['methodFamily'], now)
    except sqlite3.Error:
        # An unavailable sample affects only the estimate on this receipt.
        return result
    if elapsed >= 0 and len(durations) >= 8:
        durations.sort()
        low = durations[math.ceil(len(durations) * .25) - 1]
        high = durations[math.ceil(len(durations) * .90) - 1]
        if elapsed >= high:
            result['delayed'] = True
        else:
            result['estimatedRemainingSeconds'] = {'min': max(0, low - elapsed), 'max': high - elapsed}
    return result


def confirmed_deeds(settings, order, operation):
    """Only a confirmed index entry ties a particular launcher to a particular output."""
    try:
        index = get_governed_output_index(settings.payment_purchase_db_path)
        manifest = index.get(order.purchase_id)
        outputs = index.outputs(order.purchase_id)
    except (GovernedOutputNotFound, sqlite3.Error):
        return None
    if (
        manifest.artifact_hash != order.batch_hash or manifest.rail != 'stripe'
        or manifest.delivery_kind != 'smartdeed' or manifest.state != CONFIRMED
        or manifest.quantity != len(order.deed_launcher_ids)
        or manifest.confirmation_height != operation.confirmation_height
        or not operation.delivery_bundle_id or manifest.spend_bundle_id != operation.delivery_bundle_id
    ):
        return None
    if any(row.purchase_id != order.purchase_id or row.delivery_kind != 'smartdeed'
           or row.amount != 1 or row.confirmation_height != manifest.confirmation_height for row in outputs):
        return None
    by_deed = {row.deed_launcher_id: row.coin_id for row in outputs}
    if (len(outputs) != len(by_deed) or len(set(by_deed.values())) != len(outputs)
            or len(operation.expected_deed_output_coin_ids) != len(outputs)
            or set(by_deed) != set(order.deed_launcher_ids)
            or set(by_deed.values()) != set(operation.expected_deed_output_coin_ids)):
        return None
    return [dict(launcherId=launcher, outputCoinId=by_deed[launcher]) for launcher in order.deed_launcher_ids]


async def transaction_point(node, height, expected_hash=None):
    async def record(at):
        response = await node.get_block_record_by_height(at)
        block = response['block_record']
        if response.get('success') is not True or type(block['height']) is not int or block['height'] != at:
            raise ValueError('Unavailable Chia timing sample')
        return block

    block = await record(height)
    if expected_hash and block['header_hash'].removeprefix('0x').lower() != expected_hash.removeprefix('0x'):
        raise ValueError('Chia head changed')
    if block.get('timestamp') is None:
        previous = block['prev_transaction_block_height']
        if type(previous) is not int or not max(0, height - 64) <= previous < height:
            raise ValueError('Missing preceding transaction block')
        block = await record(previous)
    if type(block['timestamp']) is not int or block['timestamp'] <= 0:
        raise ValueError('Missing Chia block time')
    return block['height'], block['timestamp']


async def add_chain_estimate(app, document):
    """A bounded, optional read of recent canonical blocks. It never participates in delivery."""
    progress = document.get('deliveryProgress', {})
    if progress.get('phase') != 'CONFIRMING':
        return
    observation = progress['confirmation']
    height = observation['observedHeight']
    sample_key = (document['network'], height, observation['observedBlockHash'])
    remaining = observation['required'] - (height - observation['height'] + 1)
    node = getattr(getattr(app.state, 'coinset', None), 'primary', None)
    if remaining <= 0 or node is None or height < 64:
        return
    now = time.time()
    # Concurrent requests reuse the same sample or get the immediately available block count.
    cache = getattr(app.state, 'delivery_timing_sample', None)
    if cache is None or cache[0] != sample_key or not 0 <= now - cache[1] <= 60:
        sampling = (sample_key, now, None)
        app.state.delivery_timing_sample = sampling
        try:
            async with asyncio.timeout(1):
                points = await asyncio.gather(
                    transaction_point(node, height, observation['observedBlockHash']),
                    transaction_point(node, height - 24),
                    transaction_point(node, height - 48),
                )
            if not -30 <= now - points[0][1] <= 180:
                return
            intervals = []
            for (high, end), (low, start) in zip(points, points[1:]):
                if high <= low or end <= start:
                    return
                intervals.append((end - start) / (high - low))
            if not all(0 < seconds <= 180 for seconds in intervals):
                return
            cache = (sample_key, now, (min(intervals), max(intervals)))
            if app.state.delivery_timing_sample is sampling:
                app.state.delivery_timing_sample = cache
        except (TimeoutError, OSError, httpx.HTTPError, KeyError, ValueError, TypeError, RuntimeError, AttributeError):
            return
    if cache and cache[2]:
        low, high = cache[2]
        progress['confirmation']['estimatedRemainingSeconds'] = {
            'min': max(1, math.floor(remaining * low)), 'max': math.ceil(remaining * high)}
