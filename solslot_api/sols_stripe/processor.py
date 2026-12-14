"""Evaluate synthetic test-mode observations. Never fetch, charge or initiate a refund."""
from .contracts import digest
from .pricing import need,nat


def provider_state(row, snapshot):
    terms=row['terms']
    budget=terms['budget']
    sess,pi=snapshot['session'],snapshot['intent']
    charge=pi['latest_charge']
    meta=dict(sols_terms=row['fingerprint'],sols_order=budget['order'],sols_purchase=terms['purchase'],
              sols_batch=terms['batch'],sols_release=terms['release'])
    method='card' if budget['method']=='card' else 'us_bank_account'
    need(snapshot['merchant']==terms['merchant'] and snapshot['mode']=='test'
         and snapshot.get('livemode', False) is False
         and snapshot.get('balance', {}).get('livemode', False) is False, 'provider scope')
    for obj,kind,reference,field in ((sess,'checkout.session','session','amount_total'),
             (pi,'payment_intent','intent','amount'),(charge,'charge','charge','amount')):
        need(obj['object']==kind and obj['id']==row[reference] and obj.get('livemode') is False and
             obj['currency']=='usd' and nat(obj[field]) and obj[field]==budget['gross'],'provider binding')
    need(sess['metadata']==pi['metadata']==meta and sess['client_reference_id']==budget['order']
         and sess['mode']=='payment' and sess['payment_intent']==charge['payment_intent']==row['intent']
         and sess['payment_method_types']==[method] and sess['expires_at']==terms['expires'],
         'session or purchase changed')
    details=charge['payment_method_details']
    need(details['type']==method and (method!='card' or details['card']['funding']==budget['funding_type']),
         'wrong payment method')
    if charge.get('disputed') is not False or not nat(charge.get('amount_refunded')):
        return 'review'
    if charge.get('refunded') is True and charge['amount_refunded']==budget['gross']:
        return 'returned'
    if (charge.get('refunded') is not False or charge['amount_refunded'] or
            pi['status'] in ('canceled','requires_payment_method') or charge['status']=='failed'):
        return 'review'
    if (sess['status']=='complete' and sess['payment_status']=='paid' and pi['status']=='succeeded'
            and charge['status']=='succeeded' and charge.get('paid') is True and charge.get('captured') is True
            and all(nat(v) and v==budget['gross'] for v in (charge.get('amount_captured'),pi.get('amount_received')))):
        return 'paid'
    return 'processing'


def notification(row,snapshot,raw,signature,key,now):
    from solslot_api.vault_card_events import verified_payload
    need(nat(now) and type(raw) is bytes and len(raw)<=262144 and type(key) is bytes
         and len(key)>=16 and type(signature) is str, 'invalid event')
    ev=verified_payload(raw,signature,key,now)
    need(ev==snapshot['event'] and digest(ev)==digest(snapshot['event']) and ev.get('livemode') is False
         and ev.get('account') is None and ev.get('context') is None and nat(ev.get('created'))
         and ev['created']<=now,'different event or environment')
    item,kind=ev['data']['object'],ev['type']
    need(item.get('livemode') is False,'test event object required')
    if kind.startswith(('charge.dispute.','refund.')):
        need(item['charge']==row['charge'] and item['object']==('refund' if kind.startswith('refund.') else 'dispute'),
             'unrelated loss')
    else:
        ref={'checkout.session':'session','payment_intent':'intent','charge':'charge'}.get(item['object'])
        need(ref and item['id']==row[ref] and kind.startswith(item['object']+'.'),'wrong notification subject')
    state=provider_state(row,snapshot)
    if kind.startswith(('charge.dispute.','refund.')) or kind in (
            'checkout.session.expired','checkout.session.async_payment_failed',
            'payment_intent.payment_failed','payment_intent.canceled','charge.failed'):
        state='review'
    elif kind=='charge.refunded':
        if state!='returned':state='review'
    else:
        need(kind in ('payment_intent.processing','checkout.session.completed','payment_intent.succeeded',
                      'checkout.session.async_payment_succeeded'),'unsupported event')
        if state=='paid' and kind=='payment_intent.processing':state='processing'
    return ev['id'],digest(ev),state


def covered(row,snapshot,proof,now):
    """Balance availability is necessary. A separate allocation covers the full reversal exposure."""
    need(provider_state(row,snapshot)=='paid','payment unsafe')
    t=row['terms']
    b=t['budget']
    tx=snapshot['balance']
    need(tx['object']=='balance_transaction' and isinstance(tx['id'],str) and tx['id'].startswith('txn_')
         and len(tx['id'])>4 and tx['id']==snapshot['intent']['latest_charge']['balance_transaction']
         and tx['source']==row['charge'] and tx['currency']=='usd' and tx['status']=='available'
         and all(nat(tx[k]) for k in ('amount','fee','net','available_on'))
         and tx['amount']==b['gross'] and tx['net']==tx['amount']-tx['fee']
         and tx['fee']>=b['card_cost'] and tx['available_on']<=now,'funds unavailable')
    need(proof['registration']==digest(row) and proof['balanceId']==tx['id'] and proof['currency']=='usd'
         and all(nat(proof[k]) for k in ('checkedAt','validUntil','coverageMinor','releaseAfter'))
         and proof['checkedAt']<=now<proof['validUntil']<=proof['checkedAt']+60
         and max(tx['available_on'],proof['releaseAfter'])<=proof['checkedAt']
         and proof['coverageMinor']>=b['gross'] and proof['reconciled'] is True
         and proof['lossReviewClear'] is True,'settlement or coverage not verified')
