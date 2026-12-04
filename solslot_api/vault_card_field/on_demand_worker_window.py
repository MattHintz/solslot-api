"""Remember the original facade's signed, purchase-relative intake deadline in the worker's existing purchase journal."""
from contextlib import closing
import os,sqlite3,time
from fastapi import HTTPException
from .. import credential_auth as auth
from . import on_demand_binding as binding
def original_deadline(path,purchase):
    from .journal_read import connection
    with closing(connection(path)) as db:
        row=db.execute("SELECT json_extract(document,'$.buyer_window_ends_at') FROM vault_card_orders WHERE purchase_id=?",(purchase,)).fetchone()
        return row[0] if row else None
def retain_from_owner(settings,request,click):
    try:
        b=binding.load_binding();s=b['scope'];now=int(time.time())
        hdr=request.headers.getlist('authorization');end=request.headers.getlist('x-solslot-field-window-end')
        if len(hdr)!=1 or not hdr[0].startswith('Bearer ') or len(end)!=1 or not end[0].isascii() or not end[0].isdigit() or request.cookies:raise ValueError('Unexpected funding-window authority')
        claims=auth.pyjwt.decode(hdr[0][7:],auth._vault_session_secret(settings),algorithms=['HS256'],audience=auth.VAULT_SESSION_AUDIENCE,issuer=auth.VAULT_SESSION_ISSUER)
        limit=claims.get('fieldBuyerDeadline')
        if (claims.get('fieldRelease'),claims.get('fieldPurchase'),claims.get('fieldBatch'),click.purchaseId,click.batchHash)!=(b['releaseId'],b['purchaseId'],b['batchHash'],b['purchaseId'],b['batchHash']) or type(limit)!=int or str(limit)!=end[0]:raise ValueError('Different original field order')
        if not s['validFrom']<=limit-900<=s['paymentExpiresAt']-1950-900 or not limit-900<=now<limit:raise ValueError('Original buyer deadline elapsed')
        previous=original_deadline(settings.payment_purchase_db_path,b['purchaseId'])
        if previous is None and click.intent!='prepare':raise ValueError('First authenticated Prepare required')
        if previous is not None and previous!=limit:raise ValueError('Original intake clock cannot be extended')
        # The existing original order write retains this deadline in its JSON document, in the same transaction.
        request.state.field_buyer_window_end=limit
    except (OSError,ValueError,KeyError,TypeError,sqlite3.Error,auth.pyjwt.InvalidTokenError):
        raise HTTPException(409,'Original verified buyer window is unavailable') from None
