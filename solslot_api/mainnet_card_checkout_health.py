"""Challenge the private production worker for the exact order before offering payment."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import socket
import struct
import time

from .vault_card_field.original_service_sockets import verify_peer_path
from .vault_card_store import canonical
from .vault_stripe_protection import bound

ADDRESS = Path('/run/solslot-mainnet-card/preflight/ready.sock')
WORKER = 'solslot-mainnet-card-worker'
CHECKOUT = 'solslot-mainnet-card-checkout'


def challenge(order, expiry):
    return {'schema':'solslot.mainnet-card-coverage.v1', 'purchase':order.purchase_id,
            'binding': hashlib.sha256(canonical(bound(order)).encode()).hexdigest(),
            'sessionExpiresAt':expiry,'nonce':secrets.token_hex(24)}


def peer_uid(sock):
    if sock.family != socket.AF_UNIX:
        raise ValueError('A local authenticated card worker is required')
    return struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]


async def probe(order,expiry):
    uid=verify_peer_path(ADDRESS,WORKER,CHECKOUT)
    query=challenge(order,expiry)
    async with asyncio.timeout(75):
        reader,writer=await asyncio.open_unix_connection(str(ADDRESS),limit=2048)
        try:
            if peer_uid(writer.get_extra_info('socket'))!=uid:
                raise ValueError('Unknown delivery worker')
            writer.write(canonical(query).encode()+b'\n')
            await writer.drain()
            raw=await reader.readline()
            if not raw.endswith(b'\n') or len(raw)>2048:
                raise ValueError('Incomplete delivery check')
            answer=json.loads(raw)
            checked=answer.get('checkedAt')
            if (type(checked) is not int or not 0<=int(time.time())-checked<=15
                    or answer!={**query,'checkedAt':checked,'ready':True}):
                raise ValueError('Current delivery and refund coverage are unavailable')
        finally:
            writer.close()
            await writer.wait_closed()
    return True


async def serve_checkout_readiness(listener,check):
    """Attach only to an inherited local socket of the enrolled private worker.
    check(purchase, requested_expiry) returns the exact stored order only after it
    has freshly verified authority, both validators, fee coverage and KOS recovery.
    No public endpoint and no default-positive health response.
    """
    if (os.geteuid()==0 or pwd.getpwnam(WORKER).pw_uid!=os.geteuid()
            or listener.family!=socket.AF_UNIX or listener.getsockname()!=str(ADDRESS)
            or verify_peer_path(ADDRESS,WORKER,CHECKOUT)!=os.geteuid()):
        raise ValueError('Unenrolled readiness listener')
    client=pwd.getpwnam(CHECKOUT).pw_uid
    if not client or client==os.geteuid():
        raise ValueError('Separate buyer checkout identity required')
    slots=asyncio.Semaphore(2)
    async def connection(reader,writer):
        try:
            async with asyncio.timeout(75),slots:
                if peer_uid(writer.get_extra_info('socket'))!=client:
                    return
                raw=await reader.readline()
                if len(raw)>2048 or not raw.endswith(b'\n'):
                    return
                q=json.loads(raw)
                import re
                if (not isinstance(q,dict) or set(q)!={'schema','purchase','binding','sessionExpiresAt','nonce'}
                        or q['schema']!='solslot.mainnet-card-coverage.v1' or type(q['sessionExpiresAt'])!=int
                        or not int(time.time())<q['sessionExpiresAt']<=int(time.time())+86400
                        or not re.fullmatch('0x[0-9a-f]{64}',q['purchase']) or not re.fullmatch('[0-9a-f]{48}',q['nonce'])):
                    return
                order=await check(q['purchase'],q['sessionExpiresAt'])
                if (order is None or order.network!='mainnet' or order.mode!='live'
                        or {**challenge(order,q['sessionExpiresAt']),'nonce':q['nonce']}!=q):
                    return
                writer.write(canonical({**q,'checkedAt':int(time.time()),'ready':True}).encode()+b'\n')
                await writer.drain()
        except (OSError,KeyError,TypeError,TimeoutError,ValueError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()
    return await asyncio.start_unix_server(connection,sock=listener,limit=2048)

async def attach_private_worker(listener,app,settings,admission):
    from .mainnet_card_reservation import original_card_journals
    from .vault_card_store import VaultCardStore
    from .vault_stripe_protection import current_card_coverage
    worker=app.state.stripe_delivery_worker
    if (worker is None or worker.settings is not settings or worker.provider is not admission.provider
            or settings.network!='mainnet' or settings.stripe_mode!='live'):
        raise ValueError('Production execution worker required')
    async def check(purchase,expiry):
        with original_card_journals(settings,admission):
            o=VaultCardStore(settings.payment_purchase_db_path).get(purchase)
            if (o is not None and not o.bank_payment_configuration and expiry<=o.expires_at-120
                    and await current_card_coverage(app,settings,o,now=int(time.time()))):
                with admission.request_context():
                    return o
            return None
    return await serve_checkout_readiness(listener,check)
