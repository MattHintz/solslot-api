"""Process entry points for the one independent Testnet order on existing private hosts."""
import json
import os
from pathlib import Path
import stat
import time

import httpx

from ..config import get_settings
from ..faucet import Faucet
from ..vault_card_native import VaultCardNative
from . import authorization as terms
from .dated_selection import SELECTION_FILE, accepted as dated_choice_accepted
from .isolated_checkout import CardRoute, create_facade
from .journal_read import JournalView
from .private_fee_policy import FeeAuthority, FeeScope, SignerSocket


def installed_profile():
    """A root-provisioned public manifest is independent of both buyer input and order storage."""
    path = Path(os.environ['SOLSLOT_FIELD_CARD_PROFILE'])
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 16384:
            raise ValueError('Invalid field installation manifest')
        profile = json.load(handle)
    if (profile['network'], profile['release'], profile['purchaseId'], profile['batchHash'],
            profile['vault'], profile['generation'], profile['collection']) != (
            'testnet11', terms.RELEASE, terms.PURCHASE, terms.BATCH, terms.VAULT, terms.GENERATION, terms.COLLECTION):
        raise ValueError('Field installation is for a different release or buyer')
    return profile


def _owned_socket(address, owner):
    path = Path(address)
    info = path.lstat()
    if not path.is_absolute() or not stat.S_ISSOCK(info.st_mode) or info.st_uid != owner or info.st_mode & 0o007:
        raise ValueError('The original upstream socket has changed ownership')
    return httpx.AsyncHTTPTransport(uds=address, retries=0)


def facade_app():
    conf = installed_profile()
    settings = get_settings()
    if settings.generation_customer_public_origin != 'https://solslot.com':
        raise ValueError('Unexpected public origin')
    route = CardRoute(terms.RELEASE, terms.PURCHASE, terms.BATCH, terms.VAULT, conf['vaultCoinId'],
                      terms.COLLECTION, terms.GENERATION, conf['owner'], 'https://solslot.com', terms.LAST_ADMISSION)
    intake = terms.field_intake(settings)
    def ready():
        try:
            # The independent operator refreshes this root-owned file after checking both rails.
            filename = Path(conf['liveReadiness'])
            if filename != Path(SELECTION_FILE):return False
            with os.fdopen(os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 4096:
                    return False
                record = json.load(stream)
            return (dated_choice_accepted(record,terms.RELEASE,terms.PURCHASE) and record['state'] == 'READY' and record['release'] == terms.RELEASE
                    and record['purchaseId'] == terms.PURCHASE and record['bankRecoveryHealthy'] is True
                    and type(record['checkedAt']) is int and 0 <= time.time() - record['checkedAt'] < 90)
        except (KeyError, OSError, ValueError, TypeError):
            return False
    return create_facade(route, settings, opening=ready, intake=intake,
                         original_session_transport=_owned_socket(conf['sessionSocket'], conf['sessionPeerUid']),
                         card_transport=_owned_socket(conf['fieldSocket'], conf['fieldPeerUid']))


def serve_fees():
    if os.getenv('SOLSLOT_ONE_NATIVE_CARD')=='1':
        raise ValueError('On-demand fees require the enrolled separate fee-holder service')
    conf = installed_profile()
    settings = get_settings()
    native = VaultCardNative.configured(settings)
    if (native.release_id != terms.RELEASE or settings.network != 'testnet11' or settings.stripe_mode != 'test'
            or conf['workerUid'] == os.getuid() or not terms.ACCESS_FROM <= time.time() < terms.ACCESS_END):
        raise ValueError('Time, original source or field account differs')
    # The earlier Base service owns this key until all four setup transactions have reconciled
    # and its machine releases the original grant. The installer controls this unit's lease.
    secret_path = os.environ['SOLSLOT_FIELD_FEE_MASTER_FILE']
    till = Faucet.from_master_private_key_hex(terms.read_private(secret_path, 128).strip().decode('ascii'), 'testnet11')
    if till.address_hex != terms.TREASURY:
        raise ValueError('Company fee custody changed')
    sc = FeeScope('testnet11', terms.PURCHASE, terms.RELEASE, terms.BATCH, terms.VAULT, terms.funding_coins(),
                  tuple(native.scope.originalCoinIds), tuple(conf['reservedCoinIds']), terms.FEE_PER_STAGE, terms.MAX_NATIVE,
                  terms.INTAKE_FROM, terms.LAST_ADMISSION, terms.PAYMENT_END, terms.NATIVE_END, terms.ACCESS_END)
    def buyer_live():
        end = terms.buyer_deadline(settings, terms.PURCHASE)
        return end is not None and terms.INTAKE_FROM <= time.time() < end
    journal = JournalView(purchases=settings.payment_purchase_db_path, deliveries=settings.stripe_delivery_db_path,
                          funding=conf['fundingDatabase'], settings=settings, till=till, scope=sc, buyer_live=buyer_live)
    authority = FeeAuthority(sc, till, journal.resolve, conf['feeBindingDatabase'])
    with SignerSocket(settings.vault_card_field_fee_socket, authority,
                      terms.read_private(settings.vault_card_field_client_key_file, 32),
                      conf['workerUid'], conf['socketGroup']) as server:
        server.timeout = 1.0
        while time.time() < terms.ACCESS_END:
            server.handle_request()


if __name__ == '__main__':
    serve_fees()
