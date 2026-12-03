"""Read and recheck the original Chia order from independently opened, read-only journals."""
from contextlib import closing, contextmanager
from pathlib import Path
from threading import RLock
from types import SimpleNamespace
import sqlite3

from solslot_puzzles.payment_artifacts_v3 import purchase_batch_from_json
from ..payment_purchase_store import PaymentPurchaseStore
from ..stripe_delivery_store import StripeDeliveryStore
from ..stripe_delivery_worker import StripeDeliveryWorker
from ..vault_card_funding_store import CardFundingJournal
from ..vault_card_store import VaultCardStore
from .fee_state import stage_from_worker


def connection(path):
    uri = Path(path).resolve(strict=True).as_uri() + '?mode=ro'
    db = sqlite3.connect(uri, uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA query_only=ON')
    return db


class ReadPurchases(PaymentPurchaseStore):
    def __init__(self, path):
        self.path = path

    @contextmanager
    def _connect(self):
        with closing(connection(self.path)) as db:
            yield db


class ReadDeliveries(StripeDeliveryStore):
    def __init__(self, path):
        self.path = path

    @contextmanager
    def _connect(self, *, timeout=5):
        with closing(connection(self.path)) as db:
            yield db


class JournalView:
    def __init__(self, *, purchases, deliveries, funding, settings, till, scope, buyer_live):
        self.purchases = ReadPurchases(purchases)
        self.deliveries = ReadDeliveries(deliveries)
        self.funding = funding
        self.till = till
        self.settings = settings
        self.scope = scope
        self.buyer_live = buyer_live

    def resolve(self, role):
        with closing(connection(self.purchases.path)) as db:
            row = db.execute('SELECT * FROM vault_card_orders WHERE purchase_id = ? AND release_id = ?',
                             (self.scope.purchase, self.scope.release)).fetchone()
            if row is None:
                raise ValueError('The original order has not been recorded')
            order = VaultCardStore._doc(row)
        with closing(connection(self.funding)) as db:
            cards = CardFundingJournal(SimpleNamespace(lock=RLock(), db=db))
            worker = SimpleNamespace(faucet=self.till, settings=self.settings, store=self.deliveries,
                                     submitter=SimpleNamespace(funding_store=SimpleNamespace(cards=cards),
                                                              policy=SimpleNamespace(maximum_mojos=self.scope.amount_per_stage)))
            worker._stored_purchase_document = lambda pid: purchase_batch_from_json(self.purchases.get(pid).purchase_artifact)
            worker._receipt_terms = lambda op: StripeDeliveryWorker._receipt_terms(worker, op)
            return stage_from_worker(worker, self.scope, order, role, buyer_window_live=self.buyer_live(),
                                     purchases=self.purchases)
