"""Read-only bridge to the reserve collector. The host supplies verified evidence.

Only a server-side, reconciled view of all writers can attest completeness.
Never deserialize an order, browser flag or payment event as a clearance.
A clean local file cannot supply this evidence by itself.
"""
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
import sqlite3
from typing import Callable


@dataclass(frozen=True)
class ReserveClearance:
    binding: str
    observed_at: int
    expires_at: int
    all_writers_current: bool
    balances_reconciled: bool
    pricing_final: bool
    liabilities_covered: bool

    def deadline(self, binding, now):
        if (type(self.binding) is not str or self.binding != binding
                or type(now) is not int or type(self.observed_at) is not int or type(self.expires_at) is not int
                or not self.observed_at <= now < self.expires_at <= self.observed_at + 45
                or any(value is not True for value in (self.all_writers_current, self.balances_reconciled,
                                                        self.pricing_final, self.liabilities_covered))):
            raise ValueError('SOLS_LAUNCH_NOT_READY')
        return self.expires_at


@dataclass(frozen=True)
class ReserveAdmission:
    journal: Path
    observe: Callable[[], ReserveClearance]

    def __call__(self, binding, now):
        evidence = self.observe()
        if type(evidence) is not ReserveClearance:
            raise ValueError('SOLS_LAUNCH_NOT_READY')
        evidence.deadline(binding, now)
        # One snapshot of all three tables. Never create a fresh file on lost storage.
        uri = self.journal.resolve(strict=True).as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True, timeout=0.2)) as db:
            dirty, = db.execute("""
                SELECT EXISTS(SELECT 1 FROM reserve_holds)
                    OR EXISTS(SELECT 1 FROM held)
                    OR EXISTS(SELECT 1 FROM jobs WHERE status IS NOT 'CONFIRMED'
                              OR typeof(height) <> 'integer' OR height <= 0)
            """).fetchone()
        if dirty:
            raise ValueError('SOLS_LAUNCH_NOT_READY')
        return evidence
