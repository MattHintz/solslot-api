"""Persist the buyer's first verified prepare click and prevent a restart from extending it."""
from contextlib import closing
from dataclasses import dataclass
import sqlite3


@dataclass(frozen=True)
class IntakeWindow:
    database: str
    purchase: str
    earliest: int
    latest_start: int
    final_admission: int
    duration: int = 900

    def __post_init__(self):
        if self.earliest >= self.latest_start or self.latest_start + self.duration != self.final_admission:
            raise ValueError('Invalid intake deadlines')
        with closing(sqlite3.connect(self.database)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS buyer_window (purchase TEXT PRIMARY KEY, started INTEGER NOT NULL)')

    def admit(self, intent, now, *, preflight_ready):
        if not preflight_ready or intent not in ('prepare', 'checkout') or not self.earliest <= now < self.final_admission:
            return False
        with closing(sqlite3.connect(self.database, isolation_level=None)) as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT started FROM buyer_window WHERE purchase=?', (self.purchase,)).fetchone()
            if row is None:
                if intent != 'prepare' or now > self.latest_start:
                    return False
                db.execute('INSERT INTO buyer_window VALUES(?,?)', (self.purchase, now))
                started = now
            else:
                started, = row
            db.commit()
            return self.earliest <= started <= now < min(started + self.duration, self.final_admission)

    def deadline(self):
        """Read the persisted owner click. An unstarted or invalid entry grants no time."""
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute('SELECT started FROM buyer_window WHERE purchase=?', (self.purchase,)).fetchone()
        if row is None:
            return None
        started, = row
        if type(started) is not int or not self.earliest <= started <= self.latest_start:
            raise ValueError('Invalid retained buyer window')
        return min(started + self.duration, self.final_admission)
