import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "check_stripe_rehearsal_ceiling.py"


def probe(path):
    return subprocess.run([sys.executable, str(SCRIPT), "delivery-backlog", "--delivery-db", str(path),
                           "--generation", "live-generation", "--alert-after-seconds", "60"],
                          capture_output=True, text=True)


@pytest.mark.parametrize("case,expected", [
    ("empty", 0), ("other-rail", 0), ("other-kind", 0), ("finalized", 0), ("recent", 0),
    ("retried-old", 1), ("manual", 1), ("wrong-generation", 2), ("wrong-network", 2), ("future", 2),
])
def test_probe_checks_original_payment_age_and_is_read_only(tmp_path, case, expected):
    path = tmp_path / "journal.db"
    now = int(time.time())
    with sqlite3.connect(path) as db:
        db.executescript("CREATE TABLE deployment_generation_binding(generation_id TEXT, network TEXT);"
                         "CREATE TABLE stripe_delivery_operations(payment_rail TEXT,delivery_kind TEXT,state TEXT,"
                         "created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL);")
        db.execute("INSERT INTO deployment_generation_binding VALUES (?,?)",
                   ("foreign" if case == "wrong-generation" else "live-generation",
                    "testnet11" if case == "wrong-network" else "mainnet"))
        if case != "empty":
            db.execute("INSERT INTO stripe_delivery_operations VALUES (?,?,?,?,?)",
                       ("base_usdc" if case == "other-rail" else "stripe", "sgt" if case == "other-kind" else "smartdeed",
                        {"manual":"MANUAL_REVIEW", "finalized":"FINALIZED"}.get(case, "PAYMENT_VERIFIED"),
                        now if case in {"recent","manual"} else now + 600 if case == "future" else now - 86400, now))
    before = path.read_bytes()
    result = probe(path)
    assert result.returncode == expected
    assert path.read_bytes() == before
    if expected in {0, 1}:
        status = json.loads(result.stdout)
        assert status["needsAttention"] == bool(expected)
        assert status["pending"] == (1 if case in {"manual","recent","retried-old"} else 0)
        assert status["manualReview"] == int(case == "manual")
        if case == "retried-old":
            assert status["oldestSeconds"] >= 86400


def test_missing_journal_fails_without_creating_file(tmp_path):
    path = tmp_path / "absent"
    assert probe(path).returncode == 2
    assert not path.exists()
