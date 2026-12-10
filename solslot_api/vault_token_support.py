"""Encoding and journal primitives shared only by owner-signed token transfers."""
from contextlib import contextmanager
import json
import sqlite3


def hx(value):
    return "0x" + value.hex()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def network_prefix(network):
    if network == "mainnet":
        return "xch"
    if network == "testnet11":
        return "txch"
    raise ValueError("Unsupported token network")


@contextmanager
def private_database(journal):
    connection = sqlite3.connect(journal.path, timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    try:
        with connection:
            yield connection
    finally:
        connection.close()
