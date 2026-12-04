"""Current, read-only, deployment-bound exclusion shared by gifts and paid offers."""

from contextlib import closing
from pathlib import Path
import json
import re
import sqlite3


class FiatDeedRestricted(ValueError):
    code = "deed_in_fiat_recovery"

    def __init__(self):
        super().__init__(
            "A card or bank purchase uses this deed. Peer transfers and sales are unavailable."
        )


class PurchaseEvidenceUnavailable(ValueError):
    code = "purchase_records_unavailable"

    def __init__(self):
        super().__init__(
            "We couldn’t verify the purchase and recovery records. New sales and transfers are paused."
        )


def configured_journals(settings):
    paths = tuple(
        Path(p).resolve()
        for p in getattr(settings, "verified_holder_gift_purchase_journals", ()) or ()
    )
    primary = getattr(settings, "payment_purchase_db_path", None)
    if (
        not primary
        or Path(primary).resolve() not in paths
        or len(paths) != len(set(paths))
    ):
        return ()
    return paths


def restricted_deeds(paths, ids, generation):
    """Use launcher identity over every outcome, including refunds and expired orders.

    The configured paths must cover the active purchase store and all independently
    operating recovery stores. Opening in read-only mode never creates a missing
    store. Malformed order identities cannot be treated as proof of absence.
    """
    ids = tuple(ids)
    if not paths or len(paths) != len(set(paths)):
        raise PurchaseEvidenceUnavailable()
    if any(
        not isinstance(i, str)
        or not re.fullmatch(r"0x[0-9a-f]{64}", i)
        or int(i, 16) == 0
        for i in ids
    ):
        raise ValueError("Invalid SmartDeed launcher.")
    found = set()
    try:
        sources = set()
        for path in paths:
            stat = Path(path).stat()
            source = (stat.st_dev, stat.st_ino)
            if source in sources:
                raise PurchaseEvidenceUnavailable()
            sources.add(source)
            with closing(
                sqlite3.connect(
                    Path(path).resolve(strict=True).as_uri() + "?mode=ro",
                    uri=True,
                    timeout=1,
                )
            ) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
                if db.execute(
                    "SELECT generation_id,network FROM deployment_generation_binding"
                ).fetchall() != [(generation, "testnet11")]:
                    raise PurchaseEvidenceUnavailable()
                if db.execute(
                    """SELECT 1 FROM vault_card_orders o WHERE
                            json_type(o.document, '$.deed_launcher_ids') IS NOT 'array'
                            OR json_array_length(o.document,'$.deed_launcher_ids')=0
                            OR (json_type(o.document,'$.generation_id') IS NOT NULL AND json_extract(o.document,'$.generation_id') IS NOT ?)
                            OR (json_type(o.document,'$.network') IS NOT NULL AND json_extract(o.document,'$.network') IS NOT 'testnet11')
                            OR EXISTS (SELECT 1 FROM json_each(o.document,'$.deed_launcher_ids') d
                                       WHERE d.type!='text' OR length(d.value)!=66
                                       OR substr(d.value,1,2)!='0x' OR substr(d.value,3) GLOB '*[^0-9a-f]*'
                                       OR substr(d.value,3)=printf('%064d',0)) LIMIT 1""",
                    (generation,),
                ).fetchone():
                    raise PurchaseEvidenceUnavailable()
                if ids:
                    found.update(
                        row[0]
                        for row in db.execute(
                            """SELECT DISTINCT d.value FROM vault_card_orders o,
                        json_each(o.document,'$.deed_launcher_ids') d
                        WHERE d.value IN (SELECT value FROM json_each(?))""",
                            (json.dumps(ids),),
                        )
                    )
    except (OSError, sqlite3.Error) as e:
        raise PurchaseEvidenceUnavailable() from e
    return found


def require_native_deed(paths, deed, generation):
    if restricted_deeds(paths, () if deed is None else (deed,), generation):
        raise FiatDeedRestricted()
