"""Read-only Mainnet purchase coverage; no missing store can prove native origin."""
from contextlib import closing
from pathlib import Path
import re
import sqlite3
from time import monotonic


class PurchaseEvidenceUnavailable(ValueError):
    code = 'GIFT_PURCHASE_RECORDS_UNAVAILABLE'


class FiatDeedRestricted(ValueError):
    code = 'GIFT_DEED_IN_FIAT_RECOVERY'


def configured_journals(settings):
    raw = tuple(settings.verified_holder_gift_purchase_journals)
    if (not 1 <= len(raw) <= 16 or any(not Path(p).is_absolute() for p in raw)
            or not Path(settings.payment_purchase_db_path).is_absolute()):
        raise PurchaseEvidenceUnavailable('Explicit absolute purchase and recovery journals are required.')
    paths = tuple(Path(p).resolve(strict=True) for p in raw)
    if (Path(settings.payment_purchase_db_path).resolve(strict=True) not in paths
            or len(paths) != len(set(paths))):
        raise PurchaseEvidenceUnavailable('The current purchase journal and every recovery journal are required.')
    return paths


def require_native_deed(paths, deed, generation):
    """All card/bank outcomes remain excluded, including refunded/expired orders."""
    if (not 1 <= len(paths) <= 16 or not re.fullmatch(r'0x[0-9a-f]{64}', generation)
            or (deed is not None and (not re.fullmatch(r'0x[0-9a-f]{64}', deed) or not int(deed, 16)))):
        raise PurchaseEvidenceUnavailable('The native purchase scope is unavailable.')
    sources = set()
    try:
        for path in paths:
            path = Path(path).resolve(strict=True)
            stat = path.stat()
            identity = stat.st_dev, stat.st_ino
            if identity in sources:
                raise PurchaseEvidenceUnavailable('The purchase journal coverage is duplicated.')
            sources.add(identity)
            with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
                deadline = monotonic() + 2
                db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
                db.execute('PRAGMA query_only=ON')
                db.execute('BEGIN')
                if db.execute('SELECT generation_id,network FROM deployment_generation_binding').fetchall() != [(generation, 'mainnet')]:
                    raise PurchaseEvidenceUnavailable('The purchase journal belongs to another generation or network.')
                if db.execute("""SELECT 1 FROM vault_card_orders o WHERE
                    json_type(o.document,'$.deed_launcher_ids') IS NOT 'array'
                    OR json_array_length(o.document,'$.deed_launcher_ids')=0
                    OR (json_type(o.document,'$.generation_id') IS NOT NULL AND json_extract(o.document,'$.generation_id') IS NOT ?)
                    OR (json_type(o.document,'$.network') IS NOT NULL AND json_extract(o.document,'$.network') IS NOT 'mainnet')
                    OR EXISTS (SELECT 1 FROM json_each(o.document,'$.deed_launcher_ids') d
                      WHERE d.type!='text' OR length(d.value)!=66 OR substr(d.value,1,2)!='0x'
                      OR substr(d.value,3) GLOB '*[^0-9a-f]*' OR substr(d.value,3)=printf('%064d',0)) LIMIT 1""", (generation,)).fetchone():
                    raise PurchaseEvidenceUnavailable('A retained purchase has incomplete native deed coordinates.')
                if deed is not None and db.execute("""SELECT 1 FROM vault_card_orders o,
                    json_each(o.document,'$.deed_launcher_ids') d WHERE d.value=? LIMIT 1""", (deed,)).fetchone():
                    raise FiatDeedRestricted('This deed is associated with a card or bank purchase and cannot be gifted.')
    except (OSError, sqlite3.Error) as exc:
        raise PurchaseEvidenceUnavailable('Purchase and recovery records could not be read completely.') from exc
