"""Sustain public vault creation from pinned registration funds and their confirmed change.

No general wallet selector, top-up or key access. Only exact same-puzzle change
from a confirmed, customer-signed vault launch may continue a funding chain.
"""

from hashlib import sha256
import hmac
import json

from chia_rs import Coin
from chia_rs.sized_ints import uint64

from .generation_customer_store import canonical
from .generation_coin_evidence import read_confirmed_coin


def coin_id(coin):
    return "0x" + coin.name().hex()


class PublicRegistrationError(ValueError):
    def __init__(self, code, message, status=503):
        super().__init__(message)
        self.code, self.status = code, status


def busy():
    return PublicRegistrationError(
        "CUSTOMER_REGISTRATION_BUSY",
        "Another signed vault is awaiting confirmation. Please try again shortly.",
    )


def superseded():
    return PublicRegistrationError(
        "CUSTOMER_REVIEW_SUPERSEDED",
        "Please review a fresh vault request in your wallet. No replacement has been signed.",
        409,
    )


def unfunded():
    return PublicRegistrationError(
        "CUSTOMER_REGISTRATION_FUNDING_UNAVAILABLE",
        "Vault funding is temporarily unavailable. No payment is required from you.",
    )


class PublicFunding:
    def __init__(self, policy, store):
        self.policy, self.store = policy, store
        # Kept in the same generation-scoped, encrypted-backup database. These
        # two edges are committed together before publishing a verified receipt.
        with store._db(write=True) as db:
            db.execute("""CREATE INDEX IF NOT EXISTS customer_launch_owner_lookup ON
                customer_registration_consents(json_extract(document,'$.vaultLauncherId'))""")
            db.execute("""CREATE TABLE IF NOT EXISTS customer_public_launch_requests (
                registration_id TEXT PRIMARY KEY REFERENCES customer_registration_consents(registration_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS customer_registration_change (
                registration_id TEXT NOT NULL, lane TEXT NOT NULL CHECK(lane IN ('creation','fee')),
                parent TEXT NOT NULL, child TEXT, amount INTEGER NOT NULL CHECK(amount>=0),
                height INTEGER NOT NULL CHECK(height>0), PRIMARY KEY(registration_id,lane),
                UNIQUE(parent), UNIQUE(child))""")

    def heads(self, lane):
        roots = (
            self.policy.allowed_parent_ids
            if lane == "creation"
            else self.policy.allowed_fee_ids
        )
        amounts = dict(self.policy.seed_amounts)
        with self.store._db() as db:
            seeds = ",".join("(?,?)" for _ in roots)
            args = [item for root in sorted(roots) for item in (root, amounts[root])]
            rows = db.execute(
                f"""WITH RECURSIVE coins(id,amount) AS (VALUES {seeds}
                UNION ALL SELECT t.child,t.amount FROM customer_registration_change t JOIN coins c
                ON t.parent=c.id WHERE t.lane=? AND t.child IS NOT NULL)
                SELECT c.id,c.amount FROM coins c WHERE NOT EXISTS
                (SELECT 1 FROM customer_registration_change t WHERE t.parent=c.id AND t.lane=?)""",
                (*args, lane, lane),
            ).fetchall()
            return dict(rows)

    def signed_requests(self):
        with self.store._db() as db:
            return [
                r[0]
                for r in db.execute("""SELECT q.registration_id FROM customer_public_launch_requests q
                JOIN customer_registration_consents c USING(registration_id)
                LEFT JOIN customer_creation_confirmations v USING(registration_id)
                WHERE c.stage='AUTHORIZED' AND v.registration_id IS NULL ORDER BY c.created_at LIMIT 32""")
            ]

    def has_edges(self, identity):
        with self.store._db() as db:
            return (
                db.execute(
                    "SELECT count(*) FROM customer_registration_change WHERE registration_id=?",
                    (identity,),
                ).fetchone()[0]
                == 2
            )

    async def advance(self, identity, receipt, journal, provider, puzzle):
        from chia_rs import SpendBundle

        if self.has_edges(identity):
            return
        op = journal.status(receipt.operation_id)
        saved = journal.saved_funding(receipt.operation_id)
        if (
            op["stage"] != "CONFIRMED"
            or op["kind"] != "CREATE_CUSTOMER_VAULT"
            or op["network"] != "mainnet"
            or op["review"]["registrationId"] != identity
            or op["confirmedHeight"] != receipt.confirmed_height
            or not saved
            or saved["spendBundleId"] != op["transactionId"]
            or int(saved["backingMojos"]) != 0
        ):
            raise ValueError(
                "registration change requires its exact confirmed native operation"
            )
        original = journal.protocol_bundle(receipt.operation_id)
        bundle = SpendBundle.from_json_dict(saved["spendBundle"])
        spends = bundle.coin_spends
        cost = int(saved["feeMojos"])
        if (
            len(spends) != 3
            or list(spends[:2]) != list(original.coin_spends)
            or not 1 <= cost <= self.policy.fee_cap_mojos
            or op["review"]["consent"]["fundingCoinId"] != coin_id(spends[0].coin)
            or saved["feeCoinId"] != coin_id(spends[2].coin)
        ):
            raise ValueError("invalid confirmed registration subsidy")
        edges = []
        for lane, parent, used in (
            ("creation", spends[0].coin, 1),
            ("fee", spends[2].coin, cost),
        ):
            left = int(parent.amount) - used
            if (
                left < 0
                or parent.puzzle_hash != puzzle
                or self.heads(lane).get(coin_id(parent)) != int(parent.amount)
            ):
                raise ValueError(
                    "confirmed registration uses funds outside the pinned allocation"
                )
            child = Coin(parent.name(), puzzle, uint64(left)) if left else None
            if child:
                record = read_confirmed_coin(
                    await provider.get_coin_record_by_name_primary(coin_id(child)),
                    child.name(),
                )
                if (
                    record.coin != child
                    or record.confirmed_height != receipt.confirmed_height
                ):
                    raise ValueError(
                        "registration change is not yet confirmed on this chain"
                    )
            edges.append(
                (
                    identity,
                    lane,
                    coin_id(parent),
                    coin_id(child) if child else None,
                    left,
                    receipt.confirmed_height,
                )
            )
        with self.store._db(write=True) as db:
            db.executemany(
                "INSERT INTO customer_registration_change VALUES(?,?,?,?,?,?)", edges
            )


# Unauthenticated previews never reserve a funding coin, fill a queue, or
# write to disk. The browser keeps one short-lived, authenticated preview.
def encode_preview(consent, browser, key):
    payload = canonical({"browser": browser, "review": consent.message()}).encode()
    tag = hmac.digest(
        key.encode(), b"solslot-public-vault-review-v1\x00" + payload, "sha256"
    ).hex()
    from base64 import urlsafe_b64encode

    return urlsafe_b64encode(payload).decode().rstrip("=") + "." + tag


def decode_preview(token, browser, key):
    from base64 import b64decode
    from .generation_customer_store import read_consent

    if not isinstance(token, str) or len(token) > 2300 or "." not in token:
        return None
    body, tag = token.split(".", 1)
    try:
        payload = b64decode(
            body + "=" * (-len(body) % 4), altchars=b"-_", validate=True
        )
        want = hmac.digest(
            key.encode(), b"solslot-public-vault-review-v1\x00" + payload, "sha256"
        ).hex()
        if not hmac.compare_digest(want, tag):
            return None
        content = json.loads(payload)
        if not hmac.compare_digest(content["browser"], browser):
            return None
        return read_consent(content["review"])
    except (ValueError, KeyError, TypeError):
        return None


def review_id(consent):
    return "0x" + sha256(canonical(consent.message()).encode()).hexdigest()


def preview_status(consent, now):
    ready = now < consent.expires_at
    result = consent.message()
    return {
        "registrationId": review_id(consent),
        "generationId": result["generationId"],
        "network": result["network"],
        "stage": "REVIEW_READY" if ready else "CONSENT_EXPIRED",
        "vaultLauncherId": result["vaultLauncherId"],
        "signBy": consent.expires_at,
        "authorizationSavedAt": None,
        "review": result,
        "identityVerified": False,
        "registrationConfirmed": False,
        "transactionId": None,
        "currentAuthorityAvailable": True,
        "typedData": consent.typed_data() if consent.auth_type == "evm" else None,
        "messageHex": "0x" + consent.bls_message().hex()
        if consent.auth_type == "chia_bls"
        else None,
        "requiresFreshIdCheck": True,
        "nextAction": "APPROVE_CREATION_IN_WALLET"
        if ready
        else "RENEW_UNSIGNED_REVIEW",
        "pollAfterSeconds": 5,
    }
