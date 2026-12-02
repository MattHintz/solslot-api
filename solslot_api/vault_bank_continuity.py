"""Read the custody operator's hash-pinned service continuity receipt before new ACH admission."""
import base64
import hashlib
import json
import os
import re
import stat

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .vault_bank_policy import BANK_RECOVERY_SECONDS


TRANSPORT_ROLES = {"sender","gateway","node-client","node-server","node-issuer"}
SERVICE_ROLES = {"fee-sponsor","kos-request","coordinator-transport","validator-0","validator-1","stripe-observation"}
HASH = re.compile(r"[0-9a-f]{64}")


def covers_transport(certificates, *, start, through):
    """Require the exact selected public certificates and the time bounds recorded from them."""
    if not isinstance(certificates,dict) or set(certificates) != TRANSPORT_ROLES:
        return False
    pins = set()
    for row in certificates.values():
        if (not isinstance(row,dict) or type(row.get("validFrom")) is not int or type(row.get("expiresAt")) is not int
                or not row["validFrom"] <= start < through < row["expiresAt"] or not HASH.fullmatch(str(row.get("sha256","")))):
            return False
        der = base64.b64decode(row["der"],validate=True)
        cert = x509.load_der_x509_certificate(der)
        if (cert.fingerprint(hashes.SHA256()).hex() != row["sha256"]
                or int(cert.not_valid_before_utc.timestamp()) != row["validFrom"]
                or int(cert.not_valid_after_utc.timestamp()) != row["expiresAt"]):
            return False
        pins.add(row["sha256"])
    return len(pins) == len(TRANSPORT_ROLES)


def bank_continuity(settings, scope, order, *, now):
    """The dedicated, protected operational receipt is produced through the existing custody route."""
    path = getattr(settings,"vault_bank_continuity_file",None)
    pin = getattr(settings,"vault_bank_continuity_sha256",None)
    if not path or not isinstance(pin,str) or not re.fullmatch(r"0x[0-9a-f]{64}",pin):
        return False
    try:
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0,os.geteuid())
                    or info.st_mode & 0o022 or not 0 < info.st_size <= 65536):
                return False
            raw = stream.read(65537)
        if "0x"+hashlib.sha256(raw).hexdigest() != pin:
            return False
        doc = json.loads(raw)
        through = order.expires_at + BANK_RECOVERY_SECONDS
        binding = {"schema":"solslot.vault-bank-continuity.v1","network":"testnet11","mode":"test",
                   "accountId":order.account_id,"paymentMethodConfiguration":order.bank_payment_configuration,
                   "releaseId":order.release_id,"purchaseId":order.purchase_id,"generationId":order.generation_id,
                   "batchHash":order.batch_hash,"startsAt":scope.validFrom,"recoverUntil":through,
                   "reservedCoinIds":list(order.reserved_coin_ids),"signerIndices":list(scope.signerIndices)}
        if (not isinstance(doc,dict) or set(doc) != {*binding,"certificates","serviceGrants"}
                or any(doc[key] != value for key,value in binding.items()) or not scope.validFrom <= now < order.expires_at
                or not covers_transport(doc["certificates"],start=scope.validFrom,through=through)):
            return False
        grants = doc["serviceGrants"]
        if not isinstance(grants,dict) or set(grants) != SERVICE_ROLES:
            return False
        for grant in grants.values():
            if (not isinstance(grant,dict) or set(grant) != {"startsAt","endsAt","sourceReceiptSha256"}
                    or type(grant["startsAt"]) is not int or type(grant["endsAt"]) is not int
                    or not grant["startsAt"] <= scope.validFrom < through <= grant["endsAt"]
                    or not HASH.fullmatch(str(grant["sourceReceiptSha256"])) or int(grant["sourceReceiptSha256"],16)==0):
                return False
        return True
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        return False
