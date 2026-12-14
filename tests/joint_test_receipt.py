"""Ephemeral receipt authority used only by the synthetic integration harness."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from solslot_api.sunnymeade_joint import canonical, binding, RAILS, CHECKS


def install_receipt(tmp_path, observer, now, mutate=None):
    catalog = observer.book.catalog()
    if not catalog.get('ready'):
        return
    authority = Ed25519PrivateKey.generate()
    record = dict(scope='solslot.mainnet.sunnymeade.sols.new-orders.v1',
                  binding=binding(catalog, '0x'+observer.index.evidence.governance.current.coin.name().hex()),
                  checkedAt=now, validUntil=catalog['validUntil'],
                  rails=dict.fromkeys(RAILS, True), checks=dict.fromkeys(CHECKS, True))
    if mutate:
        mutate(record)
    path = tmp_path/'ready.json'
    path.write_bytes(canonical(dict(record=record, signature=authority.sign(canonical(record)).hex())))
    path.chmod(0o600)
    observer.settings.sunnymeade_joint_verifier_hex = authority.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
    observer.settings.sunnymeade_joint_receipt_path = str(path)
    return path
