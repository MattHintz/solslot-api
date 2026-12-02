import base64
import copy
import hashlib
import json
import time
from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from solslot_api import vault_bank_continuity as continuity
from solslot_api import vault_bank_policy as policy
from solslot_api import vault_card_pending_read as pending
from tests.test_vault_card_pending_read import setup, peer, digest


def bank_order(start):
    return SimpleNamespace(bank_payment_configuration="pmc_Reviewed",release_id=digest(1),purchase_id=digest(2),
                           vault_coin_id=digest(3),original_coin_ids=(digest(4),digest(5)),reserved_coin_ids=(digest(6),digest(7)),
                           expires_at=start+policy.BANK_COVERAGE_SECONDS+policy.CHECKOUT_WINDOW_SECONDS,
                           account_id="acct_Reviewed",batch_hash=digest(21),generation_id=digest(22))


@pytest.mark.asyncio
async def test_explicit_bank_observations_bind_local_coins_receipt_parent_peers_and_full_tail(monkeypatch):
    start = int(time.time())-1
    order = bank_order(start)
    c = setup(monkeypatch,order=order)
    ids = sorted([order.vault_coin_id,*order.original_coin_ids,*order.reserved_coin_ids])
    parent = bytes32.from_hexstr(digest(18))
    lease = pending.ReadLease(order.release_id,order.purchase_id,start,order.expires_at,
                              order.expires_at+policy.BANK_RECOVERY_SECONDS,[0,1],ids,digest(18))
    c.lease = lease.check()
    for ip in ("10.77.0.10","10.77.0.11"):
        async with peer(c,ip) as primary:
            answer = await pending.private_observation(primary,order,order.vault_coin_id)
            assert answer["bankReceiptParentId"] == digest(18) and answer["readUntil"] == lease.readUntil
            assert not await pending.card_coin_pending(primary,order,order.reserved_coin_ids[0])
            for original_parent, amount, permitted in ((parent,2,True),(parent,1,False),(bytes32.from_hexstr(digest(19)),2,False)):
                child = Coin(original_parent,bytes32.from_hexstr(digest(10)),amount)
                c.node.get_coin_record_by_name_primary=AsyncMock(return_value=dict(coin=child.to_json_dict(),
                        confirmed_block_index=901,spent_block_index=0,spent=False))
                if permitted:
                    assert not await pending.card_coin_pending(primary,order,"0x"+child.name().hex())
                else:
                    called = c.rpc.await_count
                    with pytest.raises(ValueError):
                        await pending.card_coin_pending(primary,order,"0x"+child.name().hex())
                    assert called==c.rpc.await_count
            c.lease=replace(lease,readUntil=lease.readUntil-1)
            with pytest.raises(ValueError): await pending.card_coin_pending(primary,order,order.vault_coin_id)
            c.lease=replace(lease,bankCoinIds=sorted([digest(9),*ids[1:]]))
            with pytest.raises(ValueError): await pending.card_coin_pending(primary,order,order.reserved_coin_ids[0])
            c.lease=lease
    async with peer(c,"10.77.0.12") as primary:
        with pytest.raises(ValueError): await pending.card_coin_pending(primary,order,order.vault_coin_id)
    old = replace(lease,bankCoinIds=None,bankReceiptParentId=None,admissionEnds=start+7200,readUntil=start+86400)
    assert old.check() == old
    with pytest.raises(ValueError): replace(old,readUntil=lease.readUntil).check()
    c.lease=old
    async with peer(c,"10.77.0.10") as primary:
        with pytest.raises(ValueError): await pending.card_coin_pending(primary,order,order.vault_coin_id)


def fake_public_certificate(label,start,end):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,label)])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(datetime.fromtimestamp(start,timezone.utc))
                   .not_valid_after(datetime.fromtimestamp(end,timezone.utc)).sign(key,hashes.SHA256()))
    return dict(sha256=certificate.fingerprint(hashes.SHA256()).hex(),validFrom=start,expiresAt=end,
                der=base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode())


def test_bank_continuity_needs_actual_certificate_validity_and_all_bound_service_grants(tmp_path):
    start = int(time.time())-1
    order = bank_order(start)
    through = order.expires_at+policy.BANK_RECOVERY_SECONDS
    scope = SimpleNamespace(validFrom=start,signerIndices=[0,1])
    path=tmp_path/"continuity.json"
    settings=SimpleNamespace(vault_bank_continuity_file=str(path))
    doc=dict(schema="solslot.vault-bank-continuity.v1",network="testnet11",mode="test",
             accountId=order.account_id,paymentMethodConfiguration=order.bank_payment_configuration,releaseId=order.release_id,
             purchaseId=order.purchase_id,generationId=order.generation_id,batchHash=order.batch_hash,startsAt=start,
             recoverUntil=through,reservedCoinIds=list(order.reserved_coin_ids),signerIndices=[0,1],
             certificates={k:fake_public_certificate(k,start-60,through+60) for k in continuity.TRANSPORT_ROLES},
             serviceGrants={k:dict(startsAt=start,endsAt=through,sourceReceiptSha256=hashlib.sha256(k.encode()).hexdigest())
                            for k in continuity.SERVICE_ROLES})
    def bind(content):
        raw=json.dumps(content).encode()
        path.write_bytes(raw)
        path.chmod(0o600)
        settings.vault_bank_continuity_sha256="0x"+hashlib.sha256(raw).hexdigest()
        return continuity.bank_continuity(settings,scope,order,now=start)
    assert not continuity.bank_continuity(settings,scope,order,now=start)
    assert bind(doc)
    for key in continuity.SERVICE_ROLES:
        short=copy.deepcopy(doc)
        short["serviceGrants"][key]["endsAt"]=through-1
        assert not bind(short)
    for key in ("sender","gateway","node-client"):
        # Existing Testnet approval issued these leaves for one day.
        short=copy.deepcopy(doc)
        short["certificates"][key]=fake_public_certificate(key,start,start+86400)
        assert not bind(short)
        short["certificates"][key]["expiresAt"]=through+60
        assert not bind(short)
    for key in ("purchaseId","releaseId","batchHash","generationId"):
        assert not bind({**doc,key:digest(97)})
    assert bind(doc)
    path.write_text("{}")
    assert not continuity.bank_continuity(settings,scope,order,now=start)
