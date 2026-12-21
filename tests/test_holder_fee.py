"""No real ballots or wallet connections. Standard coin spends with synthetic inputs."""
import json
import os
from hashlib import sha256

import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from pydantic import ValidationError

from solslot_api import holder_fee as fee
from solslot_api.customer_committee import SponsoredResume, Resume
from solslot_api.faucet import Faucet


TEST_END = 1_800_000_000


def ident(i):
    return '0x' + bytes([i]).hex() * 32


@pytest.fixture
def case(monkeypatch):
    monkeypatch.setenv('SOLSLOT_HOLDER_FEE_EXPIRES', str(TEST_END))
    req = dict(kind='CAST_VOTE', proposalId=ident(1), feeCapMojos=0,
               expectedInputs=dict(governance=ident(2), holdings=ident(5)))
    holder = dict(transitionDigest=ident(6),
                  request=dict(sgtCoinId=ident(3), vaultCoinId=ident(4), expiresAt=TEST_END, action='LOCK'))
    doc = dict(request=req, review=dict(request=req, network='mainnet', proposalId=ident(1),
                                       feeCapMojos='0', votingClosesAt=TEST_END + 1),
               createdAt=TEST_END - 3600, expiresAt=TEST_END, holders=[holder])
    payer = Faucet.from_seed_hex(os.urandom(32).hex(), 'mainnet')
    coin = Coin(bytes32(os.urandom(32)), payer.key.puzzle.get_tree_hash(), 2 * fee.FEE)
    ids = [bytes32.from_hexstr(ident(i)) for i in range(2, 6)]
    announcement = sha256(ids[1] + bytes32.from_hexstr(ident(6))).digest()
    rows = [[51, coin.puzzle_hash, fee.FEE], [52, fee.FEE], [61, announcement], [85, TEST_END],
            *[[64, i] for i in ids]]

    def build(conditions, *, unsigned=False):
        solution = Program.to([0, Program.to((1, conditions)), 0])
        spend = make_spend(coin, payer.key.puzzle, solution)
        signature = G2Element() if unsigned else G2Element.from_bytes(
            payer.sign_delegated_spend(coin, Program.to(conditions)))
        payment = SpendBundle([spend], signature)
        packet = dict(purpose=fee.PURPOSE, recordHash=fee.digest(ident(7)), proposal=ident(1),
                      expiresAt=TEST_END, publicKey=bytes(payer.key.wallet_pk).hex(), payment=payment.to_json_dict())
        raw = json.dumps(packet).encode()
        return raw, sha256(raw).hexdigest()
    return doc, rows, build


def test_only_matching_offer_and_explicit_action(case, tmp_path, monkeypatch):
    doc, rows, build = case
    raw, pin = build(rows)
    monkeypatch.delenv('SOLSLOT_HOLDER_FEE_SHA256', raising=False)
    now = TEST_END - 300
    assert fee.current(ident(7), doc, now) is None
    path = tmp_path / fee.GRANT
    path.write_bytes(raw)
    path.chmod(0o400)
    monkeypatch.setenv('SOLSLOT_HOLDER_FEE_SHA256', pin)
    monkeypatch.setenv('CREDENTIALS_DIRECTORY', str(tmp_path))
    assert fee.current(ident(8), doc, now) is None
    assert fee.current(ident(7), doc, TEST_END) is None
    offer = fee.current(ident(7), doc, now)
    assert offer.public() == dict(offerId='0x' + pin, feeMojos=fee.FEE, expiresAt=TEST_END)
    body = dict(action='RESUME_SPONSORED_VOTE', packageId=ident(7), offerId=offer.identity, feeMojos=fee.FEE)
    assert SponsoredResume.model_validate(body).feeMojos == fee.FEE
    with pytest.raises(ValidationError):
        Resume.model_validate(body)
    for change in [dict(feeMojos=n) for n in [False, str(fee.FEE), fee.FEE-1, fee.FEE+1]] + [
        dict(action='RESUME_SIGNED_VOTE'), dict(offerId='bad'), dict(signature='bad'), dict(payment={})]:
        with pytest.raises(ValidationError):
            SponsoredResume.model_validate(body | change)
    path.chmod(0o644)
    assert fee.current(ident(7), doc, now) is None
    path.chmod(0o400)
    for expired in ['', 'x'*10, str(TEST_END-1), str(TEST_END+1)]:
        monkeypatch.setenv('SOLSLOT_HOLDER_FEE_EXPIRES', expired)
        assert fee.current(ident(7), doc, now) is None


def test_invalid_spends_rejected_even_if_pinned(case):
    doc, rows, build = case
    for changed in (rows[:-1], rows[1:], [*rows, rows[0]], rows[:2]+rows[3:],
                    [[51, bytes(32), fee.FEE], *rows[1:]], [rows[0], [52, fee.FEE+1], *rows[2:]],
                    [*rows[:3], [85, TEST_END+1], *rows[4:]]):
        with pytest.raises(ValueError):
            fee.parse_offer(*build(changed), ident(7), doc, TEST_END-1)
    with pytest.raises(ValueError):
        fee.parse_offer(*build(rows, unsigned=True), ident(7), doc, TEST_END-1)
    raw, pin = build(rows)
    with pytest.raises(ValueError):
        fee.parse_offer(raw+b' ', pin, ident(7), doc, TEST_END-1)
