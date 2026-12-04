"""Small offline checks for immutable wallet exports. The nodes are covered by native integration tests."""
import json
import os
from hashlib import sha256

import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_api.holder_cash_journal import CashJournal, hx
from solslot_api.holder_reserve_collect import CollectJournal
from solslot_api.holder_evm_checkout import Grant, trusted_grants
from types import SimpleNamespace

def identity(i):
    return bytes32(bytes([i]) * 32)

def ordinary_bundle():
    puzzle=Program.to(1)
    parent=Coin(identity(1),puzzle.get_tree_hash(),uint64(17))
    spend=make_spend(parent,puzzle,Program.to([[51,identity(2),uint64(17)]]))
    bundle=SpendBundle([spend],G2Element())
    return bundle,bundle.additions()[0]

def test_fixed_payout_is_portable_only_for_original_vault_deed_and_operation(tmp_path):
    p=tmp_path/'vault.sqlite';journal=CollectJournal(p)
    b,coin=ordinary_bundle();scope=tuple(hx(identity(i)) for i in (2,3,4))
    saved=journal.save(scope,b,{'protectedCoinId':hx(coin.name())})
    out=CollectJournal(p).portable_collection(scope,saved['id'])
    assert SpendBundle.from_json_dict(out['spendBundle'])==b
    assert 'matchedOffer' not in out and 'originalFundingOffer' not in out
    # No retroactive Offer is manufactured for a pre-existing raw-only record on an idempotent retry.
    assert journal.save(scope,b,{'protectedCoinId':hx(coin.name())},{'not-a-real-offer':True})==saved
    assert journal.portable_collection(scope,saved['id'])==out
    # An unreadable optional file does not take the independently validated raw receipt offline.
    with journal.db() as c:
        c.execute("INSERT INTO funded_reserve_offers VALUES(?,?,?,?,?,?,?,?)",(*scope,saved["id"],b"old binary data","x","offer","y"))
    assert CollectJournal(p).portable_collection(scope,saved['id'])==out
    assert out['spendBundleId']==hx(b.name())==out['operationId']
    assert (out['vaultLauncherId'],out['generationId'],out['deedLauncherId'])==scope
    for i in range(3):
        with pytest.raises(LookupError):
            journal.portable_collection((*scope[:i],hx(identity(42)),*scope[i+1:]),saved['id'])
    with pytest.raises(LookupError):
        journal.portable_collection(scope,hx(identity(42)))
    with journal.db() as c:
        c.execute("UPDATE funded_reserve_receipt SET terms=?", (json.dumps({'protectedCoinId':hx(identity(42))}),))
    with pytest.raises(ValueError,match='does not match'):
        journal.portable_collection(scope,saved['id'])
    assert (p.stat().st_mode&0o077)==0

def test_customer_cash_execution_cannot_be_replaced_after_wallet_disconnect(tmp_path):
    p=tmp_path/'cash.sqlite';j=CashJournal(p)
    b,c=ordinary_bundle();v,g=map(hx,(identity(4),identity(5)))
    terms=j.quote({'vaultLauncherId':v, 'generationId':g,'expiresAt':100_000},now=1)
    signed=b'synthetic-original-bytes-for-a-private-journal-test'
    r=j.prepare(terms,signed,b,c)
    again=CashJournal(p).prepare(terms,signed,b,c)
    assert r['id']==again['id'] and r['state']=='prepared'
    with pytest.raises(ValueError,match='different signed offer'):
        j.prepare(terms,b'other',b,c)
    assert j.portable(v,g,r['id'])['originalOfferSha256']==sha256(signed).hexdigest()
    with pytest.raises(LookupError):j.portable(hx(identity(42)),g,r['id'])

def test_customer_journal_fails_closed_if_existing_record_is_world_readable(tmp_path):
    p=tmp_path/'open.sqlite';p.touch();os.chmod(p,0o644)
    with pytest.raises(ValueError,match='private'):
        CashJournal(p)

def config(file='',checksum=''):
    return SimpleNamespace(holder_evm_orders_file=file,holder_evm_orders_sha256=checksum)

def test_business_payer_release_has_to_match_reviewed_bytes(tmp_path):
    p=tmp_path/'reviewed.json';p.write_text('[]')
    digest=sha256(p.read_bytes()).hexdigest()
    assert trusted_grants(config())==[]
    assert trusted_grants(config(str(p),digest))==[]
    for invalid in (config(str(p),'x'),config('',digest),config(str(p),'0'*64)):
        with pytest.raises((ValueError,OSError)):trusted_grants(invalid)
    p.write_text(' [{}] ')
    with pytest.raises(ValueError,match='Unrecognized'):trusted_grants(config(str(p),digest))
    with pytest.raises(ValueError):trusted_grants(config(str(p),sha256(p.read_bytes()).hexdigest()))

def good_grant():
    x=lambda i:'0x'+('%02x'%i)*32
    a=lambda i:'0x'+('%02x'%i)*20
    return dict(network='testnet11',generationId=x(1),editionId=x(2),vaultLauncherId=x(3),
                payer=a(1),escrow=a(2),escrowCodeHash=x(4),token=a(3),tokenCodeHash=x(5),
                merchant=a(4),gateway=a(5),sourceSelector='123',hubSelector='456',chainId=84532,
                symbol='USDC',localPaymentId=x(6),maxBridgeWei='0',artifacts={},signedHold='aa'*8,heldCoins=[x(7),x(8)])

@pytest.mark.parametrize('change', [
    {'network':'mainnet'}, {'chainId':1}, {'chainId':8453}, {'maxBridgeWei':'-1'},
    {'merchant':'0x'+'00'*20}, {'gateway':'0x'+'02'*20}, {'heldCoins':['0x'+'01'*32]*2},
    {'hubSelector':str(2**64)}, {'symbols':['USDC','CUSTOM']},
])
def test_review_rejects_mainnet_and_misbound_rail_identifiers(change):
    assert Grant.model_validate(good_grant()).chainId==84532
    with pytest.raises(ValueError):Grant.model_validate({**good_grant(), **change})
