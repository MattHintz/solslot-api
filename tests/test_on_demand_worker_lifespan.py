from pathlib import Path
import inspect,pytest
from types import SimpleNamespace as NS
from solslot_api.config import Settings
from solslot_api.vault_card_field import on_demand_binding as b, on_demand_worker_lifespan as owner
from tests.test_on_demand_facade import specimen

def test_parser_uses_only_enrolled_worker_files_without_changing_ordinary_generation(monkeypatch):
 ref=specimen()
 cfg=dict(alpha_writes_enabled=False,minting_enabled=False,network='testnet11',stripe_mode='test',deployment_generation_id=ref['scope']['generationId'],vault_card_delivery_enabled=True,
   vault_card_release_sha256=ref['releaseId'],vault_card_release_file=str(b.SCOPE_FILE),
   payment_purchase_db_path=str(owner.JOURNALS/'purchases.sqlite3'),stripe_delivery_db_path=str(owner.JOURNALS/'delivery.sqlite3'))
 monkeypatch.setenv('SOLSLOT_ONE_NATIVE_CARD','1');monkeypatch.setattr(b,'load_binding',lambda:ref)
 good=Settings(_env_file=None,**cfg)
 assert (good.payment_purchase_db_path, good.stripe_delivery_db_path)==(cfg['payment_purchase_db_path'],cfg['stripe_delivery_db_path'])
 for wrong in ({'payment_purchase_db_path':'/var/lib/other.sqlite'},{'vault_card_fee_seed_file':'/tmp/wrong'},{'vault_card_release_sha256':'0x'+'31'*32}):
  with pytest.raises(ValueError):Settings(_env_file=None,**(cfg|wrong))
 monkeypatch.delenv('SOLSLOT_ONE_NATIVE_CARD');bank=Settings(_env_file=None,**cfg)
 assert '/generations/' in bank.payment_purchase_db_path and '/generations/' in bank.stripe_delivery_db_path

def test_private_entry_refuses_shared_tls_wallet_or_different_sender_before_start(monkeypatch):
 ref=specimen();monkeypatch.setenv('SOLSLOT_ONE_NATIVE_CARD','1');monkeypatch.setattr(owner,'owner',lambda:123);monkeypatch.setattr(b,'load_binding',lambda:ref)
 base=dict(runtime_environment='staging',network='testnet11',stripe_mode='test',vault_card_release_sha256=ref['releaseId'],
  vault_card_release_file=str(b.SCOPE_FILE),vault_card_checkout_enabled=True,vault_card_delivery_enabled=True,
  generation_customer_enabled=True,stripe_settlement_enabled=False,generation_customer_public_origin='https://solslot.com',
  vault_card_return_origin='https://solslot.com',payment_kos_executor_url='http://127.0.0.1:8794')
 for k in ('chia_primary_client_key_path','zkpassport_validator_mtls_key_path','vault_card_fee_seed_file','admin_token'):
  with pytest.raises(ValueError):owner.validate(NS(**(base|{k:'/wrong'})),ref)
 with pytest.raises(ValueError):owner.validate(NS(**(base|{'payment_kos_executor_url':'http://127.0.0.1:8793'})),ref)
