"""Exercise the existing identity flow with explicit Mainnet release bindings."""
from dataclasses import replace
from hashlib import sha256
import json
from types import SimpleNamespace

from chia_rs.sized_bytes import bytes32
from eth_account import Account
from eth_account.messages import encode_typed_data
import pytest

from solslot_api.generation_customer_identity_context import read_current_identity_profile
from solslot_api.generation_customer_identity_fees import load_current_identity_authority
from solslot_api.generation_customer_identity_validators import verified_identity_owner
from solslot_api.generation_storage import connect_generation_sqlite, GenerationStorageError
from solslot_api.validator_settings import ValidatorSettings
from solslot_puzzles.generation_vault import vault_module
from solslot_puzzles.vault_driver import AUTH_TYPE_SECP256K1, eip712_typed_data_for_vault_spend
from tests.test_generation_customer_identity_context import profile
from tests.test_generation_customer_identity_orchestration import authority
from tests.test_validator_app import _settings


def pinned_file(path, data):
    path.write_text(json.dumps(data))
    return '0x' + sha256(path.read_bytes()).hexdigest()


def test_profile_and_fee_authority_follow_confirmed_custody(tmp_path):
    data, testnet = profile()
    mainnet = replace(testnet, network='mainnet', vault_module=vault_module('mainnet').get_tree_hash())
    data.update(network=mainnet.network, vaultModuleHash='0x' + mainnet.vault_module.hex())
    path = tmp_path / 'profile.json'
    digest = pinned_file(path, data)
    pins = read_current_identity_profile(path, digest, network='mainnet').require_native(mainnet)
    assert pins.public()['network'] == 'mainnet'
    with pytest.raises(ValueError):
        read_current_identity_profile(path, digest, network='testnet11')
    with pytest.raises(ValueError):
        pins.require_native(testnet)
    with pytest.raises(ValueError):
        read_current_identity_profile(path, '0x' + '00' * 32, network='mainnet')
    fee_path = tmp_path / 'authority.json'
    allowance = authority(pins).model_dump(by_alias=True)
    allowance['network'] = 'mainnet'
    settings = SimpleNamespace(network='mainnet', generation_customer_identity_authority_path=fee_path,
        generation_customer_identity_authority_hash=pinned_file(fee_path, allowance))
    assert load_current_identity_authority(settings, pins, now=1000).network == 'mainnet'
    with pytest.raises(ValueError):
        load_current_identity_authority(settings, pins, now=2000)
    allowance['identityProfileHash'] = '0x' + '12' * 32
    settings.generation_customer_identity_authority_hash = pinned_file(fee_path, allowance)
    with pytest.raises(ValueError):
        load_current_identity_authority(settings, pins, now=1000)


def test_evm_stamp_verifies_only_in_owners_custody_domain():
    account = Account.create()
    root, coin = bytes32(b'r' * 32), bytes32(b'c' * 32)
    typed = eip712_typed_data_for_vault_spend(b'z', root, coin, network='mainnet')
    assert typed['domain']['chainId'] == 1
    signature = bytes(account.sign_message(encode_typed_data(full_message=typed)).signature)
    claim = SimpleNamespace(network='mainnet', owner_auth_type=AUTH_TYPE_SECP256K1,
        identity_attest_root='0x' + root.hex(), current_vault_coin_id='0x' + coin.hex(),
        owner_key=account.address, owner_authorization='0x' + signature.hex(),
        owner_authorization_hash='0x' + sha256(signature).hexdigest())
    assert len(verified_identity_owner(claim, expected_network='mainnet')) == 33
    claim.network = 'testnet11'
    with pytest.raises(ValueError):
        verified_identity_owner(claim, expected_network='testnet11')


@pytest.mark.parametrize('role', ['validator', 'stamp-fee'])
def test_mainnet_identity_storage_reopens_only_in_same_role(tmp_path, role):
    path = tmp_path / 'state.sqlite3'
    args = dict(generation_id='0x' + '12' * 32, generation_network='mainnet')
    connect_generation_sqlite(path, **args, identity_role=role).close()
    connect_generation_sqlite(path, **args, identity_role=role).close()
    with pytest.raises(GenerationStorageError):
        connect_generation_sqlite(path, **args, governance_consent=True)
    with pytest.raises(GenerationStorageError):
        connect_generation_sqlite(path, **args, governance_ballot=True)
    with pytest.raises(GenerationStorageError):
        connect_generation_sqlite(path, **args, identity_role='validator' if role == 'stamp-fee' else 'stamp-fee')
    with pytest.raises(GenerationStorageError):
        connect_generation_sqlite(path, generation_id=args['generation_id'])


def test_private_validator_requires_mainnet_reader_and_existing_identity_role(tmp_path):
    data = _settings(tmp_path).model_dump()
    digest = '0x' + '12' * 32
    data.update(network='mainnet', generation_customer_identity_enabled=True, evm_chain_id=8453,
        coinset_base_url='https://example.invalid', generation_primary_url='https://node.example.invalid',
        generation_primary_ca_cert_path='/cert/ca', generation_primary_client_cert_path='/cert/client',
        generation_primary_client_key_path='/cert/client-key', generation_preparation_path='/data/preparation',
        generation_preparation_hash=digest, generation_chain_anchor_path='/data/anchor',
        generation_chain_anchor_hash=digest, generation_customer_identity_profile_path='/data/profile',
        generation_customer_identity_profile_hash=digest, deployment_generation_id=digest)
    assert ValidatorSettings.model_validate(data).network == 'mainnet'
    for change in ({'generation_primary_client_key_path': None}, {'generation_sols_batch_enabled': True},
                   {'generation_customer_identity_profile_hash': ''}):
        with pytest.raises(ValueError):
            ValidatorSettings.model_validate({**data, **change})
