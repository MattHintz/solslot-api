"""Cross-profile admission and custody boundaries using synthetic data."""
from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace as NS

import pytest
from chia_rs.sized_bytes import bytes32
from fastapi import HTTPException

from solslot_api import credential_auth as auth
from solslot_api.config import Settings
from solslot_api.credential_ledger import CredentialLedger
from solslot_api.generation_customer_launch import CustomerLaunchBindings
from solslot_api.generation_customer_vault import resolve_native_identity_vault
from solslot_api.generation_storage import _payment_role
from solslot_puzzles.generation_vault import vault_module

GENERATION = '0x' + '11' * 32
VAULT = '0x' + '22' * 32


@pytest.mark.parametrize('other', [
    'mainnet_confirmed_admin_only', 'mainnet_customer_identity_only',
    'mainnet_customer_registration_only', 'mainnet_committee_only',
    'mainnet_founder_enrollment_only',
])
def test_card_process_cannot_inherit_another_launch_profile(other):
    with pytest.raises(ValueError, match='separate processes'):
        Settings(_env_file=None, network='mainnet', mainnet_card_reconciliation_only=True,
                 **{other: True})


def test_buyer_session_ledger_cannot_be_opened_as_private_identity_storage(tmp_path):
    path = tmp_path / 'buyer-session.sqlite3'
    opts = dict(network='mainnet', generation_id=GENERATION)
    with pytest.raises(ValueError):
        CredentialLedger(path, mainnet_buyer_sessions=True, **opts)
    assert not path.exists()
    admission = NS(settings=NS(deployment_generation_id=GENERATION), request_context=nullcontext)
    token = _payment_role.set(({str(path): 'buyer-session'}, admission))
    try:
        with pytest.raises(ValueError):
            CredentialLedger(path, allow_mainnet=True, mainnet_buyer_sessions=True, **opts)
        with pytest.raises(ValueError):
            CredentialLedger(path, allow_mainnet=True, **opts)
        assert not path.exists()
        CredentialLedger(path, mainnet_buyer_sessions=True, **opts).close()
    finally:
        _payment_role.reset(token)
    with pytest.raises(ValueError):
        CredentialLedger(path, allow_mainnet=True, **opts)


def test_buyer_cookie_requires_a_selected_vault_and_customer_discovery_checks_ownership(monkeypatch):
    settings = NS(network='mainnet', deployment_generation_id=GENERATION, mainnet_card_reconciliation_only=True)
    request = NS(cookies={auth.MAINNET_BUYER_COOKIE: 'buyer', auth.VAULT_SESSION_COOKIE: 'customer'}, headers={})
    owner = bytes([9]) * 48
    record = NS(owner_pubkey=owner, auth_type=auth.AUTH_TYPE_BLS, owner_evm_address=None)
    seen = []
    claims = dict(vaultLauncherId=VAULT, generationId=GENERATION, network='mainnet', protocolVersion='solslot-v2',
                  authType='chia_bls', sub='0x' + owner.hex(), jti='sample', scope='vault', exp=1234)

    def decoded(token, *args, **kwargs):
        seen.append(token)
        return dict(claims)

    monkeypatch.setattr(auth, '_vault_session_secret', lambda _: None)
    monkeypatch.setattr(auth.pyjwt, 'decode', decoded)
    monkeypatch.setattr(auth, 'require_vault_record', lambda vault: record if vault == VAULT else pytest.fail())
    assert auth.read_vault_session_claims(settings, request, VAULT) == claims
    with pytest.raises(HTTPException):
        auth.read_vault_session_claims(settings, request, None)
    assert seen == ['buyer']
    settings.mainnet_card_reconciliation_only = False
    assert auth.verify_vault_session(settings, request, None).vault_launcher_id == VAULT
    assert seen == ['buyer', 'customer']
    claims['scope'] = 'relay_recovery'
    with pytest.raises(HTTPException):
        auth.verify_vault_session(settings, request, None)
    claims.update(scope='vault', sub='unexpected')
    with pytest.raises(HTTPException):
        auth.verify_vault_session(settings, request, None)


def test_current_customer_challenge_uses_session_ledger_while_fresh_identity_is_closed(monkeypatch):
    settings = NS(network='mainnet', generation_customer_enabled=True, deployment_generation_id=GENERATION,
                  generation_customer_identity_enabled=False, alpha_writes_enabled=False)
    ledger = object()
    monkeypatch.setattr(auth, 'get_current_customer_session_ledger', lambda _: ledger)
    monkeypatch.setattr(auth, 'get_credential_ledger', lambda _: pytest.fail('unexpected identity write'))
    monkeypatch.setattr(auth, 'require_vault_record', lambda _: object())
    monkeypatch.setattr(auth, '_issue_bound_challenge', lambda *args: args[-1])
    monkeypatch.setattr(auth, '_verify_bound_challenge', lambda *args: args[-1])
    scope = dict(vault_launcher_id=VAULT, current_customer_session=True)
    request = auth.OwnerChallengeRequest(action='session_login', payload={})
    assert auth.issue_owner_challenge(settings, request=request, **scope) is ledger
    assert auth.verify_owner_auth(settings, action='session_login', payload={}, owner_auth=object(), **scope) is ledger


@pytest.mark.asyncio
async def test_mainnet_custody_requires_the_signed_network_and_a_synced_primary():
    from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE
    values = [bytes32(bytes([v]) * 32) for v in range(1, 5)]
    bindings = CustomerLaunchBindings(*values, vault_module('mainnet').get_tree_hash(), network='mainnet')
    assert bindings.validate() == bindings.validate('mainnet')
    with pytest.raises(ValueError):
        bindings.validate('testnet11')
    with pytest.raises(ValueError):
        replace(bindings, network='testnet11').validate()

    class OfflinePrimary:
        async def get_network_info_primary(self):
            return dict(network_name='mainnet', network_prefix='xch', genesis_challenge=MAINNET_GENESIS_CHALLENGE.hex())

        async def get_blockchain_state_primary(self):
            return {'blockchain_state': {'sync': {'synced': False, 'sync_mode': False}}}

    with pytest.raises(ValueError, match='not synced'):
        await resolve_native_identity_vault(bindings=bindings, launcher=values[0], provider=OfflinePrimary())
