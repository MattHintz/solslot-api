"""Check read-only recovery without an access token, real vault or node."""
from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from solslot_api.chia_provider import ChiaProviderError
from solslot_api.generation_customer_routes import _current_owner_session
from solslot_api.mainnet_registration_provider import UNAVAILABLE_BACKOFF

@pytest.mark.asyncio
@pytest.mark.parametrize('genesis', [True,False])
async def test_issuer_connection_loss_is_private_and_recoverable(genesis):
    class Read:
        fail = True
        def genesis_launcher(self, launcher):
            return 'genesis' if genesis else None
        async def observe(self, *args):
            if self.fail:
                raise ChiaProviderError('internal provider detail')
        def current_vault_snapshot(self, launcher):
            if not genesis:
                raise ValueError('CURRENT_CUSTOMER_CUSTODY_OBSERVATION_UNAVAILABLE')
            return dict(authType='chia_bls',owner='same')
        async def login_snapshot(self, launcher):
            await self.observe()
            return dict(authType='chia_bls',owner='same')
    runtime = Read()
    runtime.genesis_vaults = runtime
    owner = SimpleNamespace(auth_type='chia_bls',owner_key='same',expires_at=123456)
    async def lookup():
        return await _current_owner_session(runtime,'target',owner,SimpleNamespace(network='mainnet'))
    with pytest.raises(HTTPException) as info:
        await lookup()
    error = info.value
    assert error.status_code==503
    assert error.detail['code']=='CURRENT_CUSTOMER_AUTHORITY_UNAVAILABLE'
    assert 'internal provider' not in str(error.detail)
    assert error.headers=={'Cache-Control':'private, no-store','Retry-After':str(UNAVAILABLE_BACKOFF)}
    runtime.fail=False
    assert (await lookup())['sessionExpiresAt']==owner.expires_at
    owner.owner_key='different'
    with pytest.raises(HTTPException) as changed:
        await lookup()
    assert changed.value.status_code==409
