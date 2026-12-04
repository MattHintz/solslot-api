from dataclasses import replace
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock
import pytest
from chia_rs import Coin
from solslot_api import vault_card_reservations as reservations
from solslot_api.vault_card_store import VaultCardStore
from solslot_api.vault_card_field import inventory_sender as wire,authorization
from tests import test_vault_stripe_protection as protection

@pytest.mark.asyncio
async def test_original_signed_reservation_and_each_exact_timeout_replays(tmp_path,monkeypatch):
    """Use the original native fee and timeout journals. No field key or real node is involved."""
    orig=reservations.submit_reservation;before=VaultCardStore.by_release;observed={};calls=[]
    async def install(app,order,purchases,saved):
        w=app.state.stripe_delivery_worker;source=w.provider
        coins=[Coin.from_json_dict(r['coin']) for r in await source.get_coin_records_by_puzzle_hash(w.faucet.address_hex,include_spent=False)]
        byrole=dict(zip(authorization.ROLES,sorted(coins,key=lambda c:int(c.amount)),strict=True))
        monkeypatch.setattr(authorization,'funding_coins',lambda:byrole)
        # This original fixture predates v3. Substitute only its two operator clocks for the adapter.
        instant=order.expires_at-3000
        b=dict(releaseId=order.release_id,purchaseId=order.purchase_id,batchHash=order.batch_hash,
            originalCoinIds=list(order.original_coin_ids),reservedCoinIds=list(order.reserved_coin_ids),
            vaultCoinId=order.vault_coin_id,ownerPublicKey=order.owner_key,recoveryExpiresAt=order.expires_at+7200,
            scope=dict(validFrom=instant-20,maximumFeePerStageMojos=order.maximum_fee_per_stage_mojos))
        async def hand(raw,*,required_coin_id,required_spend_bundle_id,**kwargs):
            role=next(r for r,c in byrole.items() if '0x'+c.name().hex()==required_coin_id)
            now=instant if role=='reservation' else order.expires_at+4
            args=(w,b,role,raw,required_coin_id,required_spend_bundle_id)
            with monkeypatch.context() as isolated:
                isolated.setattr(VaultCardStore,'by_release',lambda db,r:replace(before(db,r),buyer_window_ends_at=instant+700,payment_expires_at=instant+2700))
                req,prepared=wire.retained_request(*args,clock=lambda:now)
                assert wire.retained_request(*args,clock=lambda:now)==(req,prepared)
                with pytest.raises(ValueError):wire.retained_request(*args[:-1],'0x'+'01'*32,clock=lambda:now)
                if role!='reservation':
                    with pytest.raises(ValueError):wire.retained_request(*args,clock=lambda:order.expires_at-1)
            calls.append((role,req));return dict(provider='simulator',observed_at='fixture',ambiguous_push=False)
        source.push_tx_confirmed_in_primary_mempool.side_effect=hand
        return await orig(app,order,purchases,saved)
    monkeypatch.setattr(reservations,'submit_reservation',install)
    await protection.test_expired_two_deed_chain_recovery_and_restart(tmp_path,monkeypatch,True)
    assert {r for r,_ in calls}=={'reservation','return_0','return_1'}
    first={r:q for r,q in calls};assert len({q.purchase_id for q in first.values()})==3 and len({q.claim_hash for q in first.values()})==3
