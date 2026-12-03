"""Full FastAPI -> exact native Chia Offer -> real SpendSim -> receipt.
Only the registered synthetic identities, generation/issuer registry and RPC transport
are fixtures. ID ancestry, current holder, fee coin, signature and resulting
Chia coin records are all read and checked by the application.
"""

from types import SimpleNamespace as NS
from pathlib import Path
import json
from fastapi import FastAPI, Request, HTTPException
from httpx import ASGITransport, AsyncClient
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint32, uint64
from chia.types.coin_spend import CoinSpend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    calculate_synthetic_secret_key,
    DEFAULT_HIDDEN_PUZZLE_HASH,
)
from chia.wallet.trading.offer import Offer
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from solslot_puzzles import load_puzzle
from solslot_puzzles.holder_resale import MODULE, vault_fields
from solslot_puzzles.generation_mint import GenerationMint
from solslot_api.secondary_chain import SecondaryChain, SaleBindings, h
from solslot_api.secondary_journal import Market
from solslot_api.secondary_routes import router, _owner_context, get_settings
from solslot_puzzles.testing.holder_resale_fixture import (
    verified_sale_fixture,
    signed,
    b32,
)
import pytest


def cr(r):
    return (
        None if r is None else dict(r.to_json_dict(), spent=bool(r.spent_block_index))
    )


class SimRPC:
    def __init__(self, sim, c):
        self.sim, self.c = sim, c
        self.seen = set()
        self.unavailable = False

    async def get_network_info_primary(self):
        return {"network_name": "testnet11"}

    async def get_blockchain_state_primary(self):
        rec = await self.c.get_block_record_by_height(self.sim.block_height)
        return {
            "success": True,
            "blockchain_state": {
                "peak": {
                    "height": int(self.sim.block_height),
                    "header_hash": h(rec.header_hash),
                },
                "sync": {"synced": True, "sync_mode": False},
            },
        }

    async def get_fee_estimate(
        self, *, target_times, cost=None, spend_bundle=None, require_primary=False
    ):
        assert (
            require_primary
            and target_times == [300]
            and (cost is None) != (spend_bundle is None)
        )
        return {
            "success": True,
            "full_node_synced": True,
            "peak_height": int(self.sim.block_height),
            "mempool_size": int(self.sim.mempool_manager.mempool.total_mempool_cost()),
            "mempool_max_size": int(
                self.sim.mempool_manager.mempool.mempool_info.max_size_in_cost
            ),
            "last_peak_timestamp": int(self.sim.timestamp),
            "node_time_utc": int(self.sim.timestamp),
            "target_times": [300],
            "estimates": [0],
        }

    async def observe_exact_protocol_bundle(self, raw):
        tx = WalletSpendBundle.from_json_dict(raw)
        if tx.name() in self.seen:
            return {"status": "MEMPOOL"}
        return None

    async def push_tx_confirmed_in_primary_mempool(
        self, raw, *, required_coin_id, required_spend_bundle_id, **kwargs
    ):
        if self.unavailable:
            raise RuntimeError("node not available")
        tx = WalletSpendBundle.from_json_dict(raw)
        assert h(tx.name()) == required_spend_bundle_id and any(
            h(c.name()) == required_coin_id for c in tx.removals()
        )
        assert await self.c.push_tx(tx) == (Status.SUCCESS, None)
        self.seen.add(tx.name())
        return {"status": "MEMPOOL"}

    async def get_coin_record_by_name_primary(self, i):
        return cr(await self.c.get_coin_record_by_name(bytes32.from_hexstr(i)))

    async def get_coin_records_by_parent_ids_primary(self, ids, include_spent=False):
        return [
            cr(x)
            for x in await self.c.get_coin_records_by_parent_ids(
                [bytes32.from_hexstr(i) for i in ids], include_spent_coins=include_spent
            )
        ]

    async def get_puzzle_and_solution_primary(self, i, height):
        val = await self.c.get_puzzle_and_solution(
            bytes32.from_hexstr(i), uint32(height)
        )
        return val.to_json_dict() if val else None

    async def get_coin_records_by_puzzle_hash_primary(self, p, include_spent=False):
        return [
            cr(x)
            for x in await self.c.get_coin_records_by_puzzle_hash(
                bytes32.from_hexstr(p), include_spent_coins=include_spent
            )
        ]


class SimMarketChain(SecondaryChain):
    def __init__(self, sim, client, seller, deed, journals=()):
        # A synthetic registry/budget, built for this newly proposed generation.
        mint = object.__new__(GenerationMint)
        object.__setattr__(mint, "launcher_id", deed.mint_launcher_id)
        item = NS(coin=deed.coin, terms=NS(deed_launcher_id=deed.launcher_id))
        hist = NS(
            state=mint,
            transitions=[NS(edition="test", before=NS(inventories=lambda _: [item]))],
        )
        super().__init__(
            NS(
                provider=SimRPC(sim, client),
                index=NS(evidence=NS(economic_components={"mint": hist})),
            ), journals
        )
        self.b = SaleBindings(
            b32(1),
            b32(2),
            b32(15),
            bytes32(vault_fields(seller)[5].as_atom()),
            load_puzzle(MODULE).get_tree_hash(),
        )
        self.s = sim
        self.c = client
        self.sent = self.runtime.provider.seen

    def clock(self):
        return int(self.s.timestamp)

    def bindings(self):
        return self.b.validate()


def as_spends(data):
    ss = []
    for orig in data["wallet_request"]["coin_spends"]:
        j = dict(orig)
        j["coin"] = dict(orig["coin"])
        assert isinstance(j["coin"]["amount"], str)
        j["coin"]["amount"] = int(j["coin"]["amount"])
        ss.append(CoinSpend.from_json_dict(j))
    return ss


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel,expired_take", [(False,False),(True,False),(False,True),(False,"full")])
async def test_http_wallet_return_to_chia_confirmation(tmp_path, cancel, expired_take, monkeypatch):
    async with verified_sale_fixture(synthetic_funding=cancel) as (
        sim,
        c,
        (seller, buyer),
        deed,
        keys,
        coin,
    ):
        from tests.test_verified_peer_purchase_evidence import make_journals, purchase, clear_synthetic_row
        active,recovery=make_journals(tmp_path,h(b32(1)))
        chain = SimMarketChain(sim, c, seller, deed,(active,recovery))
        # SpendSim controls chain time; only its local synthetic node clock is patched.
        monkeypatch.setattr("solslot_api.protocol_admission.time", NS(time=chain.clock))
        a = FastAPI()
        a.include_router(router)
        from secrets import token_urlsafe
        from solslot_api import credential_auth
        from solslot_api.secondary_routes import configure_market
        cfg=NS(vault_session_jwt_secret=token_urlsafe(32),vault_session_ttl_seconds=600,
             generation_customer_public_origin="https://solslot.com",network='testnet11',
             deployment_generation_id=h(b32(1)),alpha_writes_enabled=True,secondary_resale_enabled=True,
             launch_control_enabled=False,admin_db_path=str(tmp_path/'admin.db'))
        cfg.payment_purchase_db_path=str(active)
        cfg.verified_holder_gift_purchase_journals=[str(active),str(recovery)]
        reg = {h(v.launcher_id): NS(launcher_id=v.launcher_id,auth_type=1,owner_pubkey=bytes(keys[i].get_g1()),owner_evm_address=None)
               for i,v in enumerate((seller,buyer))}
        monkeypatch.setattr(credential_auth,'require_vault_record',lambda launcher:reg[launcher])
        tokens = {str(i):credential_auth.issue_vault_session(cfg,credential_auth.VerifiedOwner(owner_key=h(bytes(keys[i].get_g1())),
                 auth_type='chia_bls',vault_record=reg[h(v.launcher_id)]),scope='vault')[0] for i,v in enumerate((seller,buyer))}
        a.dependency_overrides[get_settings] = lambda:cfg
        cfg.secondary_resale_enabled=False
        assert configure_market(cfg,chain.runtime) is None
        cfg.secondary_resale_enabled=True
        from solslot_api.secondary_chain import SecondaryChain
        assert isinstance(configure_market(cfg,chain.runtime).chain,SecondaryChain)
        cfg.secondary_resale_enabled=False
        assert isinstance(configure_market(cfg,chain.runtime),Market)
        cfg.secondary_resale_enabled=True
        s, b = [
            f"/customer/vaults/{h(v.launcher_id)}/secondary/listings"
            for v in [seller, buyer]
        ]
        D = dict(
            deed_id=h(deed.launcher_id),
            asset="TXCH",
            price_mojos="75000",
            expires_at=chain.clock() + 3600,
        )
        async with AsyncClient(
            transport=ASGITransport(app=a),
            base_url="https://solslot.com",
            headers={"Origin": "https://solslot.com"},
        ) as api:

            async def post(url, data, session="0", code=200):
                res = await api.post(
                    url, headers={"Cookie": credential_auth.VAULT_SESSION_COOKIE+"="+tokens.get(session,"")}, json=data
                )
                assert res.status_code == code, res.text
                return res.json()

            async def get(url, session=None, code=200):
                res = await api.get(
                    url, headers={"Cookie": credential_auth.VAULT_SESSION_COOKIE+"="+tokens.get(session,"")} if session else {}
                )
                assert res.status_code == code, res.text
                return res.json()

            assert not any((await get("/secondary/listings"))["capabilities"].values())
            await post(s, D, session="none",code=401)
            await post(s, D, code=503)
            path = tmp_path / "sales.sqlite"
            a.state.secondary_market = Market(path, chain)
            cfg.secondary_resale_enabled=False
            assert not any((await get("/secondary/listings"))["capabilities"].values())
            await post(s,D,code=503)
            cfg.secondary_resale_enabled=True
            book = await get("/secondary/listings")
            assert all(book["capabilities"].values()) and not book["listings"]
            await post(s, {**D, "buyer_vault": h(buyer.launcher_id)}, code=422)
            await post(s, D, "1", 403)
            await post(s, {**D, "payout_puzzle_hash": h(b32(90))}, code=409)
            purchase(recovery, D["deed_id"], state="refunded")
            blocked=await post(s,D,code=409)
            assert blocked["detail"]["code"]=="deed_in_fiat_recovery" and D["deed_id"] not in str(blocked["detail"])
            clear_synthetic_row(recovery)
            listing = await post(s, D)
            lid = listing["listing_id"]
            assert listing["status"] == "DRAFT"
            assert (await post(s, D))["listing_id"] == lid
            await get("/secondary/listings/" + lid, code=404)
            l = s + "/" + lid
            r = b + "/" + lid
            rev = await post(l + "/review", {"action": "publish"})
            maker = signed(as_spends(rev), [keys[0]])
            assert not chain.sent
            body = {
                "review_id": rev["review_id"],
                "wallet_reply": {
                    "aggregate_signature": h(bytes(maker.aggregated_signature))
                },
            }
            purchase(active,D["deed_id"],state="delivered",method="card")
            assert (await post(l+"/review",{"action":"publish"},code=409))["detail"]["code"]=="deed_in_fiat_recovery"
            assert (await post(l+"/publish",body,code=409))["detail"]["code"]=="deed_in_fiat_recovery"
            clear_synthetic_row(active)
            assert (await post(l + "/publish", body))["status"] == "OPEN"
            assert (await get("/secondary/listings"))["listings"][0][
                "listing_id"
            ] == lid
            await post(l + "/review", {"action": "take"}, code=403)
            await post(r + "/review", {"action": "cancel"}, "1", 403)
            purchase(recovery,D["deed_id"])
            assert (await get("/secondary/listings"))["listings"]==[]
            assert (await get("/secondary/listings/"+lid,code=409))["detail"]["code"]=="deed_in_fiat_recovery"
            saved=await get(l,"0")
            assert saved["status"]=="OPEN" and saved["saleRestriction"]=="deed_in_fiat_recovery" and saved["canCancelOpen"]
            assert (await get(l+"/export","0",409))["detail"]["code"]=="deed_in_fiat_recovery"
            assert (await post(r+"/review",{"action":"take"},"1",409))["detail"]["code"]=="deed_in_fiat_recovery"
            # Deliberately unavailable independent worker database; no empty replacement.
            withheld = tmp_path/"recovery-offline.db"
            recovery.rename(withheld)
            down=await get("/secondary/listings")
            assert down["listings"]==[] and down["availability"]=="purchase_records_unavailable"
            assert down["capabilities"]==dict(list=False,publish=False,take=False,cancel=True)
            assert (await get("/secondary/listings/"+lid,code=503))["detail"]["code"]=="purchase_records_unavailable"
            assert (await get(l+"/export","0",503))["detail"]["code"]=="purchase_records_unavailable"
            assert (await get(l,"0"))["saleRestriction"]=="purchase_records_unavailable"
            assert (await get(s,"0"))["listings"][0]["listing_id"]==lid
            if cancel:
                # Existing owner can revoke the specific signed offer even when new sales close.
                cfg.secondary_resale_enabled=False
                rev = await post(l + "/review", {"action": "cancel", "fee_mojos": "11"})
                assert rev["summary"]["fee_mojos"] == "11"
                sig = signed(as_spends(rev), [keys[0]]).aggregated_signature
                end = l + "/cancel"
                holder = "0"
                receipt_status = "CANCELLED"
                final_state = "CANCEL_SUBMITTED"
                final = {
                    "review_id": rev["review_id"],
                    "wallet_reply": {"aggregate_signature": h(bytes(sig))},
                }
            else:
                withheld.rename(recovery)
                clear_synthetic_row(recovery)
                rev = await post(
                    r + "/review", {"action": "take", "fee_mojos": "37"}, "1"
                )
                summary = rev["summary"]
                assert (
                    summary["asset"] == "TXCH"
                    and summary["price_mojos"] == "75000"
                    and summary["fee_mojos"] == "37"
                )
                assert summary["buyer_vault"] == h(buyer.launcher_id) and summary[
                    "seller_vault"
                ] == h(seller.launcher_id)
                ss = as_spends(rev)
                bk = [
                    keys[1],
                    calculate_synthetic_secret_key(keys[1], DEFAULT_HIDDEN_PUZZLE_HASH),
                ]
                sig = signed(ss, bk).aggregated_signature
                orig = Offer({}, WalletSpendBundle(ss, sig), {})
                end = r + "/take"
                holder = "1"
                receipt_status = "CONFIRMED"
                final_state = "SUBMITTED"
                final = {
                    "review_id": rev["review_id"],
                    "wallet_reply": {
                        "aggregate_signature": h(bytes(sig)),
                        "offer": orig.to_bech32(),
                    },
                }
                await post(
                    end,
                    {**final, "wallet_reply": {**final["wallet_reply"], "offer": "00"}},
                    holder,
                    409,
                )
                await post(
                    end,
                    {
                        **final,
                        "wallet_reply": {
                            **final["wallet_reply"],
                            "offer": orig.to_bech32()[:-2] + "00",
                        },
                    },
                    holder,
                    409,
                )
                await post(
                    end,
                    {
                        **final,
                        "wallet_reply": {
                            **final["wallet_reply"],
                            "aggregate_signature": h(bytes(maker.aggregated_signature)),
                        },
                    },
                    holder,
                    409,
                )
                final["wallet_reply"].pop("aggregate_signature",None)
                purchase(recovery,D["deed_id"],state="settled")
                assert (await post(end,final,holder,409))["detail"]["code"]=="deed_in_fiat_recovery"
                clear_synthetic_row(recovery)
                reg[h(buyer.launcher_id)].owner_pubkey=bytes(keys[0].get_g1())
                await post(end, final, holder, 403)
                reg[h(buyer.launcher_id)].owner_pubkey=bytes(keys[1].get_g1())
                assert (await get("/secondary/listings/" + lid))["status"] == "OPEN"
            chain.runtime.provider.unavailable = True
            await post(end, final, holder, 503)
            cached = await get((l if cancel else r), holder)
            assert (
                cached["status"]
                == ("CANCEL_PENDING" if cancel else "SUBMISSION_PENDING")
                and not chain.sent
            )
            chain.runtime.provider.unavailable = False
            a.state.secondary_market = Market(path, chain)
            await post((r if cancel else l) + "/resume", {}, "1" if cancel else "0", 403)
            if not cancel:
                # The buyer already signed. A new bank record arrives before node send.
                node=chain.runtime.provider
                original_estimate=node.get_fee_estimate
                async def add_purchase_before_node_send(**kw):
                    result=await original_estimate(**kw)
                    purchase(recovery,D["deed_id"],state="returned")
                    return result
                monkeypatch.setattr(node,"get_fee_estimate",add_purchase_before_node_send)
                dbound=await post(r+"/resume", {}, holder,409)
                assert dbound["detail"]["code"]=="deed_in_fiat_recovery" and not chain.sent
                assert (await get(r+"/export",holder,409))["detail"]["code"]=="deed_in_fiat_recovery"
                assert (await get(r,holder))["status"]=="SUBMISSION_PENDING"
                monkeypatch.setattr(node,"get_fee_estimate",original_estimate)
                clear_synthetic_row(recovery)
                cfg.secondary_resale_enabled=False
                await post(r+"/resume",{},holder,503)
                assert not chain.sent
                cfg.secondary_resale_enabled=True
            if expired_take:
                # This branch exercises an unconfirmed fully signed purchase. While it is
                # executable, the original buyer receipt survives and no competing cancel is offered.
                market=a.state.secondary_market
                saved=market.row(lid)
                original=WalletSpendBundle.from_bytes(saved["bundle"])
                assert "canCancelExpiredTake" not in (await get(l,"0"))
                await post(l+"/review",{"action":"cancel"},"0",409)
                sim.pass_time(uint64(125))
                await sim.farm_block()
                # Trusted consensus time must advance; a missing real input or apparent
                # mempool entry makes the old outcome uncertain.
                node=chain.runtime.provider
                from solslot_api.paid_sale_expiry import expired_unspent
                deadline=rev["expires_at"]
                assert await expired_unspent(node,original,deadline+1) is None
                got=await market.expired_purchase(saved)
                assert got and got["checked_height"]==sim.block_height and got["deadline"]==deadline
                node.seen.add(original.name())
                assert "canCancelExpiredTake" not in (await get(l,"0"))
                await post(l+"/review",{"action":"cancel"},"0",409)
                node.seen.remove(original.name())
                original_get=node.get_coin_record_by_name_primary
                generated={x.name() for x in original.additions()}
                root_coin=h(next(x.name() for x in original.removals() if x.name() not in generated))
                async def unreadable(i):
                    return None if i==root_coin else await original_get(i)
                monkeypatch.setattr(node,'get_coin_record_by_name_primary',unreadable)
                assert not await market.expired_purchase(saved)
                monkeypatch.setattr(node,'get_coin_record_by_name_primary',original_get)
                purchase(recovery,D["deed_id"],state="delivered")
                if expired_take == "full":
                    sim.pass_time(uint64(3600))
                    await sim.farm_block()
                    ended=await get(r,"1")
                    assert ended["status"]=="EXPIRED" and "canCancelExpiredTake" not in ended
                    assert ended["previousPurchaseReceipt"]["tx_id"]==h(original.name())
                    assert market.row(lid)["bundle"]==saved["bundle"] and not chain.sent
                    assert not (await c.get_coin_record_by_name(deed.coin.name())).spent
                    assert (await get(s,"0"))["listings"][0]["status"]=="EXPIRED"
                    return
                cfg.secondary_resale_enabled=False
                assert (await get(l,"0"))["canCancelExpiredTake"] is True
                assert "canCancelExpiredTake" not in (await get(r,"1"))
                cfg.alpha_writes_enabled=False
                assert "canCancelExpiredTake" not in (await get(l,"0"))
                cfg.alpha_writes_enabled=True
                cancel_review=await post(l+"/review",{"action":"cancel","fee_mojos":"0"},"0")
                assert market.row(lid)["bundle"]==saved["bundle"]
                assert not market.archived_purchase(lid)
                cancel_sig=signed(as_spends(cancel_review),[keys[0]]).aggregated_signature
                cancel_return={"review_id":cancel_review["review_id"],"wallet_reply":{"aggregate_signature":h(bytes(cancel_sig))}}
                node.unavailable=True
                await post(l+"/cancel",cancel_return,"0",503)
                assert market.row(lid)["status"]=="CANCEL_PENDING" and not chain.sent
                node.unavailable=False
                # The already signed buyer may read the old receipt. Its replay cannot
                # start the later seller-signed cancellation. The seller resumes it.
                old_again=await post(r+"/take",final,"1")
                assert old_again["status"]=="CANCEL_PENDING" and old_again["previousPurchaseReceipt"]["tx_id"]==h(original.name()) and not chain.sent
                revoked=await post(l+"/resume",{},"0")
                assert revoked["status"]=="CANCEL_SUBMITTED" and len(chain.sent)==1
                assert original.name() not in chain.sent
                await sim.farm_block()
                buyer_receipt=await get(r,"1")
                assert buyer_receipt["status"]=="CANCELLED" and buyer_receipt["previousPurchaseReceipt"]=={
                    "status":"EXPIRED_UNSPENT","tx_id":h(original.name()),"review_id":saved["final_review"],"checked_height":got["checked_height"],"deadline":deadline}
                assert (await get(l,"0"))["receipt"]==buyer_receipt["receipt"]
                assert (await get(b,"1"))["listings"][0]["listing_id"]==lid
                with market.db() as db:
                    row=db.execute("SELECT original_bundle,original_offer,outputs,review_id FROM sale_expired_take WHERE listing=?",(lid,)).fetchone()
                    assert row["original_bundle"]==bytes(original) and row["original_offer"]==saved["original_offer"] and row["outputs"]==saved["outputs"]
                    assert db.execute("SELECT maker_offer,matched_offer FROM sale_portable WHERE listing=?",(lid,)).fetchone()
                assert not (await c.get_coin_record_by_name(deed.coin.name())).spent
                await get(r+"/export","1",code=403)
                file=await get(l+"/export","0")
                assert file["spend_bundle_id"]==buyer_receipt["receipt"]["tx_id"] and "original_offer" not in file
                return
            before = await post((l if cancel else r) + "/resume", {}, holder)
            assert (
                before["status"] == final_state
                and before["receipt"]["confirmed_height"] is None
                and len(chain.sent) == 1
            )
            a.state.secondary_market = Market(path, chain)
            if not cancel:
                # A delayed bank message cannot prevent reading an already submitted or mined tx.
                purchase(recovery,D["deed_id"],state="disputed")
            assert (await post(end, final, holder)) == before and len(chain.sent) == 1
            await sim.farm_block()
            result = await get((l if cancel else r), holder)
            assert (
                result["status"] == receipt_status
                and result["receipt"]["confirmed_height"] == sim.block_height
            )
            assert (await post(end, final, holder)) == result and len(chain.sent) == 1
            assert not (await get("/secondary/listings"))["listings"]
            row = a.state.secondary_market.row(lid)
            for oid in json.loads(row["outputs"]):
                assert (
                    await c.get_coin_record_by_name(bytes32.from_hexstr(oid))
                ).confirmed_block_index == sim.block_height
            if not cancel:
                assert (await get(r+"/export",holder,409))["detail"]["code"]=="deed_in_fiat_recovery"
                clear_synthetic_row(recovery)
            portable=await get((l if cancel else r)+"/export",holder)
            if cancel:
                assert not any(k in portable for k in ("original_offer","matched_offer","seller_offer","seller_consent_signature"))
            assert WalletSpendBundle.from_bytes(row["bundle"]).name().hex()==portable["spend_bundle_id"][2:]
            assert bytes.fromhex(portable["spend_bundle_hex"][2:])==row["bundle"]
            assert portable["seller_vault"]==h(seller.launcher_id)
            if not cancel:
                import hashlib
                assert portable["buyer_vault"]==h(buyer.launcher_id)
                for label in ("original_offer","seller_offer","matched_offer"):
                    file=portable[label]; raw=bytes(Offer.from_bech32(file))
                    assert portable[label+"_text_sha256"]==h(hashlib.sha256(file.encode("ascii")).digest())
                    assert portable[label+"_sha256"]==h(hashlib.sha256(raw).digest())
                assert bytes(Offer.from_bech32(portable["matched_offer"]).to_valid_spend())==row["bundle"]
                assert bytes(Offer.from_bech32(portable["original_offer"]))==bytes(orig)
                assert (
                    bytes(orig) == row["original_offer"]
                    and len(json.loads(row["outputs"])) == 4
                )
                out = await chain.deed(
                    h(deed.launcher_id), await chain.vault(h(buyer.launcher_id))
                )
                assert h(out.coin.name()) == json.loads(row["outputs"])[0]
            else:
                assert not (await c.get_coin_record_by_name(deed.coin.name())).spent
