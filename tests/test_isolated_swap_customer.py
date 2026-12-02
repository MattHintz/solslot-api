"""Disposable original sign-in, owner scopes, wallet signature return and durable native receipt."""

import secrets
import time
from types import SimpleNamespace as NS

import httpx
import pytest
from chia.types.blockchain_format.program import Program
from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia_rs import AugSchemeMPL, Coin
from chia_rs.sized_bytes import bytes32
from eth_keys import keys
from fastapi import FastAPI

from solslot_api import config, credential_auth as auth, generation_customer_routes as customers
from solslot_api import (
    generation_customer_identity_routes as identity,
    generation_sponsor_transport as transport,
)
from solslot_api import generation_verified_deed_transfer as transfer
from solslot_api.credential_ledger import CredentialLedger
from solslot_api.evm_auth import _eip712_digest
from solslot_api.faucet import AGG_SIG_ME_DATA, Faucet
from solslot_api.generation_deed_swap_scope import CompanySwapGrant, NativeDeedSwapScope
from solslot_api.generation_storage import generation_path
from solslot_api.isolated_swap_customer import isolated_customer
from solslot_api.isolated_swap_owner import OriginalSessionReaders, denied
from solslot_api.protocol_submission import ProtocolFeePolicy
from solslot_api.sols_swap_funding import hx
from solslot_api.sols_swap_store import SolsSwapStore
from tests.test_generation_verified_transfer_sponsored import Primary, fixture_inputs


class Browser:
    def __init__(self, app):
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://solslot.com",
            headers={"Origin": "https://solslot.com"},
        )

    async def __aenter__(self):
        return await self.client.__aenter__()

    async def __aexit__(self, *args):
        return await self.client.__aexit__(*args)


async def real_login(browser, generation, launcher, secret, evm):
    path = "/customer/session/" + launcher
    args = {"generationId": generation}
    result = await browser.post(path + "/challenge", json=args)
    assert result.status_code == 200, result.text
    challenge = result.json()
    if evm:
        signature = hx(secret.sign_msg_hash(_eip712_digest(challenge["typedData"])).to_bytes())
    else:
        digest = bytes(
            Program.to(("Chia Signed Message", bytes.fromhex(challenge["messageHex"][2:]))).get_tree_hash()
        )
        signature = hx(AugSchemeMPL.sign(secret, digest))
    reply = {"ownerAuth": {"challengeId": challenge["challengeId"], "signature": signature}, **args}
    saved = await browser.post(path + "/connect", json=reply)
    assert saved.status_code == 200, saved.text
    assert (await browser.post(path + "/connect", json=reply)).status_code == 409
    return browser.cookies.get(auth.VAULT_SESSION_COOKIE)


def issuer_fixture(monkeypatch, tmp_path, generation, parties):
    issuer = config.Settings.model_construct(
        network="testnet11",
        deployment_generation_id=generation,
        generation_customer_enabled=True,
        vault_session_jwt_secret=secrets.token_hex(32),
        vault_session_ttl_seconds=900,
        vault_session_cookie_path="/",
        generation_customer_public_origin="https://solslot.com",
    )
    records = {}
    snaps = {}
    for vault, secret, coin, evm in parties:
        address = secret.public_key.to_checksum_address().lower() if evm else None
        public = secret.public_key.to_compressed_bytes() if evm else bytes(secret.get_g1())
        records[vault] = NS(
            launcher_id=bytes.fromhex(vault[2:]),
            owner_pubkey=public,
            owner_evm_address=address,
            auth_type=3 if evm else 1,
        )
        snaps[vault] = dict(
            schema="solslot.current-customer-session.v1",
            network="testnet11",
            generationId=generation,
            registrationId=hx(bytes([45]) * 32),
            owner=address or hx(public),
            ownerPublicKey=hx(public),
            authType="evm" if evm else "chia_bls",
            checkedAt=int(time.time()),
            vault=dict(
                generationId=generation,
                network="testnet11",
                vaultLauncherId=vault,
                currentCoinId=coin,
                identityVerified=True,
            ),
        )

    async def observe(identity):
        assert identity in [snap["registrationId"] for snap in snaps.values()]

    runtime = NS(
        current_vault_snapshot=lambda vault: snaps[vault],
        observe_current_vault=observe,
        store=NS(generation_id=generation),
    )
    ledger = CredentialLedger(tmp_path / "disposable-original-login.sqlite", generation_id=generation)
    monkeypatch.setattr(auth, "get_credential_ledger", lambda _: ledger)
    monkeypatch.setattr(auth, "require_vault_record", lambda vault: records[vault])
    monkeypatch.setattr(customers, "_runtime", lambda *args: runtime)
    monkeypatch.setattr(identity, "customers_runtime", lambda *args: runtime)
    monkeypatch.setattr(identity, "runtime", lambda *args: NS(customers=runtime))
    app = FastAPI()
    app.include_router(customers.session_router)
    app.include_router(identity.router)
    app.dependency_overrides[config.get_settings] = lambda: issuer
    return app, issuer, ledger, snaps


@pytest.mark.asyncio
async def test_original_login_native_transfer_both_wallets_restart_and_confirmation(
    tmp_path, monkeypatch, record_property
):
    chain = fixture_inputs()
    now = int(time.time())
    sender = AugSchemeMPL.key_gen(bytes([41]) * 32)
    recipient = keys.PrivateKey(bytes([42]) * 32)
    source = hx(chain["sender"].launcher_id)
    dest = hx(chain["recipient"].launcher_id)
    gen, deed = hx(chain["generation"]), hx(chain["deed"].launcher_id)
    original, issuer, ledger, snaps = issuer_fixture(
        monkeypatch,
        tmp_path,
        gen,
        [
            (source, sender, hx(chain["sender"].coin.name()), False),
            (dest, recipient, hx(chain["recipient"].coin.name()), True),
        ],
    )
    company = Faucet.from_seed_hex(secrets.token_hex(32), "testnet11")
    balance = 2_000_000
    a = Coin(bytes32.zeros, company.address_puzzle_hash, balance)
    b = Coin(bytes32(b"j" * 32), company.address_puzzle_hash, balance)
    owner = recipient.public_key.to_checksum_address().lower()
    grants = {
        kind: CompanySwapGrant(owner, hx(coin.name()), company.address_hex, 100_000, backing, balance)
        for kind, coin, backing in [("TRANSFER", a, 0), ("SWAP", b, 900_900)]
    }
    t = transfer.VerifiedTransferScope(
        gen, source, dest, deed, hx(chain["deed"].coin.name()), grants["TRANSFER"], now - 1, now + 600
    )
    from solslot_puzzles.vault_driver import puzzle_for_p2_vault

    held = chain["deed"]
    expected_deed = Coin(
        held.coin.name(), held.full(puzzle_for_p2_vault(chain["recipient"].launcher_id)).get_tree_hash(), 1
    )
    swap = NativeDeedSwapScope(
        gen, dest, deed, hx(expected_deed.name()), t.begins, t.ends, True, grants["SWAP"]
    )
    node = Primary(a, now - 2)
    path = generation_path(str(tmp_path / "sponsored-swap.sqlite"), gen)
    journal = SolsSwapStore(path)
    pkts = transport.FeeRequests(journal)
    decisions = transport.SponsorSigningJournal(SolsSwapStore(str(tmp_path / "fixture-fee.sqlite")))
    conf = config.Settings.model_construct(
        network="testnet11",
        deployment_generation_id=gen,
        generation_customer_public_origin="https://solslot.com",
    )
    policy = ProtocolFeePolicy(
        enabled=True, maximum_mojos=100_000, maximum_funding_coin_mojos=balance, maximum_backing_mojos=900_900
    )
    rt = NS(settings=conf, provider=node, current_vault_snapshot=lambda vault: snaps[vault])

    async def native(rt, permit, snap):
        assert permit == t and snap["ownerPublicKey"] == hx(sender.get_g1())
        return chain

    monkeypatch.setattr(transfer, "read_transfer_inputs", native)

    async def reconstruct(kind, op):
        return await transport.reconstruct_field_fee(
            kind, op, proposed=pkts, store=journal, runtime=rt, company=fee, transfer_scope=t, swap_scope=swap
        )

    async def reviewed(kind, op):
        return await transport.sign_reviewed_testnet_fee(
            kind,
            op,
            grants=grants,
            ends=t.ends,
            reconstruct=reconstruct,
            record=decisions,
            sign=company.sign_delegated_spend,
        )

    fee = transport.CompanyFeeClient(
        provider=node,
        public_key=company.key.wallet_pk,
        policy=policy,
        request_signature=reviewed,
        grants=grants,
        ends=t.ends,
        requests=pkts,
    )
    peers = []
    async with (
        Browser(original) as sender_browser,
        Browser(original) as recipient_browser,
        Browser(original) as origin,
    ):
        sender_cookie = await real_login(sender_browser, gen, source, sender, False)
        evm_cookie = await real_login(recipient_browser, gen, dest, recipient, True)
        replace_owner_on_read = 0

        async def read(path, cookie):
            nonlocal replace_owner_on_read
            peers.append(path)
            response = await origin.get(path, headers={"Cookie": auth.VAULT_SESSION_COOKIE + "=" + cookie})
            if response.status_code != 200:
                raise denied(response.status_code, "ORIGINAL_DENIED")
            payload = response.json()
            if replace_owner_on_read and path == "/customer/identity/enrollments/" + source + "/session":
                replace_owner_on_read -= 1
                if not replace_owner_on_read:
                    payload["sessionFingerprint"] = hx(bytes([101]) * 32)
            return payload

        probe = OriginalSessionReaders(read)
        index = NS()

        def app(settings=conf):
            return isolated_customer(
                settings=settings,
                index=index,
                provider=node,
                store=journal,
                fee_client=fee,
                probe=probe,
                transfer=t,
                swap=swap,
                sender_key=hx(sender.get_g1()),
            )

        for changes in [
            {"vault_session_jwt_secret": issuer.vault_session_jwt_secret},
            {"vault_card_checkout_enabled": True},
            {"protocol_fee_funding_enabled": True},
            {"vault_card_delivery_enabled": True},
        ]:
            with pytest.raises(ValueError):
                app(settings=conf.model_copy(update=changes))
        transfer_url = "/customer/vaults/" + source + "/verified-deed-transfers/" + deed + "/"
        exchange_url = "/customer/vaults/" + dest + "/deed-swaps/" + deed + "/preview"
        async with Browser(app()) as user:
            assert (await user.post(transfer_url + "review", json={})).status_code == 401
            double = "; ".join([auth.VAULT_SESSION_COOKIE + "=" + sender_cookie] * 2)
            assert (
                await user.post(transfer_url + "review", headers={"Cookie": double}, json={})
            ).status_code == 401
            assert (
                await user.get(exchange_url, headers={"Cookie": auth.VAULT_SESSION_COOKIE + "=" + evm_cookie})
            ).status_code == 409
            user.cookies.set(auth.VAULT_SESSION_COOKIE, evm_cookie)
            assert (await user.post(transfer_url + "review", json={})).status_code == 403
            user.cookies.set(auth.VAULT_SESSION_COOKIE, sender_cookie)
            for other_url in [
                "/customer/session/" + source,
                "/health",
                "/admin/",
                "/customer/vaults/" + source + "/journey",
            ]:
                assert (await user.get(other_url)).status_code == 404
            assert (
                await user.post(transfer_url + "review", headers={"Origin": "https://other.invalid"}, json={})
            ).status_code == 403
            first = await user.post(transfer_url + "review", json={})
            assert first.status_code == 200, first.text
            saved = first.json()
            detail = saved["review"]
            op = transfer_url + saved["operationHash"]
            assert (await user.get(transfer_url + "review")).json() == saved
            assert (await user.get(transfer_url + hx(bytes([99]) * 32))).status_code == 404
            r = transfer.sender_review_spend({**chain, "timestamp": detail["timestamp"]})
            pairs = pkm_pairs_for_conditions_dict(
                conditions_dict_for_solution(r.puzzle_reveal, r.solution, 700_000_000),
                r.coin,
                AGG_SIG_ME_DATA["testnet11"],
            )
            sig = hx(
                AugSchemeMPL.aggregate(
                    [AugSchemeMPL.sign(sender, msg) for pk, msg in pairs if pk == sender.get_g1()]
                )
            )
            wrong = hx(
                keys.PrivateKey(bytes([43]) * 32)
                .sign_msg_hash(_eip712_digest(detail["recipientTypedData"]))
                .to_bytes()
            )
            receive = hx(recipient.sign_msg_hash(_eip712_digest(detail["recipientTypedData"])).to_bytes())
            expected = {"reviewHash": saved["reviewHash"]}
            assert (
                await user.post(op + "/recipient-return", json={**expected, "vaultOwnerAuthorization": wrong})
            ).status_code == 409
            assert (
                await user.post(op + "/sender-return", json={**expected, "aggregatedSignature": sig})
            ).json()["senderSigned"]
            assert (await user.post(op + "/submit", json={})).status_code == 409 and node.sends == 0
            sealed = await user.post(
                op + "/recipient-return", json={**expected, "vaultOwnerAuthorization": receive}
            )
            assert sealed.status_code == 200, sealed.text
            assert sealed.json()["stage"] == "SEALED" and not node.sends
        # Reopen the actual journal for a fresh app. The original service and issuer are unchanged.
        journal = SolsSwapStore(path)
        pkts = transport.FeeRequests(journal)
        fee.requests = pkts
        async with Browser(app()) as user:
            user.cookies.set(auth.VAULT_SESSION_COOKIE, sender_cookie)
            # The original session changes between CLVM validation and broadcast.
            replace_owner_on_read = 3
            aborted = await user.post(op + "/submit", json={})
            assert aborted.status_code == 403 and node.sends == 0 and replace_owner_on_read == 0
            for _ in range(2):
                got = await user.post(op + "/submit", json={})
                assert got.status_code == 200, got.text
                assert got.json()["stage"] == "MEMPOOL"
            node.confirmed = True
            result = await user.get(op)
            assert (
                result.json()["stage"] == "CONFIRMED"
                and result.json()["confirmedHeight"] == 5_000_001
                and node.sends == 1
            )
        record_property("fixture_transfer_transaction", result.json()["transactionId"])
        from tests.isolated_swap_native_fixture import quote_after_transfer
        from solslot_api import (
            generation_deed_swap_reader as chain_reads,
            generation_deed_swap_wallet as buyer_reads,
        )
        from solslot_api import generation_sponsored_deed_swap as sponsor_reads

        expires = t.ends
        receipt, unsigned, authority, vault_tip, held_tip, payout_hash = quote_after_transfer(
            chain, node.sent, expires, now, monkeypatch
        )
        assert held_tip.coin == expected_deed
        index.evidence = NS(
            registry=NS(state=authority.registry, verified_tip=lambda launcher, inner: authority.registry_tip)
        )
        snaps[dest]["vault"]["currentCoinId"] = hx(vault_tip.coin.name())
        node.company = b
        node.sent = None
        node.confirmed = False
        node.primary = node

        async def network():
            return {"success": True, "network_name": "testnet11"}

        node.get_network_info_primary = network

        async def quote_native(runtime, snap, requested, *, quote_expires_at=None):
            assert runtime.provider is node and snap["vault"]["currentCoinId"] == hx(vault_tip.coin.name())
            assert (
                hx(requested) == deed
                and quote_expires_at in (None, expires)
                and held_tip.coin == expected_deed
            )
            return receipt, unsigned

        for module in (chain_reads, buyer_reads, sponsor_reads):
            monkeypatch.setattr(module, "read_native_deposit", quote_native)
        # Normal primary confirmation code reads all nine input puzzle/solution pairs.
        # Inputs not yet sent are represented by their actual synthetic coin records.
        coin_reader = node.get_coin_record_by_name_primary

        async def coin_row(name):
            result = await coin_reader(name)
            if result:
                return result
            match = next(
                (spend.coin for spend in unsigned.coin_spends if hx(spend.coin.name()) == name), None
            )
            if match:
                return dict(
                    coin=match.to_json_dict(),
                    spent=False,
                    spent_block_index=0,
                    confirmed_block_index=4_999_980,
                    timestamp=node.when - 40,
                    coinbase=False,
                )

        node.get_coin_record_by_name_primary = coin_row
        observe = node.observe_exact_protocol_bundle

        async def observation(raw):
            result = await observe(raw)
            return {**result, "provider": "primary", "observed_at": now} if result else None

        node.observe_exact_protocol_bundle = observation
        submit = node.push_tx_confirmed_in_primary_mempool

        async def submit_native(raw, **constraints):
            status = await submit(raw, **constraints)
            return {**status, "provider": "primary", "observed_at": now}

        node.push_tx_confirmed_in_primary_mempool = submit_native
        async with Browser(app()) as user:
            user.cookies.set(auth.VAULT_SESSION_COOKIE, evm_cookie)
            preview = await user.get(exchange_url)
            assert preview.status_code == 200, preview.text
            assert preview.json()["sponsoredWalletReady"] and preview.json()["buyerWalletReady"] is False
            op = exchange_url.rsplit("/", 1)[0] + "/operations/" + preview.json()["operationHash"]
            got = await user.post(op + "/sponsor-review", json={"expiresAt": expires})
            assert got.status_code == 200, got.text
            evm_review = got.json()
            assert evm_review["stage"] == "AWAITING_WALLET"
            detail = evm_review["review"]
            assert detail["feeCoinId"] == hx(b.name()) and detail["deedCoinId"] == hx(held_tip.coin.name())
            assert detail["vaultCoinId"] == hx(vault_tip.coin.name()) and detail["owner"].lower() == owner
            assert (
                detail["fundingMode"] == "SOL_SLOT_SPONSORED"
                and detail["sponsorPolicy"] == grants["SWAP"].public()
            )
            assert (await user.get(op + "/sponsor-review")).json() == evm_review
            consent = detail["vaultTypedData"]
            send = hx(recipient.sign_msg_hash(_eip712_digest(consent)).to_bytes())
            bad = hx(keys.PrivateKey(bytes([43]) * 32).sign_msg_hash(_eip712_digest(consent)).to_bytes())
            body = {"reviewHash": evm_review["reviewHash"], "vaultOwnerAuthorization": send}
            assert (
                await user.post(op + "/sponsor-return", json={**body, "vaultOwnerAuthorization": bad})
            ).status_code == 409
            got = await user.post(op + "/sponsor-return", json=body)
            assert got.status_code == 200, got.text
            assert got.json()["stage"] == "SEALED" and node.sends == 1
        journal = SolsSwapStore(path)
        pkts = transport.FeeRequests(journal)
        fee.requests = pkts
        async with Browser(app()) as user:
            user.cookies.set(auth.VAULT_SESSION_COOKIE, sender_cookie)
            assert (await user.get(op)).status_code == 403
            user.cookies.set(auth.VAULT_SESSION_COOKIE, evm_cookie)
            assert (await user.post(op + "/sponsor-return", json=body)).json() == got.json()
            for _ in range(2):
                sent = await user.post(op + "/submit", json={})
                assert sent.status_code == 200, sent.text
                assert sent.json()["stage"] == "MEMPOOL"
            node.confirmed = True
            confirmed = await user.get(op)
            assert confirmed.status_code == 200, confirmed.text
            assert confirmed.json()["stage"] == "CONFIRMED" and node.sends == 2
            assert confirmed.json()["transactionId"] == hx(node.sent.name())
            assert expected_deed in node.sent.removals() and vault_tip.coin in node.sent.removals()
            additions = node.sent.additions()
            (payout,) = (coin for coin in additions if coin.puzzle_hash == payout_hash)
            assert (
                payout.amount
                == receipt.deed_to_sols_quote.seller_sols_mojos
                == int(preview.json()["payoutSolsMojos"])
            )
            assert receipt.record.custody_coin_id in [coin.name() for coin in additions]
            assert not any(coin.puzzle_hash == payout_hash for coin in node.sent.removals())
            record_property("fixture_swap_transaction", confirmed.json()["transactionId"])
            record_property("fixture_received_sols_coin", hx(payout.name()))
            record_property("fixture_pool_custody_coin", hx(receipt.record.custody_coin_id))
            record_property("fixture_payout_sols_mojos", int(payout.amount))
            record_property("fixture_transfer_company_fee_mojos", int(saved["review"]["feeMojos"]))
            record_property("fixture_swap_company_fee_mojos", int(detail["feeMojos"]))
            record_property("fixture_swap_backing_mojos", int(detail["backingMojos"]))
        assert (
            peers.count("/customer/session/" + source)
            == peers.count("/customer/identity/enrollments/" + source + "/session") + 1
        )
    ledger.close()
