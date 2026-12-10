"""A wallet signs a complete transfer only after checking its quoted outputs. No key is held here."""

from __future__ import annotations

import hashlib
import json
import time
from chia_rs import G2Element, SpendBundle

from solslot_puzzles.vault_token_transfers import build_vault_token_send
from .chia_provider import ChiaProviderError
from .vault_token_support import canonical, hx, network_prefix
from .vault_token_chain import TokenUnavailable, TokenChain, receive_address, select


def wire_coin(c):
    return dict(
        parent_coin_info=hx(c.parent_coin_info), puzzle_hash=hx(c.puzzle_hash), amount=str(c.amount)
    )


def wire_spends(b):
    return [
        dict(
            coin=wire_coin(s.coin),
            puzzle_reveal=hx(bytes(s.puzzle_reveal)),
            solution=hx(bytes(s.solution)),
        )
        for s in b.coin_spends
    ]


def exact(r):
    raw = r["unsigned"]
    b = SpendBundle.from_bytes(raw)
    if (
        r["id"] != hx(hashlib.sha256(raw).digest())
        or bytes(b) != raw
        or b.aggregated_signature != G2Element()
    ):
        raise ValueError("The retained transfer record is inconsistent.")
    if r["signed"] is None:
        return b
    signed = SpendBundle.from_bytes(r["signed"])
    if (
        signed.coin_spends != b.coin_spends
        or bytes(signed) != r["signed"]
        or signed.aggregated_signature == G2Element()
    ):
        raise ValueError("The retained signed transfer differs from its wallet review.")
    return signed


def summarize(r, include_wallet=True):
    out = json.loads(r["terms"])
    b = exact(r)
    # Older receipts are independent of the current session's changing timestamps.
    out.update(
        transferId=r["id"],
        state=r["state"],
        confirmedHeight=r["height"],
        spendBundleId=hx(b.name()) if r["signed"] is not None else None,
        walletRequest=None,
    )
    if r["state"] == "prepared" and include_wallet:
        out["walletRequest"] = dict(
            method="chia_signCoinSpends",
            params=dict(coinSpends=wire_spends(b), partialSign=False),
            spendBundleHash=r["id"],
        )
    return out


def positive(n, allow_zero=False):
    val = int(n)
    if type(n) is not str or str(val) != n or not int(not allow_zero) <= val < 2**64:
        raise ValueError("Enter a whole number of mojos within the Chia limit.")
    return val


def scope(snapshot):
    network_prefix(snapshot["network"])
    return (
        snapshot["vault"]["vaultLauncherId"],
        snapshot["generationId"],
        snapshot["owner"].lower(),
    )


class TokenDesk:
    def __init__(self, journal, *, chain=TokenChain, clock=time.time):
        self.j = journal
        self.chain = chain
        self.clock = clock

    def recent(self, snap):
        return dict(
            transfers=[summarize(r, False) for r in self.j.recent(scope(snap))] if self.j else []
        )

    def changes(self, snap):
        if not self.j:
            return set()
        with self.j.db() as db:
            rows = db.execute(
                "SELECT terms FROM transfers WHERE vault=? AND generation=? AND owner=? "
                "AND state='confirmed' ORDER BY rowid DESC LIMIT 512",
                scope(snap),
            )
            return {
                v
                for (raw,) in rows
                for t in (json.loads(raw),)
                for v in (t["changeCoinId"], t["feeChangeCoinId"])
                if v
            }

    async def catalog(self, rt, snap, sends):
        return (
            await self.chain(rt).catalog(
                snap,
                self.j.reservations(int(self.clock())) if self.j else set(),
                self.changes(snap),
                sends,
            )
        ).catalog

    async def prepare(self, rt, snap, payload):
        amt = positive(payload.amount)
        fee = positive(payload.fee, True)
        dst = receive_address(payload.destination, snap["network"])
        who = scope(snap)
        now = int(self.clock())
        node = self.chain(rt)
        intent = canonical([payload.asset, payload.destination, payload.amount, payload.fee])
        r = self.j.match(who, intent, payload.request_id, now)
        if r:
            return summarize(r)
        live = await node.catalog(
            snap, self.j.reservations(int(self.clock())), self.changes(snap), True
        )
        catalogue = live.catalog
        a = live.assets.get(payload.asset)
        if a is None:
            raise ValueError("This asset ID is not enabled in this vault.")
        if not live.vault:
            raise ValueError("This vault cannot sign a Chia token transfer.")
        item = next(x for x in catalogue["assets"] if x["assetId"] == a.id)
        if not item["canSend"]:
            raise ValueError(item["reason"] or "Sending is unavailable.")
        if payload.destination == item["receiveAddress"]:
            raise ValueError(
                "This is your own vault. Choose the intended recipient's receive address."
            )
        # Reject known unsafe Solslot destinations. A valid network address alone
        # cannot prove that an arbitrary third party still controls its private key.
        prohibited = {
            snap["vault"]["vaultLauncherId"],
            snap["vault"]["currentCoinId"],
            snap["vault"]["currentPuzzleHash"],
            snap.get("p2VaultPuzzleHash"),
            *(x["receivePuzzleHash"] for x in catalogue["assets"]),
            *(x["restrictedInnerPuzzleHash"] for x in catalogue["assets"]),
        }
        if hx(dst) in prohibited:
            raise ValueError("Use the recipient's wallet or fungible-token receive address.")
        chosen = select(live.inputs[a.id], amt + (fee if a.tail is None else 0))
        if a.tail is not None and fee:
            chosen = chosen + select(live.inputs["xch"], fee)
        stamp = await node.timing()
        native = build_vault_token_send(
            vault=live.vault,
            inputs=tuple(chosen),
            asset_id=a.tail,
            destination_inner_hash=dst,
            amount=amt,
            fee_mojos=fee,
            timestamp=stamp,
            network=snap["network"],
        )
        b = native.spend_bundle
        expected_coins = [native.successor.coin, native.recipient_coin]
        for c in (native.asset_change_coin, native.fee_change_coin):
            if c is not None:
                expected_coins.append(c)
        if len({c.name() for c in expected_coins}) != len(expected_coins) or set(
            c.name() for c in b.additions()
        ) != {c.name() for c in expected_coins}:
            raise ValueError("The prepared transfer outputs did not match the review.")
        if set(c.name() for c in b.removals()) != {
            live.vault.coin.name(),
            *(i.coin.name() for i in chosen),
        }:
            raise ValueError("The prepared payment inputs changed.")
        if (
            sum(int(c.amount) for c in b.removals()) - sum(int(c.amount) for c in b.additions())
            != fee
            or native.recipient_coin.amount != amt
        ):
            raise ValueError("The total wallet fee or the payment amount changed.")
        height = await node.check_inputs(b)
        terms = dict(
            network=snap["network"],
            generationId=who[1],
            vaultLauncherId=who[0],
            currentVaultCoinId=hx(live.vault.coin.name()),
            assetId=a.id,
            symbol=a.symbol,
            decimals=a.decimals,
            fromAddress=item["receiveAddress"],
            receiveInnerPuzzleHash=item["receiveInnerPuzzleHash"],
            receivePuzzleHash=item["receivePuzzleHash"],
            toAddress=payload.destination,
            destinationInnerPuzzleHash=hx(dst),
            amountMojos=str(amt),
            feeMojos=str(fee),
            changeMojos=str(native.asset_change),
            feeChangeMojos=str(native.fee_change),
            changeCoinId=hx(native.asset_change_coin.name())
            if native.asset_change_coin is not None
            else None,
            feeChangeCoinId=hx(native.fee_change_coin.name())
            if native.fee_change_coin is not None
            else None,
            checkedHeight=height,
            timestamp=stamp,
            expiresAt=native.expires_at,
            rows=[
                dict(
                    coinId=hx(cid),
                    assetId=hx(tail) if tail else "xch",
                    amountMojos=str(coin_amount),
                    outputs=[dict(innerPuzzleHash=hx(ph), amountMojos=str(n)) for ph, n in outs],
                    feeMojos=str(f),
                )
                for cid, tail, coin_amount, outs, f in native.rows
            ],
            operationHash=hx(native.operation_hash),
            payoutCoinId=hx(native.recipient_coin.name()),
            expectedOutputs=[{"coinId": hx(c.name()), **wire_coin(c)} for c in expected_coins],
        )
        return summarize(self.j.save(who, intent, payload.request_id, terms, b, now))

    async def signature(self, rt, snap, ident, signature):
        who = scope(snap)
        r = self.j.get(who, ident)
        b = exact(r)
        t = json.loads(r["terms"])
        node = self.chain(rt)
        if r["signed"] is not None:
            if signature.lower() != hx(bytes(b.aggregated_signature)):
                raise ValueError("A different signature is already on file.")
            return summarize(r)
        if r["state"] != "prepared" or int(self.clock()) >= t["expiresAt"]:
            raise ValueError(
                "The unsigned transfer expired. Check your history before starting another."
            )
        if snap["vault"]["currentCoinId"] != t["currentVaultCoinId"]:
            raise ValueError("The vault has moved since this wallet review.")
        await node.verify_review(snap, t)
        await node.check_inputs(b)
        signed = SpendBundle(b.coin_spends, G2Element.from_bytes(bytes.fromhex(signature[2:])))
        if signed.aggregated_signature == G2Element():
            raise ValueError("No signature was returned.")
        # The consensus interpreter validates every spend, output, announcement,
        # signature condition and network domain before any signed material is retained.
        await node.validate_signature(signed, t["expiresAt"])
        return summarize(self.j.accept(who, ident, signed))

    def portable(self, snap, ident):
        r = self.j.get(scope(snap), ident)
        b = exact(r)
        signed = r["signed"] is not None
        return dict(
            schema="solslot.vault-token-transfer.v1",
            network=snap["network"],
            generationId=snap["generationId"],
            vaultLauncherId=snap["vault"]["vaultLauncherId"],
            transferId=ident,
            signed=signed,
            review=summarize(r, False),
            unsignedCoinSpends=wire_spends(b) if not signed else None,
            spendBundle={
                "coin_spends": wire_spends(b),
                "aggregated_signature": hx(bytes(b.aggregated_signature)),
            }
            if signed
            else None,
            spendBundleId=hx(b.name()) if signed else None,
        )

    async def operation(self, rt, snap, ident, submit=False):
        who = scope(snap)
        r = self.j.get(who, ident)
        t = json.loads(r["terms"])
        b = exact(r)
        node = self.chain(rt)
        if submit and r["signed"] is None:
            raise ValueError("Sign the prepared transfer before submitting it.")
        # Read every exact output and its creating spends even for a previously confirmed
        # receipt. This avoids reporting a confirmation that has since been reorganized.
        ids = [x["coinId"] for x in t["expectedOutputs"]]
        height = await node.height(b, ids)
        if height is not None:
            return summarize(self.j.state(who, ident, "confirmed", height))
        if r["state"] == "confirmed":
            # The original signed receipt remains archived. Incomplete evidence cannot
            # safely reopen the saved input coins or cause an automatic second submission.
            raise TokenUnavailable(
                "The prior confirmation could not be reverified. Check this receipt again."
            )
        if r["signed"] is None:
            if r["state"] == "prepared" and int(self.clock()) >= t["expiresAt"]:
                r = self.j.state(who, ident, "expired", unsigned_only=True)
            return summarize(r)
        if r["state"] in {"conflict", "expired"}:
            if submit:
                raise ValueError("This signed transfer is no longer eligible.")
            return summarize(r)
        # Only mark conflicting input spends after an exact primary lookup. A
        # matching already-spent input without complete outputs is a retryable read.
        for s in b.coin_spends:
            cid = hx(s.coin.name())
            from .generation_coin_evidence import read_confirmed_coin
            from .generation_registry_evidence import _spend

            rec = read_confirmed_coin(
                await node.node.get_coin_record_by_name_primary(cid), s.coin.name()
            )
            if rec.spent_height:
                raw = await node.node.get_puzzle_and_solution_primary(cid, rec.spent_height)
                if _spend(raw, s.coin) == s:
                    raise TokenUnavailable(
                        "The transfer is being confirmed. Check this receipt again."
                    )
                return summarize(self.j.state(who, ident, "conflict"))
        known = await node.node.observe_exact_protocol_bundle(b.to_json_dict())
        if known is not None:
            if known.get("status") not in ("CONFIRMED", "MEMPOOL"):
                raise TokenUnavailable("The node could not verify this transfer.")
            return summarize(self.j.state(who, ident, "submitted"))
        # Consensus block time is authoritative for signed expiries.
        if await node.timing() >= t["expiresAt"]:
            return summarize(self.j.state(who, ident, "expired"))
        if not submit:
            return summarize(r)
        if snap["vault"]["currentCoinId"] != t["currentVaultCoinId"]:
            raise ValueError("The reviewed vault has changed.")
        await node.verify_review(snap, t)
        await node.check_inputs(b)
        await node.admit(b, int(t["feeMojos"]), t["expiresAt"])
        self.j.state(
            who, ident, "submission_pending"
        )  # Durable intent; no network acknowledgement yet.
        try:
            reply = await node.push(b)
            if reply.get("status") not in {"MEMPOOL", "CONFIRMED"}:
                raise ChiaProviderError("Unacknowledged")
            self.j.state(who, ident, "submitted")
        except (TimeoutError, ChiaProviderError):
            # The caller can inspect or retry precisely this signed bundle.
            pass
        return summarize(self.j.get(who, ident))
