"""Private Testnet11, no-price transfer between separately verified BLS or EVM holders. No sponsor, sale or receipt funding.

This adapter is closed unless configured for the current customer runtime. It needs
the full list of current deployment-bound purchase journals, including recovery workers.
A known card/bank order for this deed is held back throughout this native-only pilot.
"""

import hashlib
import json
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from functools import partial
from eth_keys import keys as evm_keys
from .evm_auth import recover_evm_signer
from pathlib import Path

from chia_rs import AugSchemeMPL, G2Element, SpendBundle, Coin
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_vault_migration import (
    verified_deed_transfer,
    verified_deed_transfer_spends,
    review_verified_deed_transfer,
)
from solslot_puzzles.vault_driver import (
    DEFAULT_IDENTITY_ATTEST_ROOT,
    compact_signature_from_evm,
    eip712_typed_data_for_vault_spend,
)
from .vault_token_custody import ORIGINAL, PAID, factory_for_vault_module
from solslot_puzzles import load_puzzle
from .generation_customer_context import current_customer_launch_bindings
from .generation_customer_vault import resolve_native_identity_vault
from .secondary_chain import SecondaryChain, h
from .secondary_journal import signature
from .sols_swap_funding import public_spend


def ident(x):
    if (
        not isinstance(x, str)
        or not re.fullmatch(r"0x[0-9a-f]{64}", x)
        or int(x, 16) == 0
    ):
        raise ValueError("Use a verified Testnet vault launcher or deed ID.")
    return x


def encoded(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class GiftDraft:
    spends: tuple
    complete: object


def vault_signer(tip):
    args = list(tip.inner.uncurry()[1].as_iter())
    key, kind = args[1].as_atom(), args[2].as_int()
    if kind == 1 and len(key) == 48:
        return "chia_bls", h(key), h(key)
    if kind == 3 and len(key) == 33:
        return (
            "evm",
            evm_keys.PublicKey.from_compressed_bytes(key).to_checksum_address().lower(),
            h(key),
        )
    raise ValueError("This vault has no supported holder signature.")


def typed_review(q, side):
    return eip712_typed_data_for_vault_spend(
        b"m" if side == "sender" else b"t",
        bytes32.from_hexstr(q["operationHash"]),
        bytes32.from_hexstr(q[side + "VaultCoinId"]),
    )


def evm_consent(q, side, raw):
    if (
        not isinstance(raw, str)
        or not re.fullmatch(r"0x[0-9a-fA-F]{130}", raw)
        or int(raw[-2:], 16) not in (0, 1, 27, 28)
    ):
        raise ValueError("The wallet must return its exact typed signature.")
    try:
        signer = recover_evm_signer(typed_review(q, side), raw)
    except Exception as exc:
        raise ValueError("The wallet signature could not be verified.") from exc
    if (
        signer.address.lower() != q[side + "Owner"]
        or h(signer.compressed_pubkey) != q[side + "PublicKey"]
    ):
        raise ValueError("The wallet did not sign the reviewed action for this vault.")
    return compact_signature_from_evm(raw)


class GiftProgramMismatch(ValueError):
    def __init__(self):
        super().__init__(
            "These two vaults use different SmartDeed programs, so this transfer cannot settle. Choose a verified recipient whose vault uses the same program."
        )


class GiftChain(SecondaryChain):
    def bindings(self):
        if (
            self.runtime.provider.config.network != "testnet11"
            or not self.runtime.provider.config.primary_required
        ):
            raise ValueError("Primary Testnet node required.")
        b = current_customer_launch_bindings(
            self.runtime.settings,
            self.runtime.index,
            now=self.clock(),
            holder_read=True,
        )
        if b.vault_module not in (
            load_puzzle(ORIGINAL).get_tree_hash(),
            load_puzzle(PAID).get_tree_hash(),
        ):
            raise ValueError("CURRENT_ID_NATIVE_VAULT_MODULE_CHANGED")
        return b

    async def vault(self, launcher):
        b = self.bindings()
        try:
            v = await resolve_native_identity_vault(
                bindings=b,
                launcher=bytes32.from_hexstr(ident(launcher)),
                provider=self.runtime.provider,
                inner_factory=factory_for_vault_module(b.vault_module),
            )
        except ValueError as exc:
            if str(exc) == "CURRENT_ID_NATIVE_FRESH_CHECK_REQUIRED":
                raise ValueError(
                    "Both holders need currently verified Chia vaults."
                ) from exc
            raise
        args = list(v.inner.uncurry()[1].as_iter())
        if (
            not v.identity_verified
            or v.generation != b.generation
            or v.launcher != bytes32.from_hexstr(launcher)
            or args[2].as_int() not in (1, 3)
            or args[4].as_atom() in (bytes(32), bytes(DEFAULT_IDENTITY_ATTEST_ROOT))
        ):
            raise ValueError("Both holders need currently verified Chia vaults.")
        return SingletonTip(v.launcher, v.inner, v.coin, v.parent_spend).validate()

    async def prepare(self, sender, recipient, deed, at):
        if sender == recipient:
            raise ValueError("Choose a different verified holder.")
        generation = h(await self.ready())
        self.native_only(deed, generation)
        sv = await self.vault(sender)
        try:
            rv = await self.vault(recipient)
        except ValueError as exc:
            if str(exc) in (
                "CURRENT_ID_NATIVE_VAULT_MODULE_CHANGED",
                "CURRENT_ID_NATIVE_VAULT_BINDINGS_CHANGED",
            ):
                raise GiftProgramMismatch from exc
            raise
        if (
            sv.inner.uncurry()[0] != rv.inner.uncurry()[0]
            or list(sv.inner.uncurry()[1].as_iter())[5:]
            != list(rv.inner.uncurry()[1].as_iter())[5:]
        ):
            raise GiftProgramMismatch
        held = await self.deed(ident(deed), sv)
        kw = dict(
            generation=bytes32.from_hexstr(generation),
            sender=sv,
            recipient=rv,
            deed=held,
            timestamp=at,
        )
        template, target, _ = verified_deed_transfer_spends(**kw)
        draft = GiftDraft(template, partial(verified_deed_transfer, **kw))
        identity = h(review_verified_deed_transfer(**kw)["operationHash"])
        parties = [vault_signer(v) for v in (sv, rv)]
        a = [v[1] for v in parties]
        if a[0] == a[1]:
            raise ValueError("This two-holder test requires two distinct owner keys.")
        quote = dict(
            network="testnet11",
            generationId=generation,
            action="VERIFIED_DEED_GIFT",
            senderVaultId=sender,
            recipientVaultId=recipient,
            senderOwner=a[0],
            recipientOwner=a[1],
            deedId=deed,
            deedCoinId=h(held.coin.name()),
            senderVaultCoinId=h(sv.coin.name()),
            recipientVaultCoinId=h(rv.coin.name()),
            destinationDeedCoinId=h(
                Coin(held.coin.name(), held.full(target).get_tree_hash(), 1).name()
            ),
            destinationInnerPuzzleHash=h(target.get_tree_hash()),
            priceMojos="0",
            networkFeeMojos="0",
            timestamp=at,
            expiresAt=at + 120,
            operationHash=identity,
        )
        quote.update(
            mintLauncherId=h(held.mint_launcher_id),
            senderIdentityRoot=h(sv.inner.uncurry()[1].at("rrrrf").as_atom()),
            recipientIdentityRoot=h(rv.inner.uncurry()[1].at("rrrrf").as_atom()),
            poolLauncherId=h(self.bindings().pool_launcher),
            bridgePolicyHash=h(self.bindings().bridge_policy),
        )
        # Preserve dated BLS/BLS review bytes and signatures on previous operations.
        if any(kind == "evm" for kind, _, _ in parties):
            for side, (kind, address, public) in zip(("sender", "recipient"), parties):
                quote[side + "AuthType"] = kind
                quote[side + "PublicKey"] = public
        return quote, draft


class GiftDesk:
    def __init__(self, db, chain):
        self.path = Path(db)
        self.chain = chain
        with closing(self.db()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS holder_gift(id TEXT PRIMARY KEY,quote TEXT NOT NULL,
              state TEXT NOT NULL,sender_sig TEXT,recipient_sig TEXT,bundle BLOB,outputs TEXT,height INTEGER)""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS holder_gift_input ON holder_gift(json_extract(quote,'$.deedCoinId'))
              WHERE state IN ('awaiting_signatures','ready_to_submit','submitted','confirmed')""")

    def db(self):
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        return c

    def read(self, id):
        with closing(self.db()) as db:
            r = db.execute(
                "SELECT * FROM holder_gift WHERE id=?", (ident(id),)
            ).fetchone()
        if r is None:
            raise KeyError("Gift request not found.")
        return dict(r)

    def history(self, actor, generation):
        with closing(self.db()) as db:
            rows = db.execute(
                """SELECT id,state,quote,height FROM holder_gift
                WHERE json_extract(quote,'$.generationId')=? AND
                ((json_extract(quote,'$.senderVaultId')=? AND json_extract(quote,'$.senderOwner')=?) OR
                 (json_extract(quote,'$.recipientVaultId')=? AND json_extract(quote,'$.recipientOwner')=?))
                ORDER BY rowid DESC LIMIT 100""",
                (generation, *actor, *actor),
            ).fetchall()
        result = []
        for r in rows:
            q = json.loads(r["quote"])
            state = r["state"]
            if (
                state in ("ready_to_submit", "awaiting_signatures")
                and self.chain.clock() >= q["expiresAt"]
            ):
                state = "expired"
            result.append(
                dict(
                    id=r["id"],
                    state=state,
                    role=self.role(q, actor),
                    deedId=q["deedId"],
                    confirmationHeight=r["height"],
                )
            )
        return result

    @staticmethod
    def role(quote, actor):
        for role in ("sender", "recipient"):
            if (quote[role + "VaultId"], quote[role + "Owner"]) == actor:
                return role
        raise PermissionError("This transfer is private to its two holders.")

    async def create(self, actor, recipient, deed):
        at = await self.chain.quote_time()
        q, _ = await self.chain.prepare(
            ident(actor[0]), ident(recipient), ident(deed), at
        )
        if self.role(q, actor) != "sender":
            raise PermissionError("Only the verified owner can start a transfer.")
        id = q["operationHash"]
        with closing(self.db()) as d, d:
            d.execute(
                "UPDATE holder_gift SET state='expired' WHERE state IN ('awaiting_signatures','ready_to_submit') AND CAST(json_extract(quote,'$.expiresAt') AS INTEGER)<=? AND json_extract(quote,'$.deedCoinId')=?",
                (at, q["deedCoinId"]),
            )
            d.execute(
                "INSERT OR IGNORE INTO holder_gift(id,quote,state) VALUES(?,?,?)",
                (id, encoded(q), "awaiting_signatures"),
            )
            found = d.execute(
                "SELECT quote FROM holder_gift WHERE id=?", (id,)
            ).fetchone()
            if not found or found[0] != encoded(q):
                raise ValueError("Another saved transfer already uses this deed.")
        return await self.status(id, actor)

    async def current(self, row):
        q = json.loads(row["quote"])
        if self.chain.clock() >= q["expiresAt"]:
            raise ValueError("The two-owner wallet review has expired.")
        fresh, op = await self.chain.prepare(
            q["senderVaultId"], q["recipientVaultId"], q["deedId"], q["timestamp"]
        )
        if q != fresh:
            raise ValueError(
                "A deed, vault, or wallet key changed. Open a fresh review."
            )
        return op

    async def status(self, id, actor, export=False, allow_signing=True):
        r = self.read(id)
        q = json.loads(r["quote"])
        role = self.role(q, actor)
        if r["bundle"]:
            tx = SpendBundle.from_bytes(r["bundle"])
            height = await self.chain.height(tx, json.loads(r["outputs"]))
            if height:
                with closing(self.db()) as d, d:
                    d.execute(
                        "UPDATE holder_gift SET state='confirmed',height=? WHERE id=?",
                        (int(height), id),
                    )
                r = self.read(id)
            elif r["state"] == "confirmed":
                # The previously recorded block is no longer visible on this node.
                # Never treat that stored height as fresh confirmation after a reorg.
                r = {**r, "state": "conflict", "height": None}
        state = r["state"]
        if (
            state in ("ready_to_submit", "awaiting_signatures")
            and self.chain.clock() >= q["expiresAt"]
        ):
            state = "expired"
        out = dict(
            id=id,
            state=state,
            summary=q,
            role=role,
            senderSigned=bool(r["sender_sig"]),
            recipientSigned=bool(r["recipient_sig"]),
            confirmationHeight=r["height"],
        )
        if allow_signing and state == "awaiting_signatures" and not r[role + "_sig"]:
            op = await self.current(r)
            out["wallet_request"] = dict(
                action="VERIFIED_DEED_GIFT",
                role=role,
                network="testnet11",
                review_id=id,
                coin_spends=[public_spend(op.spends[0 if role == "sender" else 1])],
                all_spends=[public_spend(s) for s in op.spends],
            )
            if q.get(role + "AuthType") == "evm":
                out["wallet_request"]["typed_data"] = typed_review(q, role)
        if r["bundle"]:
            out["spendBundleId"] = h(SpendBundle.from_bytes(r["bundle"]).name())
            if export:
                self.chain.native_only(q["deedId"], q["generationId"])
                from chia.wallet.trading.offer import Offer
                from chia.wallet.wallet_spend_bundle import WalletSpendBundle

                # This is a PORTABLE COMPLETED transfer, never an open/re-takable marketplace offer.
                tx = WalletSpendBundle.from_bytes(r["bundle"])
                out["spendBundle"] = tx.to_json_dict()
                file = Offer.from_spend_bundle(tx).to_bech32()
                decoded = Offer.from_bech32(file)
                if decoded.requested_payments or bytes(
                    decoded.to_valid_spend()
                ) != bytes(tx):
                    raise ValueError(
                        "The original completed transfer could not be exported exactly."
                    )
                out.update(
                    signedOffer=file,
                    signedOfferTextSha256="0x"
                    + hashlib.sha256(file.encode("ascii")).hexdigest(),
                )
        return out

    async def answer(self, id, actor, raw, kind="chia_bls"):
        r = self.read(id)
        q = json.loads(r["quote"])
        role = self.role(q, actor)
        if kind != q.get(role + "AuthType", "chia_bls"):
            raise ValueError("Use the signature method of this vault.")
        if r["state"] != "awaiting_signatures" or r[role + "_sig"]:
            raise ValueError("This wallet request is already closed or signed.")
        draft = await self.current(r)
        sides = ("sender", "recipient")
        idx = sides.index(role)
        if kind == "evm":
            evm_consent(q, role, raw)
            accepted = raw.lower()
        else:
            accepted = h(
                signature([draft.spends[idx]], self.chain.signature_domain, raw)
            )
        with closing(self.db()) as d, d:
            d.execute("BEGIN IMMEDIATE")
            r = dict(
                d.execute("SELECT * FROM holder_gift WHERE id=?", (id,)).fetchone()
            )
            if (
                r["state"] != "awaiting_signatures"
                or r[role + "_sig"]
                or self.chain.clock() >= q["expiresAt"]
            ):
                raise ValueError("Wallet reply already saved, expired or closed.")
            d.execute(
                "UPDATE holder_gift SET " + role + "_sig=? WHERE id=?", (accepted, id)
            )
            r[role + "_sig"] = accepted
            if all(r[side + "_sig"] for side in sides):
                bparts = []
                inline = {}
                for side in sides:
                    reply = r[side + "_sig"]
                    if q.get(side + "AuthType", "chia_bls") == "evm":
                        inline[side + "_signature"] = evm_consent(q, side, reply)
                    else:
                        bparts.append(
                            signature(
                                [draft.spends[sides.index(side)]],
                                self.chain.signature_domain,
                                reply,
                            )
                        )
                op, _ = draft.complete(**inline)
                aggregate = AugSchemeMPL.aggregate(bparts) if bparts else G2Element()
                if bparts:
                    signature(op.spends, self.chain.signature_domain, h(aggregate))
                bundle = SpendBundle(list(op.spends), aggregate)
                outputs = [h(x.coin.name()) for x in op.successors]
                if outputs[2] != q["destinationDeedCoinId"] or set(outputs) != {
                    h(c.name()) for c in bundle.additions()
                }:
                    raise ValueError("The signed deed or wallet outputs changed.")
                d.execute(
                    "UPDATE holder_gift SET state='ready_to_submit',bundle=?,outputs=? WHERE id=?",
                    (bytes(bundle), encoded(outputs), id),
                )
        return await self.status(id, actor)

    def refuse(self, id, actor):
        r = self.read(id)
        role = self.role(json.loads(r["quote"]), actor)
        with closing(self.db()) as db, db:
            if (
                db.execute(
                    "UPDATE holder_gift SET state='declined' WHERE id=? AND state='awaiting_signatures' AND "
                    + role
                    + "_sig IS NULL",
                    (id,),
                ).rowcount
                != 1
            ):
                raise ValueError(
                    "The participant already signed or this transfer is closed."
                )
        return {"id": id, "state": "declined"}

    async def submit(self, id, actor):
        s = await self.status(id, actor)
        if s["state"] == "confirmed":
            return s
        if s["state"] not in ("ready_to_submit", "submitted"):
            raise ValueError("Both signatures and a current review are required.")
        r = self.read(id)
        await self.current(r)
        tx = SpendBundle.from_bytes(r["bundle"])
        q = s["summary"]
        await self.chain.push(
            tx, 0, q["expiresAt"],
            before_broadcast=lambda: self.chain.native_only(q["deedId"], q["generationId"]),
        )
        with closing(self.db()) as d, d:
            d.execute(
                "UPDATE holder_gift SET state='submitted' WHERE id=? AND state='ready_to_submit'",
                (id,),
            )
        return await self.status(id, actor)
