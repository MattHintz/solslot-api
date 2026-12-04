"""Private, recoverable journal. Seal before any submission; observations never submit."""

import hashlib, json, sqlite3, secrets
from contextlib import contextmanager
from pathlib import Path
from chia.consensus.condition_tools import (
    conditions_dict_for_solution,
    pkm_pairs_for_conditions_dict,
)
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import CoinSpend
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import puzzle_for_pk
from chia.wallet.trading.offer import Offer
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import G1Element, G2Element, AugSchemeMPL
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.holder_resale import (
    Terms,
    wallet_puzzle,
    cancel_spend,
    cancel_fee_spend,
    seller_identity,
    seller_review,
    prepare,
    vault_fields,
)
from .secondary_chain import h, PaidSaleProgramUnavailable
from .verified_peer_purchase_evidence import FiatDeedRestricted, PurchaseEvidenceUnavailable
from .paid_sale_expiry import expired_unspent

canon = lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"))
digest = lambda x: "0x" + hashlib.sha256(canon(x).encode()).hexdigest()
ZERO = {"list": False, "publish": False, "take": False, "cancel": False}


def wire(spend):
    j = spend.to_json_dict()
    j["coin"]["amount"] = str(j["coin"]["amount"])
    return j


def exact_import(value, expected, *, signed_payload=False):
    """Compare canonical signed bytes. Never decompress more than this known reviewed offer."""
    if not isinstance(value, str) or not value or len(value) > 4_000_002:
        raise ValueError("invalid offer size")
    if value.startswith("offer1"):
        import zlib
        from chia.util.bech32m import bech32_decode, convertbits
        from chia.wallet.util.puzzle_compression import ZDICT, zdict_for_version

        if len(value) > 2 * len(expected) + 128:
            raise ValueError("offer exceeds this review")
        hrp, body = bech32_decode(value, max_length=len(value))
        if hrp != "offer" or body is None:
            raise ValueError("invalid Chia offer checksum")
        bits = convertbits(body, 5, 8, False)
        if bits is None:
            raise ValueError("invalid Chia offer padding")
        data = bytes(bits)
        if len(data)!=len(expected) or data!=expected and not signed_payload:
            v = int.from_bytes(data[:2], "big")
            if len(data) < 3 or v > len(ZDICT):
                raise ValueError("unsupported Chia offer encoding")
            try:
                obj = zlib.decompressobj(zdict=zdict_for_version(v))
                data = obj.decompress(data[2:], len(expected) + 1)
                if not obj.eof or obj.unused_data or obj.unconsumed_tail:
                    raise ValueError("invalid offer length")
            except zlib.error as e:
                raise ValueError("invalid compressed offer") from e
    else:
        if len(value.removeprefix("0x")) != 2 * len(expected):
            raise ValueError("original buyer offer has the wrong length")
        data = bytes.fromhex(value.removeprefix("0x"))
    if len(data)!=len(expected):raise ValueError("unexpected signed offer length")
    if not signed_payload and data != expected:
        raise ValueError("original buyer offer differs from wallet review")
    return data


def signature(pieces, domain, raw):
    sig = G2Element.from_bytes(bytes.fromhex(raw.removeprefix("0x")))
    pairs = [
        pair
        for spend in pieces
        for pair in pkm_pairs_for_conditions_dict(
            conditions_dict_for_solution(
                spend.puzzle_reveal, spend.solution, 1_500_000_000
            ),
            spend.coin,
            domain,
        )
    ]
    if (
        not pairs
        or sig == G2Element()
        or not AugSchemeMPL.aggregate_verify(
            [pk for pk, _ in pairs], [m for _, m in pairs], sig
        )
    ):
        raise ValueError("wallet signature does not match this exact review")
    return sig


class SalesClosed(RuntimeError):
    def __init__(self):
        super().__init__("New verified resales are closed. Your saved receipt is still available.")


class Stale(ValueError):
    pass


class Market:
    def __init__(self, path, chain):
        self.path, self.chain = Path(path), chain
        with self.db() as d:
            d.executescript("""
        CREATE TABLE IF NOT EXISTS sale(id TEXT PRIMARY KEY, body TEXT NOT NULL, status TEXT NOT NULL,
          maker_sig TEXT, buyer TEXT, bundle BLOB, outputs TEXT, height INTEGER, original_offer BLOB, final_review TEXT);
        CREATE UNIQUE INDEX IF NOT EXISTS sale_active ON sale(json_extract(body,'$.seller_vault'))
          WHERE status IN ('DRAFT','OPEN','SUBMISSION_PENDING','CANCEL_PENDING','SUBMITTED','CANCEL_SUBMITTED');
        CREATE INDEX IF NOT EXISTS sale_history_seller ON sale(json_extract(body,'$.generation'),json_extract(body,'$.seller_vault'));
        CREATE INDEX IF NOT EXISTS sale_history_buyer ON sale(json_extract(body,'$.generation'),buyer);
        CREATE TABLE IF NOT EXISTS review(id TEXT PRIMARY KEY, listing TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
          payload TEXT NOT NULL, accepted TEXT);
        CREATE INDEX IF NOT EXISTS reviews_by_listing ON review(listing, actor);
        CREATE TABLE IF NOT EXISTS sale_expired_take(listing TEXT PRIMARY KEY, review_id TEXT NOT NULL,
          buyer TEXT NOT NULL, original_bundle BLOB NOT NULL, outputs TEXT NOT NULL,
          original_offer BLOB NOT NULL, proof TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sale_portable(listing TEXT PRIMARY KEY, maker_offer BLOB NOT NULL, matched_offer BLOB NOT NULL);
        """)

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def row(self, lid):
        with self.db() as db:
            r = db.execute("SELECT * FROM sale WHERE id=?", (lid,)).fetchone()
        if r is None:
            raise KeyError("listing unavailable")
        return dict(r)

    def expire(self):
        with self.db() as d:
            d.execute(
                "UPDATE sale SET status='EXPIRED' WHERE status IN ('DRAFT','OPEN') AND json_extract(body,'$.expires_at')<=?",
                (self.chain.clock(),),
            )

    def view(self, r, actor=None):
        b = json.loads(r["body"])
        status = r["status"]
        return dict(
            listing_id=r["id"],
            deed_id=b["deed_id"],
            seller_vault=b["seller_vault"],
            asset="TXCH",
            price_mojos=b["price_mojos"],
            expires_at=b["expires_at"],
            status=status,
            buyer_vault=r["buyer"]
            if actor in (r["buyer"], b["seller_vault"])
            else None,
            receipt=(
                {
                    "tx_id": h(WalletSpendBundle.from_bytes(r["bundle"]).name()),
                    "confirmed_height": r["height"],
                }
                if r["bundle"]
                else None
            ),
        )

    async def availability(self):
        try:
            generation = await self.chain.ready()
            if generation:
                self.chain.native_only(None, h(generation))
                return "ready"
        except PaidSaleProgramUnavailable:
            return "sale_program_unavailable"
        except PurchaseEvidenceUnavailable:
            return "purchase_records_unavailable"
        except (ValueError, OSError, RuntimeError, TimeoutError):
            pass
        return "temporarily_unavailable"

    @staticmethod
    def capabilities(state):
        return {key:state == "ready" or key == "cancel" and state == "purchase_records_unavailable" for key in ZERO}

    async def caps(self):
        return self.capabilities(await self.availability())

    async def expired_purchase(self, r):
        if r["status"] not in ("SUBMISSION_PENDING","SUBMITTED") or not r["final_review"] or not r["bundle"]:
            return None
        with self.db() as d:
            old = d.execute("SELECT payload FROM review WHERE id=? AND listing=? AND actor=? AND action='take' AND accepted IS NOT NULL",
                            (r["final_review"],r["id"],r["buyer"])).fetchone()
        if old is None: return None
        deadline = json.loads(old[0])["data"]["expires_at"]
        if not isinstance(deadline,int) or deadline < 1 or self.chain.clock() < deadline: return None
        return await expired_unspent(self.chain.runtime.provider, WalletSpendBundle.from_bytes(r["bundle"]), deadline)

    @staticmethod
    def archive_expired_purchase(db, r, proof):
        db.execute("INSERT INTO sale_expired_take VALUES(?,?,?,?,?,?,?)",
                   (r["id"],r["final_review"],r["buyer"],r["bundle"],r["outputs"],r["original_offer"],canon(proof)))

    def archived_purchase(self, lid):
        with self.db() as d:
            old=d.execute("SELECT review_id,original_bundle,proof FROM sale_expired_take WHERE listing=?", (lid,)).fetchone()
        if old is None: return None
        proof=json.loads(old["proof"])
        return dict(tx_id=h(WalletSpendBundle.from_bytes(old["original_bundle"]).name()),review_id=old["review_id"],
                    status="EXPIRED_UNSPENT",checked_height=proof["checked_height"],deadline=proof["deadline"])

    async def detail(self, lid, actor=None):
        self.expire()
        r = self.row(lid)
        b = json.loads(r["body"])
        if (r["status"] == "DRAFT" or (r["status"] in ("EXPIRED", "STALE") and not r["maker_sig"])) and actor != b["seller_vault"]:
            raise KeyError("listing unavailable")
        if r["status"] in (
            "SUBMISSION_PENDING",
            "CANCEL_PENDING",
            "SUBMITTED",
            "CANCEL_SUBMITTED",
            "CONFIRMED",
            "CANCELLED",
        ):
            seen = await self.chain.height(
                WalletSpendBundle.from_bytes(r["bundle"]), json.loads(r["outputs"])
            )
            prev = r["status"]
            is_cancel = prev in ("CANCEL_PENDING", "CANCEL_SUBMITTED", "CANCELLED")
            status = (
                ("CANCELLED" if is_cancel else "CONFIRMED")
                if seen
                else (
                    ("CANCEL_PENDING" if is_cancel else "SUBMISSION_PENDING")
                    if prev in ("CANCELLED", "CONFIRMED")
                    else prev
                )
            )
            # Concurrent observers may make progress during these RPC calls.
            with self.db() as d:
                d.execute(
                    "UPDATE sale SET status=?,height=? WHERE id=? AND bundle=? AND status=?",
                    (status, seen, lid, r["bundle"], prev),
                )
            r = self.row(lid)
        elif r["status"] in ("DRAFT", "OPEN"):
            # Holders keep the original receipt and may revoke an excluded offer.
            # Public discovery, including a previously copied URL, is gated afresh.
            if actor != b["seller_vault"]:
                self.chain.native_only(b["deed_id"], b["generation"])
            src = await self.chain.vault(b["seller_vault"])
            if h(src.coin.name()) != b["seller_coin"]:
                with self.db() as d:
                    d.execute(
                        "UPDATE sale SET status='STALE' WHERE id=? AND status IN ('OPEN','DRAFT')",
                        (lid,),
                    )
                r = self.row(lid)
        next_cancel = False
        if (actor is not None and actor in (b["seller_vault"], r["buyer"]) and r["status"] in ("SUBMISSION_PENDING","SUBMITTED")):
            try:
                expired = await self.expired_purchase(r)
            except (ValueError, RuntimeError, OSError, TimeoutError):
                expired = None
            if expired and expired["checked_at"] >= b["expires_at"]:
                # Both the matched buyer file and original seller authorization
                # have expired on the same checked primary chain. No new spend is needed.
                with self.db() as d:
                    d.execute("BEGIN IMMEDIATE")
                    changed=d.execute("UPDATE sale SET status='EXPIRED',height=NULL WHERE id=? AND status=? AND bundle=?",
                                      (lid,r["status"],r["bundle"]))
                    if changed.rowcount == 1: self.archive_expired_purchase(d,r,expired)
                r=self.row(lid)
            elif expired and actor == b["seller_vault"] and b["expires_at"] > self.chain.clock():
                next_cancel = True
        result = self.view(r, actor)
        if next_cancel: result["canCancelExpiredTake"] = True
        if actor in (b["seller_vault"],r["buyer"]) and actor is not None:
            old = self.archived_purchase(lid)
            if old is not None: result["previousPurchaseReceipt"] = old
        if actor == b["seller_vault"] and r["status"] in ("DRAFT", "OPEN"):
            try:
                self.chain.native_only(b["deed_id"], b["generation"])
            except (FiatDeedRestricted, PurchaseEvidenceUnavailable) as exc:
                result["saleRestriction"] = exc.code
        return result

    async def book(self):
        self.expire()
        with self.db() as db:
            ids = [
                r[0]
                for r in db.execute(
                    "SELECT id FROM sale WHERE status='OPEN' ORDER BY rowid DESC LIMIT 51"
                )
            ]
        # Avoid unbounded chain calls on a public listing feed. Thirty-two open records
        # are a server-enforced draft cap; every take independently rechecks both vaults.
        availability = await self.availability()
        visible = []
        if availability == "ready" and ids:
            generation = h(await self.chain.ready())
            candidates = [(r, json.loads(r["body"])) for lid in ids[:32] for r in (self.row(lid),) if r["status"] == "OPEN"]
            candidates = [(r,b) for r,b in candidates if b["generation"] == generation]
            try:
                held = self.chain.restricted((b["deed_id"] for _,b in candidates), generation)
                visible = [self.view(r) for r,b in candidates if b["deed_id"] not in held]
            except PurchaseEvidenceUnavailable:
                availability = "purchase_records_unavailable"
        return {"listings":visible,"availability":availability,"capabilities":self.capabilities(availability)}

    def history(self, actor, generation, *, limit=50):
        """Private saved sale receipts. Opening a receipt independently checks its chain state."""
        with self.db() as d:
            rows = d.execute("""
                SELECT id,body,status,buyer,bundle,height FROM sale
                WHERE json_extract(body,'$.generation')=?
                  AND (json_extract(body,'$.seller_vault')=? OR buyer=?)
                ORDER BY rowid DESC LIMIT ?
            """, (generation, actor, actor, limit + 1)).fetchall()
        return dict(network="testnet11", generationId=generation, vaultId=actor,
                    listings=[self.view(r, actor) for r in rows[:limit]], hasMore=len(rows)>limit)

    async def actor(self, snap):
        if (
            snap["network"] != "testnet11"
            or snap["authType"] != "chia_bls"
            or snap["vault"]["identityVerified"] is not True
        ):
            raise PermissionError("verified Testnet Chia owner required")
        if h(await self.chain.ready()) != snap["generationId"]:
            raise ValueError("generation changed")
        who = snap["vault"]["vaultLauncherId"]
        v = await self.chain.vault(who)
        f = vault_fields(v)
        if (
            h(f[1].as_atom()) != snap["ownerPublicKey"].lower()
            or h(v.coin.name()) != snap["vault"]["currentCoinId"]
        ):
            raise PermissionError("the connected vault owner or tip changed")
        return who, v, G1Element.from_bytes(f[1].as_atom())

    async def create(
        self, snap, deed_id, asset, price_mojos, expires_at, payout_puzzle_hash=None
    ):
        who, v, pk = await self.actor(snap)
        now = self.chain.clock()
        self.expire()
        if asset != "TXCH" or not now < expires_at <= now + 604800:
            raise ValueError("listing must expire within seven days")
        if (
            not isinstance(price_mojos, str)
            or not price_mojos.isascii()
            or not price_mojos.isdecimal()
            or str(int(price_mojos)) != price_mojos
        ):
            raise ValueError("invalid mojos")
        self.chain.native_only(deed_id, snap["generationId"])
        deed = await self.chain.deed(deed_id, v)
        payee = (
            puzzle_for_pk(pk).get_tree_hash()
            if payout_puzzle_hash is None
            else wallet_puzzle(
                pk, bytes32.from_hexstr(payout_puzzle_hash)
            ).get_tree_hash()
        )
        nonce = bytes32(secrets.token_bytes(32))
        terms = Terms(payee, int(price_mojos), expires_at, nonce)
        lid = h(seller_identity(v, deed, terms))
        b = dict(
            seller_vault=who,
            seller_coin=h(v.coin.name()),
            deed_id=h(deed.launcher_id),
            deed_coin=h(deed.coin.name()),
            price_mojos=price_mojos,
            expires_at=expires_at,
            payee=h(payee),
            nonce=h(nonce),
            generation=snap["generationId"],
        )
        self.chain.native_only(b["deed_id"], b["generation"])
        with self.db() as d:
            d.execute("BEGIN IMMEDIATE")
            existing = d.execute(
                "SELECT * FROM sale WHERE json_extract(body,'$.seller_vault')=? AND status IN ('DRAFT','OPEN','SUBMISSION_PENDING','CANCEL_PENDING','SUBMITTED','CANCEL_SUBMITTED')",
                (who,),
            ).fetchone()
            if existing:
                old = json.loads(existing["body"])
                if all(old[k] == b[k] for k in b if k != "nonce"):
                    return self.view(existing, who)
                raise ValueError(
                    "finish or cancel the existing listing tied to this vault coin"
                )
            if (
                d.execute(
                    "SELECT count(*) FROM sale WHERE status IN ('DRAFT','OPEN')"
                ).fetchone()[0]
                >= 32
            ):
                raise ValueError("private pilot listing capacity reached")
            d.execute(
                "INSERT INTO sale(id,body,status) VALUES(?,?,'DRAFT')", (lid, canon(b))
            )
        return self.view(self.row(lid), who)

    async def material(self, snap, lid, action, fee, *, ts=None, coin_id=None):
        who, own, pk = await self.actor(snap)
        r = self.row(lid)
        b = json.loads(r["body"])
        now = self.chain.clock()
        if (
            action not in ("publish", "take", "cancel")
            or b["generation"] != snap["generationId"]
        ):
            raise ValueError("wrong action or generation")
        if (
            action == "take"
            and who == b["seller_vault"]
            or action != "take"
            and who != b["seller_vault"]
        ):
            raise PermissionError("wrong wallet for this action")
        if action != "cancel":
            self.chain.native_only(b["deed_id"], b["generation"])
        expected = {
            "publish": ("DRAFT",),
            "take": ("OPEN",),
            "cancel": ("OPEN", "DRAFT"),
        }[action]
        restoring = action == "cancel" and r["status"] in ("SUBMISSION_PENDING","SUBMITTED")
        if (r["status"] not in expected and not restoring) or now >= b["expires_at"]:
            raise ValueError("listing is not available for this action")
        if restoring and not await self.expired_purchase(r):
            raise ValueError("The original purchase may still settle. Check its saved receipt before cancelling.")
        src = (
            own
            if who == b["seller_vault"]
            else await self.chain.vault(b["seller_vault"])
        )
        deed = await self.chain.deed(b["deed_id"], src)
        terms = Terms(
            bytes32.from_hexstr(b["payee"]),
            int(b["price_mojos"]),
            b["expires_at"],
            bytes32.from_hexstr(b["nonce"]),
        )
        if (
            h(seller_identity(src, deed, terms)) != lid
            or h(deed.coin.name()) != b["deed_coin"]
        ):
            raise Stale("listing custody has changed")
        now_ts = (
            (await self.chain.quote_time() if action in ("take", "cancel") else now)
            if ts is None
            else ts
        )
        sale = None
        change = 0
        fund_id = None
        exp = min(terms.expires, now_ts + (120 if action == "take" else 600))
        if action == "take":
            fc = await self.chain.funding(bytes(pk), terms.amount + fee, coin_id)
            sale = prepare(
                seller=src,
                buyer=own,
                deed=deed,
                terms=terms,
                now=now,
                timestamp=now_ts,
                funding_coin=fc,
                funding_public_key=pk,
                fee=fee,
            )
            pieces = [sale.receiver_spend, sale.payment_spend]
            change = sale.change
            fund_id = h(fc.name())
        else:
            if action == "publish":
                if fee:
                    raise ValueError("publishing is free")
                pieces = [seller_review(src, deed, terms)]
            else:
                pieces = [cancel_spend(src, bytes32.from_hexstr(lid), exp)]
                if fee:
                    fc = await self.chain.funding(bytes(pk), fee, coin_id)
                    fs, change = cancel_fee_spend(
                        src, bytes32.from_hexstr(lid), exp, fc, pk, fee
                    )
                    pieces.append(fs)
                    fund_id = h(fc.name())
        if now >= exp:
            raise ValueError("wallet review has expired")
        data = dict(
            action=action,
            wallet_request={
                "kind": "chia_transaction",
                "network": "testnet11",
                "purpose": action,
                "coin_spends": [wire(x) for x in pieces],
            },
            summary=dict(
                listing_id=lid,
                deed_id=b["deed_id"],
                seller_vault=b["seller_vault"],
                buyer_vault=who if sale else None,
                actor_vault=who,
                asset="TXCH",
                price_mojos=b["price_mojos"],
                fee_mojos=str(fee),
                change_mojos=str(change),
                payout_puzzle_hash=b["payee"],
                expires_at=b["expires_at"],
            ),
            expires_at=exp,
        )
        if action != "cancel":
            self.chain.native_only(b["deed_id"], b["generation"])
        return data, pieces, sale, fund_id, now_ts, r

    async def review(self, snap, lid, action, fee=0):
        data, _, _, fund, timestamp, _ = await self.material(snap, lid, action, fee)
        payload = dict(data=data, coin=fund, ts=timestamp)
        rid = digest(payload)
        who = snap["vault"]["vaultLauncherId"]
        with self.db() as d:
            d.execute(
                "DELETE FROM review WHERE accepted IS NULL AND json_extract(payload,'$.data.expires_at')<=?",
                (self.chain.clock(),),
            )
            if (
                d.execute(
                    "SELECT count(*) FROM review WHERE listing=? AND actor=? AND accepted IS NULL",
                    (lid, who),
                ).fetchone()[0]
                >= 16
            ):
                raise ValueError("too many pending reviews")
            d.execute(
                "INSERT OR IGNORE INTO review VALUES(?,?,?,?,?,NULL)",
                (rid, lid, who, action, canon(payload)),
            )
        return {"review_id": rid, **data}

    async def submit(self, snap, lid, action, rid, reply, *, sales_enabled=True):
        actor = snap["vault"]["vaultLauncherId"]
        with self.db() as d:
            old = d.execute(
                "SELECT * FROM review WHERE id=? AND listing=? AND actor=? AND action=?",
                (rid, lid, actor, action),
            ).fetchone()
        if old is None:
            raise KeyError("no matching wallet review")
        proof = digest(reply)
        if old["accepted"] is not None:
            if old["accepted"] != proof:
                raise ValueError("a different signature was already saved")
            # An earlier signer can recover their receipt, never start a later
            # participant's transaction (including a seller's later revocation).
            if self.row(lid)["final_review"] == rid:
                await self.recover(lid, sales_enabled=sales_enabled)
            return await self.detail(lid, actor)
        if not sales_enabled and action != "cancel":
            raise SalesClosed()
        p = json.loads(old["payload"])
        fee = int(p["data"]["summary"]["fee_mojos"])
        data, spends, sale, _, _, r = await self.material(
            snap, lid, action, fee, ts=p["ts"], coin_id=p["coin"]
        )
        if data != p["data"]:
            raise ValueError("saved review no longer matches current inputs")
        raw_sig=reply.get("aggregate_signature")
        if raw_sig is None:
            if action!="take" or not reply.get("offer"): raise ValueError("signed wallet response is required")
            bounded=exact_import(reply["offer"],bytes(sale.buyer_offer(G2Element())),signed_payload=True)
            native=Offer.from_bytes(bounded)
            raw_sig=h(bytes(native._bundle.aggregated_signature))
            if bytes(sale.buyer_offer(native._bundle.aggregated_signature))!=bounded:
                raise ValueError("native offer differs from the reviewed spend and buyer")
        sig=signature(spends,self.chain.signature_domain,raw_sig)
        if action != "take" and reply.get("offer") is not None:
            raise ValueError("unexpected offer on owner action")
        encoded = None
        outputs = None
        original = None
        if action == "take":
            original = bytes(sale.buyer_offer(sig))
            if reply.get("offer"):
                original = exact_import(reply["offer"], original)
            bundle = sale.settle(
                G2Element.from_bytes(bytes.fromhex(r["maker_sig"])), original, sig
            )
            (pay,) = (
                c
                for c in bundle.additions()
                if c.amount == sale.terms.amount
                and c.puzzle_hash == sale.terms.payee
                and any(
                    s.coin.puzzle_hash == Offer.ph()
                    and s.coin.name() == c.parent_coin_info
                    for s in bundle.coin_spends
                )
            )
            outputs = [
                h(sale.output.coin.name()),
                h(pay.name()),
                h(sale.receiver_tip.coin.name()),
            ]
            if sale.change:
                (change,) = (
                    c
                    for c in bundle.additions()
                    if c.parent_coin_info == sale.payment_spend.coin.name()
                    and c.puzzle_hash == sale.payment_spend.coin.puzzle_hash
                    and c.amount == sale.change
                )
                outputs.append(h(change.name()))
            encoded = bytes(bundle)
            nextstate = "SUBMISSION_PENDING"
        elif action == "cancel":
            bundle = WalletSpendBundle(spends, sig)
            children = bundle.additions()
            if (
                sum(c.amount for c in bundle.removals())
                - sum(c.amount for c in children)
                != fee
            ):
                raise ValueError("unexpected cancellation fee")
            outputs = [h(child.name()) for child in children]
            encoded = bytes(bundle)
            nextstate = "CANCEL_PENDING"
        else:
            nextstate = "OPEN"
        if action != "cancel":
            self.chain.native_only(data["summary"]["deed_id"], snap["generationId"])
        replacing = action == "cancel" and r["status"] in ("SUBMISSION_PENDING","SUBMITTED")
        prior = await self.expired_purchase(r) if replacing else None
        if replacing and not prior: raise ValueError("The original purchase could not be ruled out. Keep its receipt.")
        with self.db() as d:
            d.execute("BEGIN IMMEDIATE")
            if replacing:
                # Keep the buyer's signed offer and reviewed bundle immutable together
                # with the proof. Never make the deed public or silently reopen sales.
                self.archive_expired_purchase(d,r,prior)
            changed = d.execute(
                "UPDATE sale SET status=?,maker_sig=COALESCE(?,maker_sig),buyer=?,bundle=?,outputs=?,original_offer=?,final_review=? WHERE id=? AND status=?",
                (
                    nextstate,
                    bytes(sig).hex() if action == "publish" else None,
                    actor if sale else r["buyer"] if replacing else None,
                    encoded,
                    canon(outputs) if outputs else None,
                    original,
                    rid,
                    lid,
                    r["status"],
                ),
            )
            if changed.rowcount != 1:
                raise ValueError("another action already holds this listing")
            if action == "take":
                maker=sale.maker_offer(G2Element.from_bytes(bytes.fromhex(r["maker_sig"])))
                from solslot_puzzles.native_offer_file import aggregate_offers
                matched=aggregate_offers([maker,Offer.from_bytes(original)])
                if bytes(matched.to_valid_spend())!=encoded: raise ValueError("Matched offer differs from the saved settlement.")
                d.execute("INSERT INTO sale_portable VALUES(?,?,?)",(lid,bytes(maker),bytes(matched)))
            d.execute("UPDATE review SET accepted=? WHERE id=?", (proof, rid))
        if encoded:
            await self.recover(lid, sales_enabled=sales_enabled)
        return await self.detail(lid, actor)

    def portable(self, snap, lid, *, new_sales=True):
        r=self.row(lid);b=json.loads(r["body"]);actor=snap["vault"]["vaultLauncherId"]
        if (snap["network"]!="testnet11" or snap["generationId"]!=b["generation"]
                or actor not in (b["seller_vault"],r["buyer"])):raise PermissionError("This private record belongs to the participants.")
        if not r["maker_sig"] and not r["bundle"]: raise KeyError("No signed consent or transaction is saved.")
        cancellation = r["status"] in ("CANCEL_PENDING", "CANCEL_SUBMITTED", "CANCELLED")
        if cancellation and actor != b["seller_vault"]:
            raise PermissionError("Only the seller can export their cancellation.")
        # A cancellation may be safely sent out of band. Its original published
        # consent might still be usable until Chia includes that cancellation.
        if not cancellation:
            if not new_sales: raise SalesClosed()
            self.chain.native_only(b["deed_id"], b["generation"])
        with self.db() as db:
            proof=db.execute("SELECT payload FROM review WHERE listing=? AND action='publish' AND accepted IS NOT NULL",(lid,)).fetchone()
            files=db.execute("SELECT maker_offer,matched_offer FROM sale_portable WHERE listing=?",(lid,)).fetchone()
        out=dict(network="testnet11",listing_id=lid,status=r["status"],buyer_vault=r["buyer"],seller_vault=b["seller_vault"])
        if r["maker_sig"] and not cancellation:
            if not proof: raise KeyError("Maker consent unavailable")
            out.update(seller_consent_request=json.loads(proof[0])["data"]["wallet_request"],seller_consent_signature="0x"+r["maker_sig"])
        if r["bundle"]:
            sb=WalletSpendBundle.from_bytes(r["bundle"])
            out.update(spend_bundle=dict(coin_spends=[wire(s) for s in sb.coin_spends],aggregated_signature=h(bytes(sb.aggregated_signature))),
                       spend_bundle_hex=h(bytes(sb)),spend_bundle_id=h(sb.name()),confirmed_height=r["height"])
        if r["original_offer"] and not cancellation:
            def put(label,data):
                offer=Offer.from_bytes(data);text=offer.to_bech32()
                out.update({label:text,label+"_sha256":h(hashlib.sha256(data).digest()),label+"_text_sha256":h(hashlib.sha256(text.encode("ascii")).digest())})
                return offer
            put("original_offer",r["original_offer"])
            if files:
                put("seller_offer",files["maker_offer"])
                matched=put("matched_offer",files["matched_offer"])
                if bytes(matched.to_valid_spend())!=r["bundle"]: raise ValueError("The saved matched offer does not correspond to this transaction.")
        return out

    async def resume_signed(self, snap, lid, *, sales_enabled=True):
        r = self.row(lid)
        b = json.loads(r["body"])
        if b["generation"] != snap["generationId"] or snap["network"] != "testnet11":
            raise PermissionError("wrong generation")
        if not r["final_review"] or not r["bundle"]:
            raise ValueError("no signed transaction is saved")
        with self.db() as db:
            signed = db.execute("SELECT actor,accepted FROM review WHERE id=?", (r["final_review"],)).fetchone()
        actor = snap["vault"]["vaultLauncherId"]
        if not signed or not signed["accepted"] or signed["actor"] != actor:
            raise PermissionError("use the wallet that signed this transaction")
        await self.recover(lid, sales_enabled=sales_enabled)
        return await self.detail(lid, actor)

    async def recover(self, lid, *, sales_enabled=True):
        r = self.row(lid)
        if r["status"] not in (
            "SUBMISSION_PENDING",
            "CANCEL_PENDING",
            "SUBMITTED",
            "CANCEL_SUBMITTED",
        ):
            return
        with self.db() as d:
            p = json.loads(
                d.execute(
                    "SELECT payload FROM review WHERE id=?", (r["final_review"],)
                ).fetchone()[0]
            )["data"]
        bundle = WalletSpendBundle.from_bytes(r["bundle"])
        if await self.chain.height(bundle, json.loads(r["outputs"])):
            return
        if self.chain.clock() < p["expires_at"]:
            body=json.loads(r["body"])
            # Already confirmed and mempool-observed identical spends are read-only.
            # Before any new network submission, check the current journals again.
            def require_sale():
                if not sales_enabled:
                    raise SalesClosed()
                self.chain.native_only(body["deed_id"], body["generation"])
            guard = None if r["status"].startswith("CANCEL_") else require_sale
            if r["status"].startswith("CANCEL_"):
                with self.db() as d:
                    old = d.execute("SELECT original_bundle,proof FROM sale_expired_take WHERE listing=?", (lid,)).fetchone()
                if old is not None:
                    prior = WalletSpendBundle.from_bytes(old["original_bundle"])
                    deadline = json.loads(old["proof"])["deadline"]
                    async def recheck_revocation():
                        if not await expired_unspent(self.chain.runtime.provider,prior,deadline):
                            raise ValueError("The original purchase could not be ruled out. Keep its receipt.")
                    guard = recheck_revocation
            await self.chain.push(
                bundle, int(p["summary"]["fee_mojos"]), p["expires_at"], before_broadcast=guard,
            )
            after = (
                "CANCEL_SUBMITTED" if r["status"].startswith("CANCEL_") else "SUBMITTED"
            )
            with self.db() as d:
                d.execute(
                    "UPDATE sale SET status=? WHERE id=? AND status=? AND bundle=?",
                    (after, lid, r["status"], r["bundle"]),
                )
