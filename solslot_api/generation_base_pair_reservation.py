"""One Testnet-only Base pair. Buyer access, signing and submission are separate entry points."""

from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
import json
import sqlite3
from types import SimpleNamespace

from chia_rs import AugSchemeMPL, G1Element, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from pydantic import Field, model_validator
from solslot_puzzles.payment_artifacts_v3 import (
    build_evm_test_usd_purchase_artifact_v3,
    build_purchase_batch_v1,
)
from solslot_puzzles.property_registry_driver import canonicalise_property_id
from solslot_puzzles.sepolia_primary_payment import USDC_TEST_ASSETS
from solslot_puzzles.vault_driver import DEFAULT_IDENTITY_ATTEST_ROOT, puzzle_hash_for_p2_vault

from .generation_coin_evidence import read_confirmed_coin
from .generation_companion_base_inventory import COLLECTION, PAYER, VAULT, verified_base_inventory, h
from .generation_companion_pair import read_companion_pair
from .generation_customer_purchase_validators import reservation_messages
from .generation_customer_stripe_order import original_reservation
from .generation_execution import Hash, Model
from .generation_registry_evidence import _spend
from .generation_sols_batch_execution import unspent
from .inventory_extension_chain import verify_signature

ESCROW = "0x1cecc8476a3f582e94fbffa0becd10487b284f8c"
TOKEN = "0x" + USDC_TEST_ASSETS[84532].hex()[-40:]
INDICES = (0, 1)


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def digest(value):
    return bytes32(sha256(encode(value).encode()).digest())


class PairGrant(Model):
    host_generation: Hash
    mint_generation: Hash
    mint: Hash
    registration_hash: str = Field(pattern="^[a-f0-9]{64}$")
    owner: str = Field(pattern="^0x[a-f0-9]{96}$")
    vault_input: Hash
    root: Hash
    deeds: tuple[Hash, Hash]
    inputs: tuple[Hash, Hash]
    from_time: int = Field(strict=True, gt=0)
    expires: int = Field(strict=True, gt=0)

    @model_validator(mode="after")
    def exact(self):
        if (
            not 0 < self.expires - self.from_time <= 7200
            or self.mint_generation == self.host_generation
            or len(set(self.deeds)) != 2
            or len(set(self.inputs)) != 2
            or self.deeds != tuple(sorted(self.deeds))
            or self.root in (h(DEFAULT_IDENTITY_ATTEST_ROOT), h(bytes32.zeros))
        ):
            raise ValueError("Invalid one-order Base Testnet grant")
        return self

    @property
    def commitment(self):
        return h(
            digest(
                [
                    "solslot.base-sepolia-one-pair.v1",
                    VAULT,
                    PAYER,
                    ESCROW,
                    TOKEN,
                    self.model_dump(mode="json"),
                ]
            )
        )


@dataclass(frozen=True)
class PreparedPair:
    review: dict
    unsigned: SpendBundle
    roster: tuple
    messages: tuple


class PairJournal:
    """Dedicated one-row state per pilot. Different grants or signed bytes can never replace it."""

    def __init__(self, path, grant):
        self.path = str(path)
        self.grant = grant.commitment
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS base_pair_scope(id INTEGER PRIMARY KEY CHECK(id=1), grant TEXT NOT NULL)"
            )
            db.execute("INSERT OR IGNORE INTO base_pair_scope VALUES (1,?)", (self.grant,))
            if db.execute("SELECT grant FROM base_pair_scope").fetchone() != (self.grant,):
                raise ValueError("Base reservation journal belongs to another grant")
            db.execute(
                "CREATE TABLE IF NOT EXISTS base_pair_order(id INTEGER PRIMARY KEY CHECK(id=1), "
                "review TEXT NOT NULL, unsigned BLOB NOT NULL, signed BLOB)"
            )

    def read(self):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT review,unsigned,signed FROM base_pair_order WHERE id=1").fetchone()
        return (json.loads(row[0]), bytes(row[1]), None if row[2] is None else bytes(row[2])) if row else None

    def save(self, prepared, signed=None):
        review, raw = encode(prepared.review), bytes(prepared.unsigned)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO base_pair_order VALUES (1,?,?,NULL)", (review, raw))
            existing = db.execute("SELECT review,unsigned,signed FROM base_pair_order WHERE id=1").fetchone()
            if existing[:2] != (review, raw):
                raise ValueError("Original Base pair review changed")
            if signed is not None:
                data = bytes(signed)
                if existing[2] not in (None, data):
                    raise ValueError("Original Base pair signature changed")
                db.execute("UPDATE base_pair_order SET signed=? WHERE id=1", (data,))


class BasePairReservation:
    """A host must explicitly supply a reviewed grant, separate journal, primary, and trusted vault observer."""

    def __init__(self, *, settings, grant, journal, provider, observe_vault, clock):
        self.settings = settings
        self.grant = grant
        self.journal = journal
        self.provider = provider
        self.observe_vault = observe_vault
        self.clock = clock
        if (
            settings.network != "testnet11"
            or settings.deployment_generation_id != grant.host_generation
            or settings.generation_companion_pair_sha256 != grant.registration_hash
            or journal.grant != grant.commitment
        ):
            raise ValueError("Base pair host and grant disagree")

    def check_owner(self, snapshot):
        v = snapshot["vault"]
        if (
            snapshot["network"] != "testnet11"
            or snapshot["generationId"] != self.grant.host_generation
            or snapshot["authType"] != "chia_bls"
            or snapshot["owner"].lower() != self.grant.owner
            or v["vaultLauncherId"] != VAULT
        ):
            raise ValueError("Base pair belongs to another owner")

    def check_live(self, snapshot):
        self.check_owner(snapshot)
        if (
            not self.grant.from_time <= int(self.clock()) < self.grant.expires
            or snapshot["vault"]["currentCoinId"] != self.grant.vault_input
            or snapshot["vault"]["identityVerified"] is not True
            or snapshot["vault"]["identityAttestRoot"] != self.grant.root
            or self.settings.generation_companion_pair_sha256 != self.grant.registration_hash
        ):
            raise ValueError("Base pair vault or hold window changed")

    async def synced_height(self):
        if (await self.provider.get_network_info_primary()).get("network_name") != "testnet11":
            raise ValueError("The Base hold observer is reading another Chia network")
        state = (await self.provider.get_blockchain_state_primary())["blockchain_state"]
        height = state["peak"]["height"]
        if (
            type(height) is not int
            or height < 1
            or state["sync"]["synced"] is not True
            or state["sync"].get("sync_mode")
        ):
            raise ValueError("The Base hold needs a synced primary node")
        return height

    async def edition(self, snapshot):
        """Supply the current buyer drawer with this vault's sealed companion edition."""
        self.check_owner(snapshot)
        if self.journal.read() is None:
            self.check_live(snapshot)
        pair = await read_companion_pair(self.settings, snapshot, self.provider)
        if (
            pair is None
            or h(pair.mint.generation) != self.grant.mint_generation
            or h(pair.mint.launcher_id) != self.grant.mint
        ):
            raise ValueError("The private companion edition is unavailable")
        rows = sorted((item for _, _, item in pair.entries), key=lambda item: item.terms.deed_launcher_id)
        if (
            tuple(h(item.terms.deed_launcher_id) for item in rows) != self.grant.deeds
            or tuple(h(item.coin.name()) for item in rows) != self.grant.inputs
        ):
            raise ValueError("The private companion deed inputs changed")
        native = pair.entries[0][0]
        return {
            "schema": "solslot.base-pair-edition.v1",
            "network": "testnet11",
            "generationId": self.grant.host_generation,
            "issuerGeneration": self.grant.mint_generation,
            "vaultLauncherId": VAULT,
            "collectionCode": COLLECTION,
            "editionHash": h(native.commitment),
            "metadataRoot": h(native.metadata_root),
            "canonicalMetadata": pair.metadata,
            "inventory": [
                {"launcherId": h(item.terms.deed_launcher_id), "coinId": h(item.coin.name())} for item in rows
            ],
        }

    async def reconstruct(self):
        snap = await self.observe_vault()
        self.check_live(snap)
        vault_record = read_confirmed_coin(
            await self.provider.get_coin_record_by_name_primary(self.grant.vault_input),
            bytes32.from_hexstr(self.grant.vault_input),
        )
        peak = await self.synced_height()
        if (
            vault_record.confirmed_height > peak
            or vault_record.spent_height
            or h(vault_record.coin.puzzle_hash) != snap["vault"]["currentPuzzleHash"]
        ):
            raise ValueError("Verified receiving vault coin changed")
        pair, before = await verified_base_inventory(self.settings, snap, self.provider)
        if (
            h(pair.mint.generation) != self.grant.mint_generation
            or h(pair.mint.launcher_id) != self.grant.mint
            or any(row["confirmedHeight"] > peak for row in before["items"])
            or before["payer"] != PAYER
            or before["token"] != TOKEN
        ):
            raise ValueError("Mint or payment coordinates changed")
        entries = sorted((row for _, _, row in pair.entries), key=lambda row: row.terms.deed_launcher_id)
        if (
            tuple(h(row.terms.deed_launcher_id) for row in entries) != self.grant.deeds
            or tuple(h(row.coin.name()) for row in entries) != self.grant.inputs
        ):
            raise ValueError("The two reviewed original inputs are required")
        vault = bytes32.from_hexstr(VAULT)
        artifacts = []
        spends = []
        messages = []
        held = []
        for item in entries:
            t = item.terms
            q = build_evm_test_usd_purchase_artifact_v3(
                network="testnet11",
                chain_id=84532,
                token_asset_id=USDC_TEST_ASSETS[84532],
                collection_id=canonicalise_property_id(COLLECTION),
                deed_launcher_id=t.deed_launcher_id,
                metadata_root=t.metadata_root,
                metadata_anchor_id=t.metadata_anchor_id,
                share_ppm=t.share_ppm,
                base_usd_amount_minor=t.base_amount_minor,
                technology_fee_bps=t.technology_fee_bps,
                protocol_treasury_puzzle_hash=t.protocol_treasury_puzzle_hash,
                vault_launcher_id=vault,
                vault_p2_puzzle_hash=puzzle_hash_for_p2_vault(vault),
                zkpassport_root=bytes32.from_hexstr(self.grant.root),
                authorization_nonce=digest([self.grant.commitment, "buyer authorization"]),
                authorization_expires_at=self.grant.expires,
                quote_expires_at=self.grant.expires,
            )
            if q.rail_amount != 500_000 or q.rail_asset_decimals != 6:
                raise ValueError("Base price changed")
            tr = original_reservation(item, q, INDICES)
            check = SimpleNamespace(available_coin_id=h(item.coin.name()), signer_indices=INDICES)
            messages.append(
                reservation_messages(check, tr, t, pair.mint.validator_pubkeys, inventory_version=5)
            )
            artifacts.append(q)
            spends.append(tr.spend)
            held.append(h(tr.reserved_coin.name()))
        batch = build_purchase_batch_v1(
            artifacts=artifacts, batch_nonce=digest([self.grant.commitment, "batch"])
        )
        review = dict(
            schema="solslot.base-pair-reservation.v1",
            network="testnet11",
            generationId=self.grant.host_generation,
            editionHash=h(pair.entries[0][0].commitment),
            grantHash=self.grant.commitment,
            issuerGeneration=self.grant.mint_generation,
            issuer=self.grant.mint,
            chainId=84532,
            token=TOKEN,
            payer=PAYER,
            escrow=ESCROW,
            amountAtomic="1000000",
            decimals=6,
            vaultLauncherId=VAULT,
            destinationPuzzleHash=h(puzzle_hash_for_p2_vault(vault)),
            collectionId=h(canonicalise_property_id(COLLECTION)),
            deedLauncherIds=list(self.grant.deeds),
            availableCoinIds=list(self.grant.inputs),
            reservedCoinIds=held,
            purchaseId=h(batch.purchase_id),
            batchHash=h(batch.batch_hash),
            expiresAt=self.grant.expires,
        )
        review["reviewHash"] = h(digest(review))
        await pair.require_same_tip(self.provider)
        for item in entries:
            await unspent(self.provider, item.coin)
        await unspent(self.provider, vault_record.coin)
        self.check_live(await self.observe_vault())
        return PreparedPair(
            review, SpendBundle(spends, G2Element()), tuple(pair.mint.validator_pubkeys), tuple(messages)
        )

    async def status(self, snapshot):
        self.check_owner(snapshot)
        row = self.journal.read()
        if row is None:
            self.check_live(snapshot)
            prepared = await self.reconstruct()
            return self.public(prepared.review, "REVIEW", None)
        review, raw, signed = row
        if (
            review["deedLauncherIds"] != list(self.grant.deeds)
            or review["availableCoinIds"] != list(self.grant.inputs)
            or review["vaultLauncherId"] != VAULT
            or review["payer"] != PAYER
            or review["escrow"] != ESCROW
            or review["token"] != TOKEN
            or review["grantHash"] != self.grant.commitment
            or review["reviewHash"] != h(digest({k: v for k, v in review.items() if k != "reviewHash"}))
        ):
            raise ValueError("Saved Base hold changed")
        if signed is None:
            stage = "AWAITING_VALIDATORS" if int(self.clock()) < self.grant.expires else "REVIEW_EXPIRED"
            return self.public(review, stage, None)
        bundle = SpendBundle.from_bytes(signed)
        if (
            tuple(h(x.coin.name()) for x in bundle.coin_spends) != self.grant.inputs
            or bytes(SpendBundle(bundle.coin_spends, G2Element())) != raw
        ):
            raise ValueError("Saved Base bundle changed")
        verify_signature(bundle, "testnet11")
        heights = []
        released = False
        for spend, output in zip(bundle.coin_spends, review["reservedCoinIds"], strict=True):
            coin = spend.coin
            parent = read_confirmed_coin(
                await self.provider.get_coin_record_by_name_primary(h(coin.name())), coin.name()
            )
            if not parent.spent_height:
                continue
            observed = _spend(
                await self.provider.get_puzzle_and_solution_primary(h(coin.name()), parent.spent_height), coin
            )
            if observed != spend:
                raise ValueError("Base reservation input spent by another transaction")
            coin_id = bytes32.from_hexstr(output)
            child = read_confirmed_coin(await self.provider.get_coin_record_by_name_primary(output), coin_id)
            if (
                child.coin.parent_coin_info != coin.name()
                or child.coin.amount != 1
                or child.confirmed_height != parent.spent_height
            ):
                raise ValueError("Base hold height changed")
            heights.append(child.confirmed_height)
            released |= bool(child.spent_height)
        height = await self.synced_height()
        if not heights:
            return self.public(
                review,
                "SIGNED" if int(self.clock()) < self.grant.expires else "EXPIRED_UNCONFIRMED",
                h(bundle.name()),
            )
        if len(heights) != 2 or len(set(heights)) != 1:
            raise ValueError("The two Base holds are not in one confirmed block")
        if height < heights[0]:
            raise ValueError("Unsynced Base hold observation")
        if released:
            stage = "HOLD_SPENT"
        elif int(self.clock()) >= self.grant.expires:
            stage = "EXPIRED_HELD"
        else:
            stage = "HELD" if height - heights[0] + 1 >= 3 else "CONFIRMING"
        return self.public(review, stage, h(bundle.name()), heights[0])

    @staticmethod
    def public(review, stage, tx, height=None):
        return {
            **review,
            "stage": stage,
            "transactionId": tx,
            "confirmationHeight": height,
            "paymentEnabled": False,
        }

    async def begin(self, snapshot, expected):
        self.check_owner(snapshot)
        row = self.journal.read()
        if row:
            if row[0]["reviewHash"] != expected:
                raise ValueError("Recover the original Base checkout")
            return await self.status(snapshot)
        self.check_live(snapshot)
        prepared = await self.reconstruct()
        if prepared.review["reviewHash"] != expected:
            raise ValueError("Review the current Base checkout")
        self.journal.save(prepared)
        return self.public(prepared.review, "AWAITING_VALIDATORS", None)

    async def validate(self, review, slot, sign):
        """Called by isolated validators with their own grant, chain observer and fixed-purpose signer."""
        if type(slot) is not int or slot not in INDICES:
            raise ValueError("Wrong Base validator")
        expected = await self.reconstruct()
        if expected.review != review:
            raise ValueError("Base validator independently rejected the reservation")
        result = await sign(tuple(row[slot] for row in expected.messages))
        pk = G1Element.from_bytes(expected.roster[slot])
        if not AugSchemeMPL.aggregate_verify([pk, pk], [r[slot] for r in expected.messages], result):
            raise ValueError("Wrong Base validator signature")
        self.check_live(await self.observe_vault())
        return result

    async def worker_once(self, snapshot, validators, submit):
        """Persists exact signed bytes before a send. An uncertain send can only replay those bytes."""
        current = await self.status(snapshot)
        if current["stage"] not in ("AWAITING_VALIDATORS", "SIGNED"):
            return current
        if current["stage"] == "AWAITING_VALIDATORS":
            prepared = await self.reconstruct()
            if prepared.review != self.journal.read()[0]:
                raise ValueError("Saved Base review changed")
            signatures = [await validators[i](prepared.review) for i in INDICES]
            signed = SpendBundle(prepared.unsigned.coin_spends, AugSchemeMPL.aggregate(signatures))
            verify_signature(signed, "testnet11")
            self.check_live(await self.observe_vault())
            self.journal.save(prepared, signed)
        self.check_live(await self.observe_vault())
        current = await self.status(snapshot)
        if current["stage"] == "SIGNED":
            fresh = await self.reconstruct()
            saved_review, raw, signed = self.journal.read()
            if fresh.review != saved_review or bytes(fresh.unsigned) != raw:
                raise ValueError("Refresh the original Base reservation inputs")
            await submit(SpendBundle.from_bytes(signed))
        return await self.status(snapshot)
