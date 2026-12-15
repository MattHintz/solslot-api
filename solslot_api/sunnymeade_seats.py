"""One approved Mainnet edition. Publication only. No wallet keys or broadcast."""

from __future__ import annotations

import asyncio
from contextlib import closing, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Annotated, Callable

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from .admin_auth import AdminClaims, require_admin_jwt
from .config import Settings, get_settings
from .generation_consents import _verify_member
from .sunnymeade_readiness import HEADERS, REQUEST
from .sunnymeade_issuance import workflow as w, issuer_review as ir, mint_preflight as p
from .sunnymeade_issuance.operator import IssuanceOperator, OperatorHost, Result
from .sunnymeade_issuance.operator_auth import admin_packages, recheck, VerifiedAdmins

PATH = "/admin/generation/sunnymeade/publication"
router = APIRouter(prefix=PATH)
DEADLINE = ir.MARK[5] - 259200
SCHEMA = "solslot.sunnymeade.publication.v1"
h, require = p.h, p.require


@dataclass(frozen=True)
class Book:
    """A dedicated, private, durable database. Explicitly initialized once by the host."""

    path: Path
    source: str

    def initialize(self):
        p.digest(self.source)
        require(
            self.path.is_absolute()
            and self.path.resolve() == self.path
            and self.path.parent.stat().st_mode & 0o077 == 0,
            "private absolute path required",
        )
        os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE edition(id INTEGER PRIMARY KEY CHECK(id=1), source TEXT NOT NULL,
                    issued INTEGER, package TEXT);
                CREATE TABLE approvals(slot INTEGER PRIMARY KEY CHECK(slot IN (0,1)),
                    package TEXT NOT NULL, signature BLOB NOT NULL);
            """)
            db.execute("INSERT INTO edition VALUES (1,?,NULL,NULL)", (self.source,))

    @contextmanager
    def locked(self):
        require(
            self.path.is_absolute()
            and self.path.resolve() == self.path
            and self.path.is_file()
            and self.path.stat().st_nlink == 1
            and self.path.stat().st_mode & 0o077 == 0
            and self.path.parent.stat().st_mode & 0o077 == 0,
            "unprotected receipt book",
        )
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=2)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            (row,) = db.execute("SELECT source,issued,package FROM edition WHERE id=1")
            require(row[0] == self.source and (row[1] is None) == (row[2] is None), "book mismatch")
            entries = list(db.execute("SELECT slot,package,signature FROM approvals ORDER BY slot"))
            require(
                all(key == row[2] and key is not None and slot in (0, 1) for slot, key, _ in entries),
                "unbound approval",
            )
            yield db, row[1:], {s: sig for s, _, sig in entries}

    def status(self):
        with self.locked() as (_, current, saved):
            return current, saved


def challenge_document(record, chain):
    a, intent = record.action, record.intent
    tip, ids = a.administrator, a.identities
    root = chain.holdings.state[0].root
    gov = chain.governance.state
    require(
        h(gov.inner().get_tree_hash()) == ir.GOV
        and root.hash == intent.holdings_root
        and a.purpose == "PUBLICATION_APPROVAL"
        and a.subject == intent.proposal
        and a.target == chain.governance.current.coin.puzzle_hash
        and a.coadministrator_slot == 1
        and a.issued_at == intent.issued_at
        and gov.proposal_duration() == 259200,
        "wrong consent domain",
    )
    return dict(
        schema=SCHEMA,
        network="mainnet",
        generationId=p.GENERATION,
        collectionId=p.COLLECTION,
        kind=a.purpose,
        sourceSha256=h(intent.source_sha256),
        editionHash=h(intent.edition),
        billHash=h(intent.bill),
        proposalId=h(intent.proposal),
        issuedAt=intent.issued_at,
        expiresAt=intent.issued_at + 86400,
        openBefore=DEADLINE,
        votingSeconds=259200,
        holdingsRoot=h(root.hash),
        eligibleSupply=root.eligible,
        eligibleTotal=root.total,
        governanceNonce=gov.nonce,
        governanceInner=ir.GOV,
        governanceLauncher=h(gov.sgt.governance_launcher_id),
        targetPuzzleHash=h(a.target),
        authorityLauncherId=h(tip.launcher_id),
        authorityCoin=tip.coin.to_json_dict(),
        authorityCoinId=h(tip.coin.name()),
        authorityPuzzleHash=h(tip.coin.puzzle_hash),
        authorityInnerHash=h(tip.inner.get_tree_hash()),
        authorityDelegatedHash=h(a.delegated().get_tree_hash()),
        sourceManifestHash=h(a.authority.source_manifest_hash),
        identityCoins=[t.coin.to_json_dict() for t in ids],
        identityCustodies=[h(t.identity.custody_hash) for t in ids],
        identityPuzzles=[h(t.identity.full_puzzle_hash) for t in ids],
        identityLauncherIds=[h(t.identity.launcher_id) for t in ids],
        challenges=list(admin_packages(record)),
    )


def key_for(doc):
    return h(sha256(ir.canonical(doc)).digest())


@dataclass(frozen=True)
class Publication:
    operator: IssuanceOperator
    book: Book
    # Every caller supplies an independent, current release permit. Missing authority holds writes.
    permitted: Callable[[str, str, str], bool]

    async def handle(self, caller, action, body):
        async with asyncio.timeout(40):
            return await self._handle(caller, action, body)

    async def _handle(self, caller, action, body):
        op = self.operator
        host = op.host
        slot = caller.authority_slot
        require(
            type(slot) is int and slot in (0, 1) and caller.generation_id == p.GENERATION, "wrong actor"
        )
        require(action in ("prepare", "sign", "read"), "unknown method")
        (issued, old), _ = self.book.status()
        if action == "sign":
            require(
                old is not None
                and body.get("packageId") == old
                and set(body) == {"packageId", "signature"},
                "wrong signing package",
            )
        if action == "prepare":
            require(
                body.get("sourceSha256") == self.book.source
                and set(body) == {"sourceSha256", "billHash", "editionHash"},
                "wrong source",
            )
        if issued is None and action == "read":
            return {"stage": "UNPREPARED"}
        require(issued is not None or action == "prepare", "not prepared")
        start, primary = int(host.clock()), host.provider.primary
        raw, bound = op._edition()
        require(h(sha256(raw).digest()) == self.book.source, "unapproved source")
        record, chain, _, _ = await w._consent(raw, bound, 1, issued)
        doc = challenge_document(record, chain)
        key = key_for(doc)
        require(old is None or old == key, "package changed")
        challenge = doc["challenges"][slot]
        require(
            caller.auth_type == challenge.get("signerType", "evm")
            and caller.compressed_pubkey == challenge["publicKey"]
            and (caller.auth_type != "chia_bls" or caller.sub == "chia_bls:" + caller.compressed_pubkey),
            "wrong wallet",
        )
        digest = doc["sourceSha256"]
        if action == "prepare":
            require(
                body
                == {"sourceSha256": digest, "billHash": doc["billHash"], "editionHash": doc["editionHash"]},
                "independently checked edition required",
            )
        if action == "sign":
            require(
                set(body) == {"signature", "packageId"}
                and body["packageId"] == key
                and type(body["signature"]) is str
                and re.fullmatch(
                    r"0x(?:[\da-fA-F]{128}(?:[\da-fA-F]{2})?|[\da-fA-F]{192})", body["signature"]
                ),
                "exact package signature required",
            )
            signature = _verify_member(challenge, bytes.fromhex(body["signature"][2:]), "mainnet")
        current_raw, current = op._edition()
        require(current_raw == raw and current.seal == bound.seal, "changed independent source")
        # Final native and funding checks before acquiring the short, synchronous write lock.
        await recheck(current_raw, current, record)
        with self.book.locked() as (db, existing, signatures):
            require(existing == (issued, old), "changed edition")
            for seat, signed in signatures.items():
                require(
                    _verify_member(doc["challenges"][seat], signed, "mainnet") == signed,
                    "corrupt signature",
                )
            if action == "prepare" and old is None:
                db.execute("UPDATE edition SET issued=?,package=? WHERE id=1", (doc["issuedAt"], key))
            if action == "sign":
                require(slot not in signatures or signature == signatures[slot], "conflicting approval")
                if slot not in signatures:
                    db.execute("INSERT INTO approvals VALUES (?,?,?)", (slot, key, signature))
                    signatures[slot] = signature
            if len(signatures) == 2:
                w.complete_administrator_action(record.action, signatures)
            require(
                host.provider.primary is primary and self.permitted(digest, doc["billHash"], key) is True,
                "withdrawn authority",
            )
            now = int(host.clock())
            require(
                start <= now <= start + 30
                and doc["issuedAt"] <= now < min(doc["expiresAt"], DEADLINE, caller.exp),
                "expired review",
            )
            return dict(packageId=key, publication=doc, checkedAt=now, seats=sorted(signatures))

    async def retained(self):
        """Private handoff to sponsorship. Never return signatures to a client."""
        (issued, key), signatures = self.book.status()
        require(issued is not None and set(signatures) == {0, 1}, "two approvals required")
        raw, bound = self.operator._edition()
        record, chain, _, _ = await w._consent(raw, bound, 1, issued)
        doc = challenge_document(record, chain)
        require(key_for(doc) == key and doc["sourceSha256"] == self.book.source, "changed approval")
        checked = await self.operator.approve(record, signatures)
        require(
            type(checked.artifact) is VerifiedAdmins
            and self.book.status() == ((issued, key), signatures)
            and self.permitted(self.book.source, doc["billHash"], key) is True,
            "withdrawn publication",
        )
        return checked.artifact


@router.get("")
@router.post("/prepare")
@router.post("/sign")
@router.get("/progress")
async def seat(
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    caller: Annotated[AdminClaims, Depends(require_admin_jwt)],
):
    response.headers.update(HEADERS)
    state = request.app.state
    service = getattr(state, "sunnymeade_publication", None)
    if type(service) is not Publication:
        raise HTTPException(404, "Unavailable.", headers=HEADERS)
    if (
        request.scope["query_string"]
        or settings.network != "mainnet"
        or not settings.mainnet_confirmed_admin_only
        or settings.deployment_generation_id != p.GENERATION
        or settings.generation_chain_anchor_hash != "0x" + p.PINS["anchor.json"]
        or settings.generation_valuation_request_digest != REQUEST
        or caller.generation_id != p.GENERATION
        or type(caller.authority_slot) is not int
        or caller.authority_slot not in (0, 1)
        or settings.generation_sols_batch_enabled
    ):
        raise HTTPException(403, "Use the assigned Sunnymeade seat.", headers=HEADERS)
    try:
        op = service.operator
        require(
            type(op) is IssuanceOperator
            and type(op.host) is OperatorHost
            and op.host.anchor is state.generation_index.anchor
            and op.host.provider is state.coinset
            and state.generation_consents.network == "mainnet"
            and state.generation_consents.generation_id == p.GENERATION,
            "changed service",
        )
        action = request.scope["path"][len(PATH) :].strip("/") or "read"
        payload = bytearray()
        async for block in request.stream():
            require(len(payload) + len(block) <= 640, "size")
            payload.extend(block)
        if action in ("read", "progress"):
            require(not payload, "unexpected body")
            body = {}
        else:
            require(
                request.headers.get("content-type", "").split(";")[0] == "application/json", "wrong media"
            )
            body = json.loads(bytes(payload).decode("utf8"), object_pairs_hook=p.unique)
            require(type(body) is dict, "wrong body")
        async with asyncio.timeout(45):
            if action == "progress":
                result = await op.next_review()
                require(type(result) is Result and int(op.host.clock()) < caller.exp, "expired")
                return result.document()
            return await service.handle(caller, action, body)
    except Exception:
        raise HTTPException(
            503, "Check the saved publication and current authority before continuing.", headers=HEADERS
        ) from None
