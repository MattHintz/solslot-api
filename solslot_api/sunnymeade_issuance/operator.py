"""Private Sunnymeade operator. No submission, storage, selection or signing.

Only Result.document() may cross the authenticated read-only boundary.
All retained artifacts and callbacks belong to the trusted host process.
"""
import asyncio
from dataclasses import dataclass, replace
from functools import wraps
from hashlib import sha256
import json
from typing import Callable

from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia_rs import G2Element, MEMPOOL_MODE, get_flags_for_height_and_constants, validate_clvm_and_signature
from solslot_puzzles.generation_governance import ADMIN_APPROVAL_SECONDS
from solslot_puzzles.generation_mint import GenerationMint

from ..generation_chain_evidence import GenerationChainAnchor, resolve_generation_chain
from ..generation_coin_evidence import read_confirmed_coin
from . import evidence, finalize, issuer_review as ir, mint_observer as observer, workflow as w
from .mint_preflight import GENERATION, COLLECTION, BILL, h, require, InvalidReview
from .operator_auth import (
    Edition, Funding, Mint, Opening, Selection, Sponsorship, VerifiedAdmins,
    admin_packages, approved, confirmed_opening, recheck, sponsor_packages,
)

SCHEMA = "solslot.sunnymeade.operator.v1"


@dataclass(frozen=True, repr=False)
class OperatorHost:
    anchor: GenerationChainAnchor
    provider: object
    clock: Callable[[], float]


@dataclass(frozen=True, repr=False)
class Result:
    _review: bytes
    artifact: object

    def document(self):
        """Never return or serialize the result object itself."""
        return json.loads(self._review)


def _result(stage, artifact, checked, *, host=None, intent=None, proposal=None, op=None,
            expires=None, closes=None, yes=None, required=None, confirmed=None, roster=None):
    edition = host.seal.edition if host else None
    if intent:
        require(intent.source_sha256 == host.seal.source_sha256 and intent.edition == edition.commitment
                and intent.bill == edition.bill().get_tree_hash(), "unrelated retained review")
        proposal = h(intent.proposal)
    review = dict(billHash=h(edition.bill().get_tree_hash()) if edition else BILL,
                  proposalId=proposal, sourceSha256=h(host.seal.source_sha256) if host else None,
                  editionHash=h(edition.commitment) if edition else None,
                  protocolCommitment=h(op.commitment) if op else None, deedCount=100, checkedAt=checked,
                  expiresAt=expires, closesAt=closes, yesWeight=yes, requiredVotes=required,
                  confirmedHeight=confirmed, rosterSha256=h(sha256(roster).digest()) if roster else None)
    return Result(ir.canonical(dict(schema=SCHEMA, network="mainnet", generationId=GENERATION,
                collectionId=COLLECTION, stage=stage, readOnly=True, review=review)), artifact)


def _guard(method):
    """Keep every host call inside the original node identity and bounded freshness window."""
    @wraps(method)
    async def wrapped(self, *args, **kwargs):
        a = self.host
        require(type(a) is OperatorHost and type(a.anchor) is GenerationChainAnchor
                and a.anchor.network == "mainnet" and h(a.anchor.issuance.generation) == GENERATION
                and a.anchor.administrator is not None, "pinned authority required")
        start, node = int(a.clock()), a.provider.primary
        observer._primary(a.provider, node)
        try:
            async with asyncio.timeout(30):
                result = await method(self, *args, **kwargs)
        except InvalidReview:
            raise
        except (ValueError, AttributeError, KeyError, TypeError, IndexError, TimeoutError, OSError, RuntimeError):
            raise InvalidReview("operator evidence unavailable or inconsistent") from None
        observer._primary(a.provider, node)
        require(start <= int(a.clock()) <= start + 30, "review time changed")
        return result
    return wrapped


def _governance(doc, op, host=None):
    require(h(op.commitment) == doc["protocolCommitment"], "governance commitment changed")
    return _result(doc["stage"], op, doc["checkedAt"], host=host, proposal=doc["proposalId"], op=op,
                   closes=doc["closesAt"], yes=doc["yesWeight"], required=doc["requiredVotes"],
                   expires=ir.MARK[5] if doc["stage"] != "FINISH_VALUATION" else None)


def _validate_opening(op, point, now, expires):
    height, _, _, stamp = point
    constants = DEFAULT_CONSTANTS
    flags = MEMPOOL_MODE | get_flags_for_height_and_constants(height, constants)
    result, *_ = validate_clvm_and_signature(op.bundle(), constants.MAX_BLOCK_COST_CLVM, constants, flags)
    require(op.kind == "OPEN_PROPOSAL" and h(op.generation) == GENERATION
            and 0 < result.cost <= constants.MAX_BLOCK_COST_CLVM
            and result.removal_amount == result.addition_amount and result.height_absolute <= height
            and (result.before_height_absolute is None or height < result.before_height_absolute)
            and result.seconds_absolute <= stamp <= now < expires
            and result.before_seconds_absolute == expires, "opening conditions or expiry mismatch")


@dataclass(frozen=True, repr=False)
class IssuanceOperator:
    host: OperatorHost
    read_edition: Callable[[], Edition] | None = None
    read_progress: Callable[[], object] | None = None
    read_funding: Callable[[], Funding] | None = None

    def _edition(self):
        require(callable(self.read_edition), "accepted edition unavailable")
        edition = self.read_edition()
        require(type(edition) is Edition, "missing accepted edition")
        return edition.verify(self.host.anchor, self.host.provider, self.host.clock)

    @_guard
    async def finish_valuation(self):
        a = self.host
        return _governance(*await finalize._valuation(a.anchor, a.provider, a.clock, applying=False))

    @_guard
    async def apply_valuation(self):
        a = self.host
        return _governance(*await finalize._valuation(a.anchor, a.provider, a.clock, applying=True))

    @_guard
    async def review(self):
        raw, host = self._edition()
        review = await w.review(raw, host=host)
        return _result("EDITION_REVIEW", review, int(host.clock()), host=host,
                       expires=ir.MARK[5] - finalize.DURATION)

    @_guard
    async def consent(self, retained=None):
        raw, host = self._edition()
        if retained is None:
            retained = await w.consent(raw, host=host, coadministrator_slot=1)
        else:
            await recheck(raw, host, retained)
        admin_packages(retained)
        return _result("ADMIN_CONSENT", retained, int(host.clock()), host=host, intent=retained.intent,
                       expires=min(retained.intent.issued_at + ADMIN_APPROVAL_SECONDS, ir.MARK[5] - finalize.DURATION))

    @_guard
    async def admin_challenge(self, retained, slot):
        require(type(slot) is int and slot in (0, 1), "invalid administrator seat")
        current = await self.consent(retained)
        return admin_packages(current.artifact)[slot]

    @_guard
    async def approve(self, retained, signatures):
        require(type(signatures) is dict and set(signatures) == {0, 1}
                and all(type(i) is int for i in signatures), "owner and designated coadministrator required")
        raw, host = self._edition()
        await recheck(raw, host, retained)
        record = VerifiedAdmins(retained, (signatures[0], signatures[1]))
        approved(record)
        return _result("ADMIN_VERIFIED", record, int(host.clock()), host=host, intent=retained.intent,
                       expires=min(retained.intent.issued_at + ADMIN_APPROVAL_SECONDS, ir.MARK[5] - finalize.DURATION))

    @_guard
    async def sponsorship(self, approval, selected: tuple[Selection, ...], expires_at: int):
        raw, host = self._edition()
        record = await sponsor_packages(raw, host, approval, selected, expires_at)
        require(expires_at + finalize.DURATION <= ir.MARK[5], "opening outlives valuation")
        return _result("SPONSORSHIP", record, int(host.clock()), host=host, intent=approval.consent.intent,
                       expires=expires_at, required=record.required)

    @_guard
    async def opening(self, record, signatures):
        require(type(record) is Sponsorship and type(signatures) is tuple and len(signatures) == len(record.selected)
                and all(type(s) is bytes for s in signatures), "exact holder signatures required")
        fresh = await self.sponsorship(record.approval, record.selected, record.expires_at)
        require(fresh.artifact == record, "sponsorship changed")
        raw, host = self._edition()
        sponsors = tuple(w.Sponsor(s.holding_id, s.vault_id, record.expires_at, sig)
                         for s, sig in zip(record.selected, signatures, strict=True))
        op = await w.opening(raw, host=host, consent_record=record.approval.consent,
                             admin_signatures=approved(record.approval), sponsors=sponsors)
        point = await finalize._point(host.provider, host.provider.primary, int(host.clock()))
        _validate_opening(op, point, int(host.clock()), record.expires_at)
        item = Opening(record, signatures, op)
        return _result("OPENING", item, int(host.clock()), host=host, intent=item.intent, op=op,
                       expires=record.expires_at, required=record.required)

    async def _ballot(self, opening, anchoring):
        raw, host = self._edition()
        await confirmed_opening(host, opening)
        doc, op = await finalize._issuance(raw, host, opening.intent, anchoring=anchoring)
        require(doc["closesAt"] < ir.MARK[5], "ballot cannot finish inside valuation")
        return _governance(doc, op, host)

    @_guard
    async def anchor_issuance(self, opening):
        return await self._ballot(opening, True)

    @_guard
    async def finish_issuance(self, opening):
        return await self._ballot(opening, False)

    @_guard
    async def mint(self, opening):
        raw, host = self._edition()
        await confirmed_opening(host, opening)
        require(callable(self.read_funding), "independent funding unavailable")
        funding = self.read_funding()
        require(type(funding) is Funding, "retained funding required")
        plan = await w.issuance(raw, host=host, intent=opening.intent, funding_spends=funding.spends)
        evidence._check_plan(plan, host)
        evidence.journal_document(plan, funding.fee_cap)
        point = await finalize._point(host.provider, host.provider.primary, int(host.clock()))
        require(point[0] == plan.height and ir.MARK[4] <= point[3] < plan.expires_at
                and int(host.clock()) < plan.expires_at, "mint clock changed")
        item = Mint(opening, plan, funding.fee_cap)
        return _result("MINT_REVIEW", item, plan.checked_at, host=host, intent=plan.intent,
                       op=plan.operation, expires=plan.expires_at)

    @_guard
    async def verify_mint(self, retained, aggregate):
        require(type(retained) is Mint and type(aggregate) is G2Element and aggregate != G2Element(),
                "retained funding authorization required")
        fresh = (await self.mint(retained.opening)).artifact
        require(fresh.plan.intent == retained.plan.intent and fresh.plan.operation == retained.plan.operation
                and fresh.plan.commitment == retained.plan.commitment and fresh.fee_cap == retained.fee_cap,
                "mint review changed")
        _, host = self._edition()
        plan = fresh.plan
        doc = evidence.journal_document(plan, fresh.fee_cap)
        signed = plan.operation.with_aggregated_signature(aggregate)
        evidence.validate_journal(host, plan, signed, doc["requestKey"], fresh.fee_cap,
                                  int(host.clock()), doc, h(sha256(ir.canonical(doc)).digest()))
        return _result("MINT_VERIFIED", replace(fresh, aggregate=aggregate), plan.checked_at, host=host,
                       intent=plan.intent, op=signed, expires=plan.expires_at)

    @_guard
    async def reconcile(self, retained):
        require(type(retained) is Mint and retained.plan.intent == retained.opening.intent,
                "retained opening and exact mint required")
        _, host = self._edition()
        await confirmed_opening(host, retained.opening)
        plan = retained.plan
        raw = await host.provider.get_coin_record_by_name_primary(h(plan.intent.mint_coin))
        height = read_confirmed_coin(raw, plan.intent.mint_coin).spent_height
        result = await evidence.receipt(host=host, plan=plan, confirmed_height=height)
        from .dossier import roster_for
        roster = roster_for(result, plan, host)
        return _result("ISSUANCE_CONFIRMED", (result, roster), int(host.clock()), host=host,
                       intent=plan.intent, op=plan.operation, confirmed=height, roster=roster)

    @_guard
    async def next_review(self):
        """Read from confirmed state and retained host records. Never advance a record by polling."""
        a = self.host
        await observer.check_primary_network(a.provider, "mainnet")
        chain = await resolve_generation_chain(a.anchor, provider=a.provider)
        gov = chain.governance.state
        if gov.active and gov.active.proposal_id == finalize.VALUATION:
            return await self.finish_valuation()
        if gov.nonce == 1 and gov.active is None and h(gov.inner().get_tree_hash()) != ir.GOV:
            return await self.apply_valuation()
        retained = self.read_progress() if self.read_progress is not None else None
        if retained is None:
            return await self.review()
        if type(retained) is w.Consent:
            return await self.consent(retained)
        if type(retained) is VerifiedAdmins:
            return await self.approve(retained.consent, approved(retained))
        if type(retained) is Sponsorship:
            current = await self.sponsorship(retained.approval, retained.selected, retained.expires_at)
            require(current.artifact == retained, "changed holder review")
            return current
        require(type(retained) in (Opening, Mint), "invalid host record")
        opening = retained if type(retained) is Opening else retained.opening
        mint, = (v.state for v in chain.economic_components.values() if type(v.state) is GenerationMint)
        if mint.issued_count:
            return await self.reconcile(retained)
        if gov.active and gov.active.proposal_id == opening.intent.proposal:
            if not gov.active.opened_at:
                return await self.anchor_issuance(opening)
            return await self.finish_issuance(opening)
        if opening.intent.proposal in gov.closed.keys:
            if type(retained) is Mint and retained.aggregate is not None:
                return await self.verify_mint(retained, retained.aggregate)
            current = await self.mint(opening)
            if type(retained) is Mint:
                require(current.artifact.plan.operation == retained.plan.operation
                        and current.artifact.fee_cap == retained.fee_cap, "changed retained mint")
            return current
        require(type(retained) is Opening, "missing confirmed ballot")
        current = await self.opening(opening.sponsorship, opening.signatures)
        require(current.artifact == opening, "changed retained opening")
        return current
