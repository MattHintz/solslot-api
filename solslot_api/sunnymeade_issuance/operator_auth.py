"""Host-private issuance witnesses. Never serialize these records into a status response."""
import asyncio
from dataclasses import dataclass, replace
from hashlib import sha256

from chia_rs import G2Element
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_admin_transactions import complete_administrator_action
from solslot_puzzles.generation_governance import ADMIN_APPROVAL_SECONDS, MINIMUM_SPONSORSHIP, ballot_witnesses
from solslot_puzzles.generation_sgt import transition_digest
from solslot_puzzles.generation_transactions import NativeOperation
from solslot_puzzles.generation_vault import authorization_hash, authorization_solution, signing_data
from solslot_puzzles.holdings import HoldingKind, quorum

from ..generation_consents import _challenge
from ..generation_coin_evidence import read_confirmed_coin
from ..generation_registry_evidence import _spend
from . import dossier, edition_check, issuer_review as ir, workflow as w
from .mint_preflight import GENERATION, require, h


@dataclass(frozen=True, repr=False)
class Edition:
    """Independently authenticated inputs. Only worksheet can originate from Portal."""
    bound: dossier.BoundEdition
    worksheet: bytes
    pins: edition_check.Acceptance
    settings: object
    price_evidence: dict
    sealed_at: int
    excluded: frozenset[str]

    def verify(self, anchor, provider, clock):
        b = self.bound
        require(type(b) is dossier.BoundEdition and type(b.host) is w.Host
                and b.host.anchor is anchor and b.host.provider is provider and b.host.clock is clock
                and type(b.publication) is dossier.Publication and type(self.excluded) is frozenset
                and self.excluded and type(self.sealed_at) is int and self.sealed_at <= int(clock()),
                "independent authority, evidence and seal required")
        # Freeze one host observation across both checkers. No new document fetch here.
        observed = b.publication.read()
        require(type(observed) is tuple and len(observed) == 4, "missing publication")
        b = replace(b, publication=replace(b.publication, read=lambda: observed))
        raw = b.source()
        result = edition_check.compare_edition(self.worksheet, metadata=b.metadata, pins=self.pins,
            observations=tuple(edition_check.Observation(*v) for v in observed),
            excluded=self.excluded | frozenset("0x" + x for x in dossier.REVIEW_ONLY),
            parents=b.parents, settings=self.settings, price_evidence=self.price_evidence, sealed_at=self.sealed_at)
        ed = b.host.seal.edition
        require(result.source_sha256 == h(sha256(raw).digest()) == h(b.host.seal.source_sha256)
                and result.edition_hash == h(ed.commitment) and result.bill_hash == h(ed.bill().get_tree_hash())
                and self.pins.receipts_sha256 == b.publication.receipts_sha256, "changed independent edition")
        return raw, b.host


@dataclass(frozen=True, repr=False)
class VerifiedAdmins:
    consent: w.Consent
    signatures: tuple[bytes, bytes]


@dataclass(frozen=True)
class Selection:
    holding_id: bytes32
    vault_id: bytes32


@dataclass(frozen=True, repr=False)
class Sponsorship:
    approval: VerifiedAdmins
    selected: tuple[Selection, ...]
    expires_at: int
    packages: tuple[bytes, ...]
    weight: int
    required: int


@dataclass(frozen=True, repr=False)
class Opening:
    sponsorship: Sponsorship
    signatures: tuple[bytes, ...]
    operation: NativeOperation

    @property
    def intent(self):
        return self.sponsorship.approval.consent.intent


@dataclass(frozen=True, repr=False)
class Funding:
    spends: tuple
    fee_cap: int


@dataclass(frozen=True, repr=False)
class Mint:
    opening: Opening
    plan: w.Plan
    fee_cap: int
    aggregate: G2Element | None = None


async def recheck(raw, host, consent):
    require(type(consent) is w.Consent and type(consent.intent) is w.Intent, "retained consent required")
    expected, chain, head, records = await w._consent(raw, host, 1, consent.intent.issued_at)
    require(expected == consent, "consent changed")
    return chain, head, records


def admin_packages(consent):
    challenges = consent.action.challenges()
    require(tuple(c.slot for c in challenges) == (0, 1)
            and all(c.network == "mainnet" for c in challenges), "wrong administrator slots")
    return tuple(_challenge(c, consent.action) for c in challenges)


def approved(value):
    require(type(value) is VerifiedAdmins and type(value.signatures) is tuple and len(value.signatures) == 2
            and all(type(v) is bytes for v in value.signatures), "exact administrator signatures required")
    signatures = dict(enumerate(value.signatures))
    complete_administrator_action(value.consent.action, signatures)
    return signatures


async def sponsor_packages(raw, host, approval, selected, expires_at):
    require(type(approval) is VerifiedAdmins and type(selected) is tuple and 1 <= len(selected) <= 32
            and all(type(s) is Selection and type(s.holding_id) is bytes32 and type(s.vault_id) is bytes32
                    for s in selected)
            and len({s.holding_id for s in selected}) == len({s.vault_id for s in selected}) == len(selected),
            "distinct selected holdings and vaults required")
    node = host.provider.primary
    consent = approval.consent
    chain, head, records = await recheck(raw, host, consent)
    approved(approval)
    intent = consent.intent
    require(type(expires_at) is int and int(host.clock()) < expires_at <= intent.issued_at + ADMIN_APPROVAL_SECONDS,
            "sponsorship deadline changed")
    gov = head.governance
    tree, _ = chain.holdings.state
    ids = tuple(s.holding_id for s in selected)
    ballot_witnesses(tree, ids, gov.closed)
    items = await w.verified_sgt_inputs(ids, bindings=gov.sgt, tree=tree, provider=host.provider)
    weight = sum(i.coin.amount for i in items)
    require(weight >= MINIMUM_SPONSORSHIP, "insufficient sponsorship")
    catalog = {c.launcher_id:c for c in host.custodies}
    require(len(catalog) == len(host.custodies), "ambiguous custody")
    packages, extra = [], []
    for selection, item in zip(selected, items, strict=True):
        custody = catalog.get(selection.vault_id)
        require(type(custody) is w.HolderCustodyAnchor and custody.generation == head.mint.generation
                and custody.pool_id == head.pool.launcher_id and custody.owner == item.descriptor.owner,
                "wrong holder vault")
        history = await w.resolve_holder_custody(custody, provider=host.provider)
        tip = history.verified_tip(custody.launcher_id, history.state)
        fields = custody.fields(history.state)
        out = replace(item.descriptor, kind=HoldingKind.LOCKED_HOLDER, lock_id=intent.proposal)
        digest = transition_digest(gov.sgt, item.coin, "LOCK", (out,))
        args = (gov.sgt.generation, tip.coin.name(), item.coin.name(), digest, expires_at)
        request = dict(generationId=GENERATION, action="LOCK", expiresAt=expires_at,
                       vaultCoinId=h(tip.coin.name()), sgtCoinId=h(item.coin.name()),
                       outputs=[dict(kind=int(out.kind), owner=h(out.owner), amount=out.amount, lockId=h(out.lock_id))])
        if fields[2].as_int() == 1:
            spend = tip.spend(authorization_solution(gov.sgt.generation, tip.coin, tip.inner,
                                                    item.coin.name(), digest, expires_at))
            request["vaultCoinSpend"] = spend.to_json_dict()
        else:
            request["typedData"] = signing_data(*args, network="mainnet")
        packages.append(ir.canonical(dict(network="mainnet", request=request, publicKey=h(fields[1].as_atom()),
                        vaultLauncherId=h(selection.vault_id), proposalId=h(intent.proposal),
                        snapshotRoot=h(tree.root.hash), billHash=h(intent.bill),
                        transitionDigest=h(digest), authorizationHash=h(authorization_hash(*args)))))
        extra.append(history.current)
    require(await w._same((*records, *extra), host.provider)
            and await w.verified_sgt_inputs(ids, bindings=gov.sgt, tree=tree, provider=host.provider) == items,
            "changed sponsorship inputs")
    await w._final_checks(host, node, head)
    now = int(host.clock())
    ir._current(head, now)
    require(intent.issued_at <= now < expires_at, "sponsorship expired")
    return Sponsorship(approval, selected, expires_at, tuple(packages), weight, quorum(tree.root.eligible))


async def confirmed_opening(host, opening):
    """Require the exact retained protocol spends, not just a matching proposal id."""
    require(type(opening) is Opening and type(opening.operation) is NativeOperation,
            "retained opening required")
    op, intent = opening.operation, opening.intent
    require(op.kind == "OPEN_PROPOSAL" and h(op.generation) == GENERATION and len(op.auxiliary_outputs) == 1
            and intent.source_sha256 == host.seal.source_sha256 and intent.edition == host.seal.edition.commitment
            and intent.bill == host.seal.edition.bill().get_tree_hash()
            and sum(s.coin.name() == intent.governance_coin for s in op.spends) == 1,
            "wrong retained opening")
    provider = host.provider
    node = provider.primary
    w.observer._primary(provider, node)
    await w.observer.check_primary_network(provider, "mainnet")
    peak = await w.observer._peak(provider)
    clock = op.auxiliary_outputs[0]
    raw = await provider.get_coin_record_by_name_primary(h(clock.name()))
    rec = read_confirmed_coin(raw, clock.name(), allow_zero=True)
    height = rec.confirmed_height
    require(rec.coin == clock and clock.amount == 0 and clock.parent_coin_info == intent.governance_coin
            and height <= peak[0], "wrong confirmed opening clock")
    limit = asyncio.Semaphore(5)

    async def same(spend):
        async with limit:
            coin = spend.coin
            key = h(coin.name())
            raw = await provider.get_coin_record_by_name_primary(key)
            observed = read_confirmed_coin(raw, coin.name())
            require(observed.coin == coin and observed.spent_height == height, "opening input mismatch")
            confirmed = await provider.get_puzzle_and_solution_primary(key, height)
            require(bytes(_spend(confirmed, coin)) == bytes(spend), "opening spend mismatch")

    results = await asyncio.gather(*(same(s) for s in op.spends), return_exceptions=True)
    for result in results:
        if isinstance(result, BaseException):
            raise result
    require(await w.observer._peak(provider) == peak, "opening proof changed")
    w.observer._primary(provider, node)
