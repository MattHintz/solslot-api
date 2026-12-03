"""Collect a funded reserve deed using only destinations sealed into the native pool."""
from __future__ import annotations

import asyncio
from hashlib import sha256
import json
from sqlite3 import IntegrityError
from dataclasses import dataclass
from types import SimpleNamespace

from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.lineage_proof import LineageProof
from chia_rs import SpendBundle
from chia_rs.sized_bytes import bytes32

from .chia_provider import ChiaProviderError
from .holder_reserve_chain import anchored_read, check_inputs
from .generation_coin_evidence import read_confirmed_coin
from .generation_deed_swap import _latest_witness
from .generation_deed_swap_reader import _parent
from .generation_registry_evidence import _spend
from .holder_cash import CashUnavailable, eligible_inputs
from .holder_cash_journal import CashJournal, canonical, hx
from .protocol_admission import (admission_conditions, mempool_fee_floor, primary_admission_state,
    require_absolute_admission, require_relative_admission)
from .sols_swap_execution import _primary_peak, execution_confirmation_height


class FundingReader:
    """Translate exact primary RPC records to the native governance reader's interface."""

    def __init__(self, node, height):
        self.node, self.height = node, height
        self.records = {}  # Private to this single bounded governance replay.

    def remember(self, identity, raw):
        if raw is None:
            return None
        r = read_confirmed_coin(raw, identity)
        if max(r.spent_height,r.confirmed_height)>self.height:
            raise CashUnavailable("The reserve record is newer than its original chain anchor.")
        record = SimpleNamespace(coin=r.coin, spent=bool(r.spent_height),
                                 confirmed_block_index=r.confirmed_height, spent_block_index=r.spent_height)
        self.records[identity] = record
        return record

    async def get_coin_record_by_name(self, identity):
        if identity in self.records:
            return self.records[identity]
        return self.remember(identity,await self.node.get_coin_record_by_name_primary(hx(identity)))

    async def get_puzzle_and_solution(self, identity, height):
        r = await self.get_coin_record_by_name(identity)
        if not r or not height or r.spent_block_index != height:
            raise ValueError("The confirmed spend changed while loading the reserve.")
        return _spend(await self.node.get_puzzle_and_solution_primary(hx(identity), height), r.coin)


@dataclass(frozen=True)
class ReserveInventory:
    pool: object
    pool_tip: object
    mint: object
    governance: object
    inventory: tuple
    peak: tuple
    inputs: tuple
    evidence: object


@dataclass(frozen=True)
class FundedInventory(ReserveInventory):
    claims: tuple


async def read_funded_inventory(runtime, generation, asset):
    return await _read_inventory(runtime,generation,asset,for_sale=False)


async def read_sale_inventory(runtime, generation, asset):
    """A V9 sale proves the absence of funding at its live governance singleton."""
    return await _read_inventory(runtime,generation,asset,for_sale=True)


async def _read_inventory(runtime, generation, asset, *, for_sale):
    from solslot_puzzles.generation_mint import GenerationMint
    from solslot_puzzles.generation_pool import GenerationPool, verify_cash_generation_authorities
    from solslot_puzzles.generation_statutes import GenerationStatutes
    from solslot_puzzles.generation_reserve_funding_reader import read_confirmed_reserve_claims
    evidence, anchor, node = runtime.index.evidence, runtime.index.anchor, runtime.provider
    peak = await _primary_peak(node)
    if (await node.get_network_info_primary()).get("network_name") != "testnet11" or asset is None:
        raise CashUnavailable("A confirmed Testnet reserve and settlement asset are required.")
    def one(kind):
        found = [x for x in evidence.economic_components.values() if isinstance(x.state, kind)]
        if len(found) != 1:
            raise CashUnavailable("The reserve authorities could not be verified.")
        return found[0]
    ph, sh, mh = one(GenerationPool), one(GenerationStatutes), one(GenerationMint)
    pool, gov, registry = ph.state, evidence.governance.state, evidence.registry.state
    if pool.cash_asset is None:
        raise CashUnavailable("This reserve was issued without protected payout support.")
    verify_cash_generation_authorities(pool, registry=registry, statutes=sh.state,
                                        sgt=anchor.issuance.bindings(), admitted_asset=asset)
    if (hx(pool.generation) != generation or gov.sgt.governance_launcher_id != pool.governance_id
            or mh.state.pool_id != pool.launcher_id or mh.state.component() not in registry.components):
        raise ValueError("The reserve does not match the selected generation.")
    rows = tuple(_latest_witness(ph, "inventory", lambda t: t.inventory is not None))
    pool.economics.validate(rows)
    reader = FundingReader(node,peak[0])
    if for_sale and (pool.config().pool_puzzle_version!=9 or not gov.reserve_status):
        raise CashUnavailable("This reserve has no on-chain funded-collection check for sales.")
    # V9 enforces and stores the funded collection marker in the anchored governance state.
    # A payout still requires the complete funding transaction and actual unspent CAT leaf.
    matches = () if for_sale or not rows else await read_confirmed_reserve_claims(
        chain=reader, initial=anchor.governance, expected_tip=evidence.governance.current.coin,
        pool=pool, inventory=rows, limit=513)
    inputs=tuple((r.custody_coin_id,None) for r in rows) + tuple(
        (cid,r.confirmed_block_index) for cid,r in reader.records.items() if not r.spent)
    async def current(h):
        await check_inputs(node,evidence,inputs,h)
    latest=await anchored_read(node,peak,current)
    args=(pool,ph.verified_tip(pool.launcher_id,pool.inner()),mh.state,gov,rows,latest,inputs,evidence)
    return ReserveInventory(*args) if for_sale else FundedInventory(*args,claims=matches)


def show_claim(claim):
    from solslot_puzzles.generation_reserve_claim import split
    a = claim.allocation
    protected, rewards, company = split(a.payment_amount)
    return {"deedLauncherId": hx(a.deed_launcher_id), "assetId": hx(claim.plan.payment_asset_id),
            "collectionId": hx(claim.plan.collection_id), "settlementId": hx(claim.plan.settlement_id),
            "fundingCoinId": hx(claim.leaf.name()), "fundingHeight": claim.authorized_height,
            "grossMojos": str(a.payment_amount), "protectedMojos": str(protected),
            "rewardsMojos": str(rewards), "companyMojos": str(company)}


async def build_collect(runtime, view, deed, *, include_offers=False):
    from solslot_puzzles.generation_reserve_claim import prepare, custody_inner
    from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
    from solslot_puzzles.generation_redemptions import treasury_inner
    funding = next((x for x in view.claims if hx(x.allocation.deed_launcher_id) == deed), None)
    if funding is None:
        raise LookupError("This reserve deed has no uncollected funded payout.")
    row, = (r for r in view.inventory if r.deed_launcher_id == funding.allocation.deed_launcher_id)
    node = runtime.provider
    rec = read_confirmed_coin(await node.get_coin_record_by_name_primary(hx(row.custody_coin_id)), row.custody_coin_id)
    if rec.spent_height:
        raise CashUnavailable("The reserve deed has moved. Refresh the inventory.")
    held = HeldSmartDeedTip(view.mint.launcher_id, row.deed_launcher_id,
              custody_inner(view.pool.launcher_id, row.deed_commitment), rec.coin, await _parent(node,rec)).validate()
    treasury = funding.treasury.coin
    inner = treasury_inner(view.governance, funding.plan.payment_asset_id, held.launcher_puzzle.get_tree_hash())
    claim = prepare(pool=view.pool_tip, deed=held, inventory=[r.as_program_value() for r in view.inventory],
                    governance=view.governance, treasury_coin=treasury, funding_coin=funding.leaf,
                    funding_lineage=LineageProof(treasury.parent_coin_info,inner.get_tree_hash(),treasury.amount),
                    plan=funding.plan, allocation=funding.allocation)
    additions = claim.bundle.additions()
    outputs = []
    for dest, amount in zip(claim.destinations,claim.amounts,strict=True):
        if not amount:
            outputs.append(None)
            continue
        ph = construct_cat_puzzle(CAT_MOD,funding.plan.payment_asset_id,dest).get_tree_hash_precalc(dest)
        matches = [c for c in additions if c.puzzle_hash == ph and c.amount == amount]
        if len(matches) != 1:
            raise ValueError("A funded payout destination could not be verified.")
        outputs.append(hx(matches[0].name()))
    if not outputs[0] or sum(c.amount for c in claim.bundle.removals()) != sum(c.amount for c in additions):
        raise ValueError("A funded collection cannot use additional funds.")
    persistent={sp.coin.name() for sp in eligible_inputs(claim.bundle)}
    checks=view.inputs + tuple((cid,None) for cid in persistent) + ((rec.coin.name(),rec.confirmed_height),)
    async def current(h):
        if runtime.index.evidence.current_records != view.evidence.current_records:
            raise CashUnavailable("The reserve index changed. Refresh this funded payout.")
        await check_inputs(node,view.evidence,checks,h,pending_ids=persistent)
        return await zero_fee_height(node,claim.bundle)
    await anchored_read(node,view.peak,current)
    terms={**show_claim(funding), "poolCoinId":hx(view.pool_tip.coin.name()),
              "poolSuccessorId":hx(claim.next_pool.coin.name()),"protectedCoinId":outputs[0],
              "rewardsCoinId":outputs[1],"companyCoinId":outputs[2]}
    if not include_offers:
        return claim.bundle,terms
    try:
        # The pinned Chia codecs share thread-affine native CLVM constants.
        exact=checked_collection_offers(claim.bundle,terms,claim.funding_offer.to_bech32(),claim.matched_offer.to_bech32())
    except (ValueError,TypeError,RuntimeError,AssertionError,KeyError):
        # Older or unsupported wallets/drivers can still use the original validated transaction.
        exact=None
    return claim.bundle,terms,exact


async def zero_fee_height(node,bundle):
    """These native collection spends pay zero. Check now without reserving a fee coin."""
    q=await node.get_fee_estimate(target_times=[300],spend_bundle=bundle.to_json_dict(),require_primary=True)
    h,used,capacity,t=primary_admission_state(q)
    c=await asyncio.to_thread(admission_conditions,bundle,h,"testnet11")
    require_absolute_admission(c,height=h,peak_time=t)
    await require_relative_admission(c,bundle,provider=node,height=h,peak_time=t)
    if (q.get("target_times")!=[300] or not isinstance(q.get("estimates"),list) or len(q["estimates"])!=1
            or type(q["estimates"][0]) is not int or q["estimates"][0]!=0 or mempool_fee_floor(int(c.cost),used,capacity)):
        raise CashUnavailable("The node currently requires a fee. This zero-fee collection is paused.")
    return h


def checked_collection_offers(bundle,terms,funding_text,matched_text):
    """Only export the actual governed maker and the exact executable native match."""
    from solslot_puzzles.native_offer_file import read_native_offer
    from solslot_puzzles.funded_redemption_v1 import CANONICAL_DEED_SETTLEMENT_INNER
    from chia_rs import G2Element
    maker=read_native_offer(funding_text); matched=read_native_offer(matched_text,single_request=False)
    funding=bytes32.from_hexstr(terms["fundingCoinId"]);deed=bytes32.from_hexstr(terms["deedLauncherId"])
    asset=bytes32.from_hexstr(terms["assetId"])
    inputs=maker.coin_spends()
    requested=maker.requested_payments.get(deed,[])
    if (maker.aggregated_signature()!=G2Element() or matched.aggregated_signature()!=G2Element()
            or len(inputs)!=1 or inputs[0].coin.name()!=funding or inputs[0] not in matched.coin_spends()
            or maker.get_offered_amounts()!={asset:int(terms["grossMojos"])}
            or set(maker.requested_payments)!={deed} or len(requested)!=1
            or requested[0].amount!=1 or requested[0].puzzle_hash!=CANONICAL_DEED_SETTLEMENT_INNER
            or requested[0].memos[:3]!=[bytes32.from_hexstr(terms["collectionId"]),bytes32.from_hexstr(terms["settlementId"]),deed]
            or matched.requested_payments.get(deed)!=requested or not matched.is_valid()
            or bytes(matched.to_valid_spend())!=bytes(bundle)):
        raise ValueError("The native Offer does not reproduce the saved funded allocation and transaction.")
    return dict(originalFundingOffer=funding_text,originalFundingOfferSha256=sha256(funding_text.encode("ascii")).hexdigest(),
                matchedOffer=matched_text,matchedOfferSha256=sha256(matched_text.encode("ascii")).hexdigest())


class CollectJournal(CashJournal):
    def __init__(self,path):
        super().__init__(path)
        with self.db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS funded_reserve_receipt(
                vault TEXT NOT NULL,generation TEXT NOT NULL,deed TEXT NOT NULL,id TEXT NOT NULL,
                bundle BLOB NOT NULL,terms TEXT NOT NULL,attempted INTEGER NOT NULL DEFAULT 0,
                observed INTEGER NOT NULL DEFAULT 0,state TEXT NOT NULL DEFAULT 'prepared',height INTEGER,
                PRIMARY KEY (vault,generation,deed,id))""")

            db.execute("""CREATE TABLE IF NOT EXISTS funded_reserve_offers(
                vault TEXT NOT NULL,generation TEXT NOT NULL,deed TEXT NOT NULL,id TEXT NOT NULL,
                funding_offer TEXT NOT NULL,funding_sha256 TEXT NOT NULL,matched_offer TEXT NOT NULL,matched_sha256 TEXT NOT NULL,
                PRIMARY KEY (vault,generation,deed,id),
                FOREIGN KEY (vault,generation,deed,id) REFERENCES funded_reserve_receipt(vault,generation,deed,id))""")

    def save(self,scope,bundle,terms,offers=None):
        ident = hx(bundle.name())
        with self.db() as db:
            inserted=db.execute("""INSERT INTO funded_reserve_receipt(vault,generation,deed,id,bundle,terms)
                VALUES(?,?,?,?,?,?) ON CONFLICT(vault,generation,deed,id) DO NOTHING""",
                (*scope,ident,bytes(bundle),canonical(terms))).rowcount
            # Save only at first preparation, and in the same transaction. Legacy raw rows stay raw.
            if inserted and offers:
                db.execute("INSERT INTO funded_reserve_offers VALUES (?,?,?,?,?,?,?,?)",
                    (*scope,ident,offers["originalFundingOffer"],offers["originalFundingOfferSha256"],
                     offers["matchedOffer"],offers["matchedOfferSha256"]))
        r=self.get(scope,ident)
        if r["terms"] != canonical(terms) or r["bundle"] != bytes(bundle):
            raise IntegrityError("Stored reserve collection does not match its immutable spend.")
        return r

    def get(self,scope,ident):
        with self.db() as db:
            r=db.execute("SELECT * FROM funded_reserve_receipt WHERE vault=? AND generation=? AND deed=? AND id=?",
                         (*scope,ident)).fetchone()
        if r is None:raise LookupError("This payout receipt is unavailable for this vault.")
        return dict(r)

    def portable_collection(self, scope, ident):
        row = self.get(scope, ident)
        bundle = SpendBundle.from_bytes(row["bundle"])
        terms = json.loads(row["terms"])
        if hx(bundle.name()) != ident or not any(hx(x.name()) == terms["protectedCoinId"] for x in bundle.additions()):
            raise ValueError("The saved payout transaction does not match the receipt.")
        vault, generation, deed = scope
        out={"schema": "solslot.reserve-collection-export.v1", "network": "testnet11",
                "generationId": generation, "vaultLauncherId": vault, "deedLauncherId": deed, "operationId": ident,
                "spendBundleId": ident, "spendBundle":bundle.to_json_dict(), "protectedCoinId": terms["protectedCoinId"]}
        with self.db() as db:
            files=db.execute("SELECT * FROM funded_reserve_offers WHERE vault=? AND generation=? AND deed=? AND id=?",
                             (*scope,ident)).fetchone()
        if files:
            if not all(isinstance(files[key],str) for key in ("funding_offer","matched_offer")):
                return out
            try:
                if (sha256(files["funding_offer"].encode("ascii")).hexdigest()!=files["funding_sha256"] or
                        sha256(files["matched_offer"].encode("ascii")).hexdigest()!=files["matched_sha256"]):
                    return out
                proof=checked_collection_offers(bundle,terms,files["funding_offer"],files["matched_offer"])
            except (ValueError,TypeError,RuntimeError,AssertionError,KeyError):
                # Keep the validated raw spend available if the pinned codec cannot reconstruct it.
                return out
            out.update(proof)
        return out

    def set_state(self,scope,ident,state,*,attempted=False,observed=False,height=None):
        with self.db() as db:
            db.execute("""UPDATE funded_reserve_receipt SET state=?,attempted=MAX(attempted,?),observed=?,height=?
                WHERE vault=? AND generation=? AND deed=? AND id=?""",(state,int(attempted),int(observed),height,*scope,ident))
        return self.get(scope,ident)

    def list_receipts(self,vault,generation):
        with self.db() as db:
            return [visible(dict(r)) for r in db.execute("SELECT * FROM funded_reserve_receipt WHERE vault=? AND generation=? ORDER BY rowid DESC LIMIT 20",(vault,generation))]


def visible(row):
    return {"generationId":row["generation"], "vaultLauncherId":row["vault"], "operationId":row["id"],"spendBundleId":row["id"],"claim":json.loads(row["terms"]),
            "state":row["state"],"submissionVerified":bool(row["observed"] or row["state"]=="confirmed"),
            "confirmationHeight":row["height"]}


class CollectDesk:
    def __init__(self,journal,asset):
        self.journal,self.asset=journal,asset

    async def review(self,runtime,scope):
        _,generation,deed=scope
        view=await read_funded_inventory(runtime,generation,self.asset)
        bundle,terms,offers=await build_collect(runtime,view,deed,include_offers=True)
        return visible(self.journal.save(scope,bundle,terms,offers))

    async def reconcile(self,runtime,scope,ident,submit=False):
        r=self.journal.get(scope,ident);node=runtime.provider
        bundle=SpendBundle.from_bytes(r["bundle"]); terms=json.loads(r["terms"])
        if hx(bundle.name()) != ident: raise ValueError("Stored collection does not match its receipt.")
        height=await execution_confirmation_height(node,bundle,terms["protectedCoinId"],concurrent_inputs=True)
        if height is not None:
            for key in ("poolSuccessorId","rewardsCoinId","companyCoinId"):
                if terms[key] is not None:
                    rec=read_confirmed_coin(await node.get_coin_record_by_name_primary(terms[key]),bytes32.from_hexstr(terms[key]))
                    if rec.confirmed_height!=height:
                        raise CashUnavailable("Waiting for confirmation of every payout.")
            return visible(self.journal.set_state(scope,ident,"confirmed",height=height))
        for s in eligible_inputs(bundle):
            rec=read_confirmed_coin(await node.get_coin_record_by_name_primary(hx(s.coin.name())),s.coin.name())
            if rec.spent_height:
                sp=await node.get_puzzle_and_solution_primary(hx(s.coin.name()),rec.spent_height)
                if sp is None:raise CashUnavailable("The node is checking the original spend.")
                if _spend(sp,rec.coin)!=s:return visible(self.journal.set_state(scope,ident,"conflict"))
                raise CashUnavailable("The payout is being confirmed. Your receipt is saved.")
        if r["attempted"] and await node.observe_exact_protocol_bundle(bundle.to_json_dict()):
            return visible(self.journal.set_state(scope,ident,"submitted",observed=True))
        if not submit:
            return visible(self.journal.set_state(scope,ident,"submitted" if r["attempted"] else "prepared"))
        # Rebuild from the independently ratified funding schedule and live reserve immediately before submit.
        now=await self.review(runtime,scope)
        if now["operationId"]!=ident:raise CashUnavailable("The reserve changed. Open its updated review.")
        self.journal.set_state(scope,ident,"submitted",attempted=True)
        try:
            await node.push_tx_confirmed_in_primary_mempool(bundle.to_json_dict(),required_coin_id=terms["poolCoinId"],
                required_spend_bundle_id=ident,timeout_seconds=8,poll_seconds=0.25)
            return visible(self.journal.set_state(scope,ident,"submitted",observed=True))
        except ChiaProviderError:
            return visible(self.journal.get(scope,ident))
