"""Offer-file cash redemption against verified Chia state. No signer, sponsor or fee key."""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from dataclasses import dataclass

from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_registry import PauseScope
from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault

from .cat_lineage import confirmed_cat_receipt_lineage
from .generation_chain_evidence import current_evidence_unchanged
from .generation_coin_evidence import read_confirmed_coin
from .holder_cash_journal import hx
from .sols_swap_execution import _primary_peak, execution_confirmation_height


def integer(value):
    if type(value) is not str or not 1<=len(value)<=20 or not value.isascii() or not value.isdigit() or str(int(value))!=value or not 0<int(value)<2**64:
        raise ValueError("Enter a positive SOLS amount using at most three decimal places.")
    return int(value)


class CashUnavailable(ValueError): pass


def verified_destination(vault,snap):
    dest=puzzle_hash_for_p2_vault(bytes32.from_hexstr(vault))
    if (snap.get("network")!="testnet11" or snap["vault"]["vaultLauncherId"]!=vault or
            snap["p2VaultPuzzleHash"]!=hx(dest)):
        raise ValueError("The receiving vault changed. Sign back in and review again.")
    return dest


@dataclass(frozen=True)
class Reserve:
    pool: object
    cash: Coin
    lineage: object
    policy: Program
    asset: bytes32
    sols: bytes32
    assets: int
    total: int
    reserved: int
    # A protected coin may include unsolicited cash. Pay no more than recognized free backing.
    available: int
    asset_code: str
    registry_tip: object
    def expiry(self,now):
        return now+600

    def status(self):
        return {"state":"available","reason":"A confirmed reserve coin is available.",
                "assetId":hx(self.asset),"solsAssetId":hx(self.sols),"assetCode":self.asset_code,
                "availableMojos":str(self.available)}

    def amounts(self,tender):
        from solslot_puzzles.generation_available_cash import accounting
        return accounting(assets=self.assets,total=self.total,reserve=self.reserved,tender=tender,cash=self.available)


async def read_reserve(runtime,snapshot,*,admitted_asset=None):
    """Only indexed, registry-bound economic history can identify the issuing TAIL and cash custody."""
    from solslot_puzzles.generation_available_cash import backing,compiled,kernel
    from solslot_puzzles.generation_reserve_claim import fields,digest
    from solslot_puzzles.generation_pool import GenerationPool
    from solslot_puzzles.generation_sols_tail import pool_token_tail_hash
    from solslot_puzzles.generation_registry import singleton_struct
    node=runtime.provider
    evidence=runtime.index.evidence
    await _primary_peak(node)
    if (await node.get_network_info_primary()).get("network_name")!="testnet11":
        raise CashUnavailable("This reserve is limited to Chia Testnet11.")
    registry=evidence.registry.state
    histories=[h for h in evidence.economic_components.values() if isinstance(h.state,GenerationPool)]
    if len(histories)!=1: raise CashUnavailable("The current pool could not be verified.")
    history,=histories
    p=history.state
    if (p.component() not in registry.components or p.registry_id!=registry.launcher_id or
            hx(p.generation)!=snapshot["generationId"] or registry.generation!=p.generation):
        raise CashUnavailable("The pool does not belong to the current verified generation.")
    if registry.pause_mask & PauseScope.NEW_OFFERS:
        raise CashUnavailable("The protocol has paused new offers. Saved receipts remain available.")
    registry_tip=evidence.registry.verified_tip(registry.launcher_id,registry.inner())
    pool=history.verified_tip(p.launcher_id,p.inner())
    mod,bound=pool.inner.uncurry()
    if mod not in (kernel(),compiled("generation_pool_reserve_sale_v5")): raise CashUnavailable("This pool does not support exchanging SOLS for reserve cash.")
    args=fields(bound,8); state=fields(args[7],13); stat=fields(state[1],12)
    policy=compiled("generation_available_cash_policy_v1" if mod==kernel() else "generation_reserve_sale_policy_v1")
    if args[4].as_atom()!=policy.get_tree_hash():
        raise CashUnavailable("The reserve has no approved cash exchange policy.")
    if state[0]!=singleton_struct(p.launcher_id) or state[5].as_int()!=1 or state[12].as_int()<=1:
        raise CashUnavailable("The reserve is not initialized for cash exchange.")
    from solslot_puzzles.generation_pool import verify_cash_generation_authorities
    from solslot_puzzles.generation_statutes import GenerationStatutes
    statutes_histories=[h for h in evidence.economic_components.values() if isinstance(h.state,GenerationStatutes)]
    if len(statutes_histories)!=1 or admitted_asset is None:
        raise CashUnavailable("The settlement asset for this reserve has not been verified.")
    sh=statutes_histories[0];st=sh.state
    try:
        verify_cash_generation_authorities(p,registry=registry,statutes=st,
            sgt=runtime.index.anchor.issuance.bindings(),admitted_asset=admitted_asset)
    except ValueError as exc:
        raise CashUnavailable("The reserve and its authorized payment destinations could not be verified.") from exc
    if state[8].as_int():
        raise CashUnavailable("A cash quote is unavailable while the reserve has unsettled liabilities.")
    # A funded settlement may supersede the last valuation of any outstanding deed.
    if state[9].as_int():
        raise CashUnavailable("Cash redemption opens once the remaining reserve deeds have paid out or been sold.")
    if state[4].as_atom()!=digest([]) or state[6].as_int():
        raise CashUnavailable("The reserve inventory does not match its confirmed balance.")
    asset=bytes32(stat[10].as_atom()); sols=bytes32(stat[5].as_atom())
    if sols!=pool_token_tail_hash(p.launcher_id) or asset in (sols,bytes32.zeros):
        raise CashUnavailable("The reserve token identities could not be verified.")
    program=backing(p.generation,p.launcher_id,asset)
    if stat[7].as_atom()!=program.get_tree_hash():raise CashUnavailable("The reserve cash destination changed.")
    full=construct_cat_puzzle(CAT_MOD,asset,program).get_tree_hash()
    assets,total,reserved=(state[ix].as_int() for ix in (7,10,11))
    if not assets or assets%1000 or not 0<=reserved<total:
        raise CashUnavailable("There is no confirmed cash balance available for this exchange.")
    records=await node.get_coin_records_by_puzzle_hash_primary(hx(full),include_spent=False)
    if not isinstance(records,list) or not 1<=len(records)<=128:
        raise CashUnavailable("The available reserve coin could not be selected. No offer is required.")
    candidates=[]
    for raw in records:
        coin=Coin.from_json_dict(raw["coin"])
        rec=read_confirmed_coin(raw,coin.name())
        if not rec.spent_height and coin.puzzle_hash==full: candidates.append(coin)
    # This kernel uses one cash input per whole offer. Bound lineage reads and never
    # advertise the sum of fragments as payable in a single order.
    for coin in sorted(candidates,key=lambda c:(-int(c.amount),bytes(c.name())))[:16]:
        try: lineage=await confirmed_cat_receipt_lineage(provider=node,coin=coin,
                     expected_inner_hash=program.get_tree_hash(),expected_tail_hash=asset,primary_only=True)
        except ValueError: continue
        if not await current_evidence_unchanged(evidence,provider=node):
            raise CashUnavailable("The pool moved. Refresh for the latest quote.")
        return Reserve(pool,coin,lineage,policy,asset,sols,assets,total,reserved,
                       min(assets//1000,int(coin.amount)),"Reserve CAT",registry_tip)
    raise CashUnavailable("No spendable coin for the reserve payment asset was confirmed.")


def public_operation(row):
    b=SpendBundle.from_bytes(row["bundle"])
    return {"submissionVerified":bool(row["mempool_observed"] or row["state"]=="confirmed"),"operationId":row["id"],"state":row["state"],"quote":json.loads(row["terms"]),
            "spendBundleId":hx(b.name()),"payoutCoinId":row["payout"],"confirmationHeight":row["height"]}


def eligible_inputs(bundle):
    children={c.name() for c in bundle.additions()}
    return [spend for spend in bundle.coin_spends if spend.coin.name() not in children]


class CashDesk:
    def __init__(self,journal,*,reader=read_reserve,clock=time.time):
        self.journal,self.reader,self.clock=journal,reader,clock

    async def quote(self,runtime,vault,snapshot,tender,*,include_matching=False,expected_network_fee_mojos=0):
        if type(expected_network_fee_mojos) is not int or not 0<=expected_network_fee_mojos<2**64:
            raise ValueError("The network fee must be a whole number of mojos within the Chia amount range.")
        destination=verified_destination(vault,snapshot)
        reserve=await self.reader(runtime,snapshot)
        gross,parts=reserve.amounts(integer(tender))
        now=int(self.clock())
        terms=self.journal.quote({**{k:v for k,v in reserve.status().items() if k not in ("state","reason")},
            "generationId":snapshot["generationId"],"vaultLauncherId":vault,"expiresAt":reserve.expiry(now),"tenderMojos":tender,
            "destinationPuzzleHash":hx(destination),"poolCoinId":hx(reserve.pool.coin.name()),
            "cashCoinId":hx(reserve.cash.name()),"registryCoinId":hx(reserve.registry_tip.coin.name()),"grossMojos":str(gross),"netMojos":str(parts[0]),
            "feeMojos":str(sum(parts[1:])),"networkFeeMojos":str(expected_network_fee_mojos)},now)

        if include_matching:
            from solslot_puzzles.cash_offer_inputs import matching_inputs
            return {**terms,"matchingInputs":matching_inputs(terms,reserve.pool,reserve.cash,reserve.lineage,reserve.registry_tip)}
        return terms

    async def review(self,runtime,vault,snapshot,quote_id,encoded):
        from solslot_puzzles.generation_available_cash import prepare_cash_exit
        from .generation_sols_batches import parse_signed_order
        from .protocol_admission import admission_conditions
        dest=verified_destination(vault,snapshot)
        terms=self.journal.terms(vault,snapshot["generationId"],quote_id)
        # The existing offer parser bounds compressed size, decompression and spend count.
        # Chia caches thread-affine CLVM nodes. Keep parsing and offer assembly on their owning thread.
        orig=parse_signed_order(encoded)
        offer_bytes=encoded.encode("ascii")
        try: existing=self.journal.execution(vault,snapshot["generationId"],quote_id,by_quote=True)
        except LookupError: existing=None
        if existing:
            if hashlib.sha256(offer_bytes).hexdigest()!=existing["offer_hash"]:
                raise ValueError("Another signed offer is already saved for this quote.")
            return public_operation(existing)
        if terms["expiresAt"]<=int(self.clock()):raise ValueError("The quote expired. Get a fresh quote.")
        r=await self.reader(runtime,snapshot)
        if (terms["poolCoinId"]!=hx(r.pool.coin.name()) or terms["cashCoinId"]!=hx(r.cash.name())
                or terms.get("registryCoinId")!=hx(r.registry_tip.coin.name()) or terms["destinationPuzzleHash"]!=hx(dest)):
            raise ValueError("The quoted reserve has changed. Nothing was submitted.")
        pays=orig.requested_payments.get(r.asset)
        if (orig._bundle.aggregated_signature==G2Element() or not pays or len(pays)!=1
                or pays[0].puzzle_hash!=dest or int(pays[0].amount)!=int(terms["netMojos"])):
            raise ValueError("The signed offer must pay the exact quoted amount to your vault.")
        from solslot_puzzles.cash_offer_inputs import verify_cash_offer_network_fee
        network_fee=int(terms.get("networkFeeMojos","0"))
        verify_cash_offer_network_fee(orig, expected_network_fee_mojos=network_fee)
        order=prepare_cash_exit(pool=r.pool,cash=r.cash,cash_lineage=r.lineage,
                       original=orig,expires=terms["expiresAt"],policy=r.policy,registry_tip=r.registry_tip)
        if (order.tender!=int(terms["tenderMojos"]) or order.gross!=int(terms["grossMojos"]) or
                int(order.amounts[0])!=int(terms["netMojos"]) or sum(order.amounts[1:])!=int(terms["feeMojos"])):
            raise ValueError("The signed offer or reserve no longer matches the quote.")
        b=order.bundle
        # Only the holder's signed original offer may pay the explicitly chosen native fee.
        if sum(c.amount for c in b.removals())-sum(c.amount for c in b.additions())!=network_fee:
            raise ValueError("The final network fee differs from the amount you approved.")
        height,_=await _primary_peak(runtime.provider)
        await asyncio.to_thread(admission_conditions,b,height,"testnet11")
        for spend in eligible_inputs(b):
            rec=read_confirmed_coin(await runtime.provider.get_coin_record_by_name_primary(hx(spend.coin.name())),spend.coin.name())
            if rec.spent_height or rec.coin!=spend.coin:raise ValueError("An offer input has moved. Nothing was submitted.")
        full=construct_cat_puzzle(CAT_MOD,r.asset,dest).get_tree_hash_precalc(dest)
        candidates=[c for c in b.additions() if c.puzzle_hash==full and int(c.amount)==order.amounts[0]]
        if len(candidates)!=1:raise ValueError("The exact payout coin could not be verified.")
        if terms["expiresAt"]<=int(self.clock()):raise ValueError("The quote expired before review.")
        matched = order.matched_offer.to_bech32()
        from chia.wallet.trading.offer import Offer
        # A native .offer is offered for download only if an independent rebuilder gets identical bytes.
        exact = bytes(Offer.from_bech32(matched).to_valid_spend()) == bytes(b)
        return public_operation(self.journal.prepare(terms,offer_bytes,b,candidates[0],matched if exact else None))

    async def operation(self,runtime,vault,snapshot,ident,submit=False):
        from .chia_provider import ChiaProviderError
        gen=snapshot["generationId"]; node=runtime.provider
        row=self.journal.execution(vault,gen,ident); terms=json.loads(row["terms"])
        if hx(verified_destination(vault,snapshot))!=terms["destinationPuzzleHash"]:raise ValueError("Receiving vault changed.")
        bundle=SpendBundle.from_bytes(row["bundle"])
        height=await execution_confirmation_height(node,bundle,row["payout"],concurrent_inputs=True)
        if height is not None:
            self.journal.record(ident,"confirmed",height)
        else:
            spent=False
            for spend in eligible_inputs(bundle):
                raw=await node.get_coin_record_by_name_primary(hx(spend.coin.name()))
                if raw is None:raise CashUnavailable("The node could not verify all inputs. Your review is saved.")
                rec=read_confirmed_coin(raw,spend.coin.name())
                if rec.spent_height:
                    spent=True
                    raw_spend=await node.get_puzzle_and_solution_primary(hx(spend.coin.name()),rec.spent_height)
                    if raw_spend is None:raise CashUnavailable("The node is checking a spent input. Your review is saved.")
                    from chia_rs import CoinSpend
                    if CoinSpend.from_json_dict(raw_spend)!=spend:
                        self.journal.record(ident,"conflict")
                        return public_operation(self.journal.execution(vault,gen,ident))
            if spent:
                # Some evidence is still catching up. Never turn this into an expiry or push.
                raise CashUnavailable("The node is confirming the payout. Your review is saved.")
            elif terms["expiresAt"]<=int(self.clock()):
                self.journal.record(ident,"expired")
            elif submit:
                r=await self.reader(runtime,snapshot)
                if (hx(r.pool.coin.name())!=terms["poolCoinId"] or hx(r.cash.name())!=terms["cashCoinId"]
                        or hx(r.registry_tip.coin.name())!=terms.get("registryCoinId")):
                    raise ValueError("The reserve moved. Check this receipt before starting again.")
                self.journal.attempting(ident)
                if row["attempted"] and await node.observe_exact_protocol_bundle(bundle.to_json_dict()):
                    self.journal.observed(ident)
                else:
                    try:
                        await node.push_tx_confirmed_in_primary_mempool(bundle.to_json_dict(),required_coin_id=terms["cashCoinId"],
                                 required_spend_bundle_id=hx(bundle.name()),timeout_seconds=8,poll_seconds=0.25)
                        self.journal.observed(ident)
                    except ChiaProviderError:
                        # Outcome could be ambiguous. Only this exact saved bundle may be retried.
                        pass
            elif row["state"] in ("conflict","confirmed","expired"):
                self.journal.record(ident,"submitted" if row["attempted"] else "prepared")
        return public_operation(self.journal.execution(vault,gen,ident))
