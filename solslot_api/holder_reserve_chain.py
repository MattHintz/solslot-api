"""Seal native reserve reads against one synchronized primary, across ordinary block advances."""
import asyncio
from chia_rs.sized_bytes import bytes32
from .generation_chain_evidence import current_evidence_unchanged
from .generation_coin_evidence import read_confirmed_coin
from .holder_cash import CashUnavailable
from .holder_cash_journal import hx
from .sols_swap_execution import _primary_peak


async def require_descendant(node, earlier, later):
    if earlier==later:
        return
    h, digest=later
    if not 0<h-earlier[0]<=32:
        raise CashUnavailable("The reserve chain changed. Refresh the review.")
    for height in range(h,earlier[0],-1):
        raw=await node.get_block_record_primary(hx(digest))
        try:
            r=raw["block_record"]
            if (raw["success"] is not True or type(r["height"]) is not int or r["height"]!=height
                    or bytes32.from_hexstr(r["header_hash"])!=digest):
                raise ValueError
            digest=bytes32.from_hexstr(r["prev_hash"])
        except (KeyError,TypeError,ValueError,AttributeError) as exc:
            raise CashUnavailable("The original reserve block could not be verified.") from exc
    if digest!=earlier[1]:
        raise CashUnavailable("The original reserve block is no longer on the active chain.")


async def anchored_read(node, anchor, check):
    """Repeat only mutable inputs after an advance; reject forks, unavailable or unbounded proofs."""
    latest=await _primary_peak(node)
    previous=anchor
    for _ in range(3):
        await require_descendant(node,previous,latest)
        checked_at=await check(latest[0])
        end=await _primary_peak(node)
        if latest==end:
            if checked_at is not None and checked_at!=end[0]:
                raise CashUnavailable("The reserve fee and inputs have different chain heights.")
            return end
        previous,latest=latest,end
    raise CashUnavailable("The reserve inputs kept changing during verification. Try again.")


async def check_inputs(node,evidence,inputs,height,*,pending_ids=()):
    """Check exact identities, optional observed confirmation heights and pending bundle conflicts."""
    limits=asyncio.Semaphore(6)
    targets={}
    for cid,expected in inputs:
        if cid in targets and expected and targets[cid] and targets[cid]!=expected:
            raise ValueError("Mismatched confirmations for the same reserve coin.")
        targets[cid]=expected or targets.get(cid)
    async def live(cid,expected):
        async with limits:
            rec=read_confirmed_coin(await node.get_coin_record_by_name_primary(hx(cid)),cid)
            if rec.spent_height or rec.confirmed_height>height or (expected and rec.confirmed_height!=expected):
                raise CashUnavailable("The reserve inputs changed. Refresh the review.")
            if cid in pending_ids and await node.get_pending_spends_primary(hx(cid)) is not False:
                raise CashUnavailable("A reserve input is pending or could not be checked.")
    if any(r.spent_height or r.confirmed_height>height for r in evidence.current_records):
        raise CashUnavailable("The reserve authorities no longer match this chain view.")
    results=await asyncio.gather(current_evidence_unchanged(evidence,provider=node),
        *(live(cid,x) for cid,x in targets.items()),return_exceptions=True)
    for result in results:
        if isinstance(result, BaseException): raise result
    if results[0] is not True:
        raise CashUnavailable("The reserve authorities changed. Refresh the review.")
