"""Verify one retained native plan against the reviewed seal and confirmed spends."""
import asyncio
from hashlib import sha256
from chia.types.blockchain_format.program import Program
from chia_rs import G2Element
from solslot_puzzles.generation_economic_reader import reconstruct_economic_successor
from solslot_puzzles.generation_mint import GenerationMint, MainnetMintEdition
from solslot_puzzles.generation_registry_reader import exact_list
from ..generation_registry_evidence import _spend
from ..generation_coin_evidence import read_confirmed_coin
from ..native_admin_identity import check_primary_network
from . import mint_observer as observer
from .workflow import Host, Plan, SCHEMA
from .issuer_review import MINT, MARK, canonical
from .mint_preflight import require, h, GENERATION, COLLECTION


def _check_plan(plan,host):
    require(type(plan) is Plan and type(host) is Host,'retained plan and trusted host required')
    op=plan.operation
    ed=host.seal.edition
    intent=plan.intent
    require(type(ed) is MainnetMintEdition and h(ed.collection)==COLLECTION
            and h(ed.generation)==GENERATION and host.anchor.issuance.generation==op.generation==ed.generation
            and host.anchor.administrator.identity_vaults[0].network=='mainnet'
            and ed.commitment==intent.edition and ed.bill().get_tree_hash()==intent.bill
            and host.seal.source_sha256==intent.source_sha256 and op.kind=='MINT_COLLECTION'
            and len(op.spends)==204 and len(op.successors)==4 and len(ed.rows)==100
            and op.spends[2].coin.name()==intent.mint_coin and op.commitment==plan.commitment
            and ed.valuation.valid_after<=plan.checked_at<plan.expires_at==MARK[5]
            and [h(ed.valuation.collection_id),*ed.valuation.as_program_value()[1:]]==MARK,
            'wrong retained issuance')
    mint,=[v for v in host.anchor.economic_components if type(v) is GenerationMint]
    require(h(mint.inner().get_tree_hash())==MINT,'wrong issuer')
    _,_,solution=exact_list(Program.from_bytes(bytes(op.spends[0].solution)),3)
    tag,identity,args=exact_list(solution,3)
    proposal,bill,*_=exact_list(args,5)
    require(tag.as_atom()==b'EXECUTE' and identity.as_atom()==op.spends[0].coin.name()
            and proposal.as_atom()==intent.proposal and bill==ed.bill(),'wrong approved action')
    transition=reconstruct_economic_successor(op.spends[2],mint)
    require(transition.edition==ed and transition.successor==op.successors[2].coin
            and transition.after.issued_count==100,'issuer did not consume the exact edition')
    for i,tip in enumerate(op.successors):
        require(tip.parent==op.spends[i],'wrong authority successor')
    units=mint.inventories(ed)
    require(op.auxiliary_outputs==tuple(x.coin for x in units) and
            tuple(op.spends[5::2])==tuple(x.launcher_spend for x in units)
            and all(row.launcher_parent==spend.coin.name() and
                    spend.coin.puzzle_hash==host.seal.funding_puzzle and
                    1<=spend.coin.amount<=host.seal.funding_limit_mojos
                    for row,spend in zip(ed.rows,op.spends[4::2],strict=True)),
            'wrong launcher, funding or inventory')
    return units


async def receipt(*, host: Host, plan: Plan, confirmed_height: int) -> dict:
    """Exact historical issuance. Does not assert current availability or fee bundle ID."""
    provider=host.provider
    node=provider.primary
    observer._primary(provider,node)
    require(type(confirmed_height) is int and confirmed_height>0,'missing confirmation height')
    units=_check_plan(plan,host)
    op=plan.operation
    async with asyncio.timeout(30):
        await check_primary_network(provider,'mainnet')
        peak=await observer._peak(provider)
        require(confirmed_height<=peak[0],'height is ahead of the primary')
        limit=asyncio.Semaphore(5)

        async def verify(coin,spend=None,created=False):
            async with limit:
                key=h(coin.name())
                raw=await provider.get_coin_record_by_name_primary(key)
                record=read_confirmed_coin(raw,coin.name())
                require(record.coin==coin and (not created or record.confirmed_height==confirmed_height)
                        and record.spent_height<=peak[0],'output lacks exact same-block creation')
                if spend is not None:
                    require(record.spent_height==confirmed_height,'input lacks same-block spend')
                    data=await provider.get_puzzle_and_solution_primary(key,confirmed_height)
                    require(bytes(_spend(data,coin))==bytes(spend),'confirmed spend differs from reviewed bytes')

        jobs=[verify(s.coin,s,i>=5 and i%2==1) for i,s in enumerate(op.spends)]
        jobs.extend(verify(c,created=True) for c in (*op.auxiliary_outputs,*(s.coin for s in op.successors)))
        results=await asyncio.gather(*jobs,return_exceptions=True)
        for r in results:
            if isinstance(r,BaseException):
                raise r
        require(await observer._peak(provider)==peak,'peak changed during receipt verification')
        observer._primary(provider,node)
        return dict(schema=SCHEMA,stage='ISSUANCE_CONFIRMED',generationId=GENERATION,
            network='mainnet',proposalId=h(plan.intent.proposal),editionHash=h(plan.intent.edition),
            sourceSha256=h(plan.intent.source_sha256),protocolCommitment=h(plan.commitment),
            confirmedHeight=confirmed_height,observedHeight=peak[0],observedPeak=h(peak[1]),deedCount=100,
            inventory=[dict(launcherId=h(u.launcher_spend.coin.name()),coinId=h(u.coin.name())) for u in units])


def journal_document(plan,fee_cap):
    require(type(fee_cap) is int and 0<=fee_cap<=1_000_000_000,'fee cap required')
    return dict(schema=SCHEMA,kind='MINT_COLLECTION',network='mainnet',generationId=GENERATION,
        requestKey='mint:'+h(plan.intent.source_sha256),feeCapMojos=fee_cap,
        proposalId=h(plan.intent.proposal),billHash=h(plan.intent.bill),editionHash=h(plan.intent.edition),
        sourceSha256=h(plan.intent.source_sha256),protocolCommitment=h(plan.commitment),deedCount=100,
        expiresAt=plan.expires_at)


def validate_journal(host,plan,operation,key,fee_cap,now,document,digest):
    """Validate the signed protocol addition to the journal. No fee attachment or dispatch."""
    _check_plan(plan,host)
    expected=journal_document(plan,fee_cap)
    require(plan.checked_at<=now<=plan.checked_at+30 and now<plan.expires_at and
            key==expected['requestKey'] and canonical(document)==canonical(expected)
            and digest==h(sha256(canonical(expected)).digest()) and
            operation==plan.operation.with_aggregated_signature(operation.aggregated_signature)
            and operation.aggregated_signature!=G2Element(),'invalid journal review or stale plan')
    from chia_rs import MEMPOOL_MODE, get_flags_for_height_and_constants, validate_clvm_and_signature
    from chia.consensus.default_constants import DEFAULT_CONSTANTS
    constants=DEFAULT_CONSTANTS
    flags=MEMPOOL_MODE|get_flags_for_height_and_constants(plan.height,constants)
    conditions,*_=validate_clvm_and_signature(operation.bundle(),constants.MAX_BLOCK_COST_CLVM,constants,flags)
    require(conditions.before_seconds_absolute==plan.expires_at and conditions.seconds_absolute<=now
            and conditions.removal_amount==conditions.addition_amount,'unexpected expiration or network fee')
