"""Verify a returned Testnet wallet bundle against the independently rebuilt deposit.

The receipt, canonical candidate and payer parameters come from the retained
owner-bound review and fresh native evidence. Only the bundle comes from the wallet.
"""
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import SpendBundle
from solslot_puzzles import load_puzzle
from .generation_deed_swap import prepare_buyer_fee_spend
from .protocol_admission import admission_conditions, require_absolute_admission

DEPOSIT_ROLES=('sols_settlement','statutes','vault','held_deed','smart_deed','pool','pause_registry','sols_reserve')

def singleton_inner(spend):
    from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD
    outer,args=Program.from_bytes(bytes(spend.puzzle_reveal)).uncurry()
    items=list(args.as_iter())
    if outer!=SINGLETON_MOD or len(items)!=2 or spend.coin.amount!=1:
        raise ValueError('Expected a one-mojo singleton spend')
    return items[1]

def inner_solution(spend):
    outer=list(Program.from_bytes(bytes(spend.solution)).as_iter())
    if len(outer)!=3 or outer[1].as_int()!=1:
        raise ValueError('Invalid singleton solution')
    return list(outer[2].as_iter())

def verify_signed_native_deposit(receipt,candidate,bundle,*,registry,payer_coin,public_key,key_kind,fee_mojos,height,peak_time):
    """Return canonical signed bytes for journaling after wallet, custody, fee and CLVM validation."""
    if candidate.direction!='DEED_TO_SOLS' or candidate.spend_roles!=DEPOSIT_ROLES or len(candidate.coin_spends)!=8:
        raise ValueError('Expected eight current-generation deposit inputs')
    spends=dict(zip(DEPOSIT_ROLES,candidate.coin_spends,strict=True))
    reg=spends['pause_registry'];statutes=spends['statutes'];pool=spends['pool'];vault=spends['vault']
    if reg.coin!=registry.registry_tip.coin or singleton_inner(reg)!=registry.registry.inner():
        raise ValueError('Registry differs from the confirmed authority')
    permission=Program.to([b'AUTHORIZE_NEW',reg.coin.name(),[4,statutes.coin.puzzle_hash,receipt.operation_hash,
                          [b'SOLS_EXCHANGE',pool.coin.name(),receipt.record.collection_id]]])
    if Program.to(inner_solution(reg))!=permission or registry.registry.pause_mask&4:
        raise ValueError('Registry permission differs from the exact unpaused exchange')
    if vault.coin.name()!=receipt.vault_coin_id or pool.coin.name()!=receipt.pool_coin_id or candidate.vault_coin_id!=vault.coin.name():
        raise ValueError('Vault or pool differs from reviewed custody')
    if receipt.quote_expires_at<=peak_time or candidate.required_backing_mojos!=receipt.deed_to_sols_quote.fresh_sols_mojos_minted:
        raise ValueError('Quote expired or issuance backing changed')
    fee=prepare_buyer_fee_spend(receipt,candidate,payer_coin=payer_coin,public_key=public_key,key_kind=key_kind,fee_mojos=fee_mojos)
    expected={s.coin.name():s for s in (*candidate.coin_spends,fee)}
    if len(expected)!=9 or len(bundle.coin_spends)!=9 or {s.coin.name() for s in bundle.coin_spends}!=expected.keys():
        raise ValueError('Returned wallet inputs differ from the exact funded deposit')
    mod,fields=singleton_inner(vault).uncurry()
    if mod!=load_puzzle('vault_singleton_inner_generation_v1.clsp'):
        raise ValueError('Expected generation vault')
    owner_type=list(fields.as_iter())[2].as_int()
    if owner_type not in (1,3):
        raise ValueError('Unsupported deposit wallet')
    for received in bundle.coin_spends:
        original=expected[received.coin.name()]
        if received.coin==vault.coin and owner_type==3:
            outer=list(Program.from_bytes(bytes(vault.solution)).as_iter());fields=inner_solution(vault)
            auth=list(fields[4].as_iter());supplied=list(inner_solution(received)[4].as_iter())
            if len(auth)!=5 or auth[2].atom!=b'' or len(supplied)!=5 or supplied[2].atom is None or len(supplied[2].atom)!=64:
                raise ValueError('Expected the EVM owner signature in its reviewed slot')
            auth[2]=supplied[2];fields[4]=Program.to(auth);outer[2]=Program.to(fields)
            original=make_spend(vault.coin,Program.from_bytes(bytes(vault.puzzle_reveal)),Program.to(outer))
        if bytes(received)!=bytes(original):
            raise ValueError('Returned wallet spend differs from reviewed bytes')
    received_by_coin = {spend.coin.name(): spend for spend in bundle.coin_spends}
    canonical_bundle = SpendBundle([received_by_coin[identity] for identity in expected], bundle.aggregated_signature)
    conditions=admission_conditions(canonical_bundle,height,'testnet11')
    require_absolute_admission(conditions,height=height,peak_time=peak_time)
    if conditions.reserve_fee!=fee_mojos or conditions.removal_amount-conditions.addition_amount!=fee_mojos:
        raise ValueError('Actual transaction fee differs from the buyer approval')
    return canonical_bundle
