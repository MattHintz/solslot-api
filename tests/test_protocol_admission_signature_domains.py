"""Legitimate ordinary BLS spends must use the same fork domains as the wallet and Testnet11 node."""
from functools import lru_cache
from importlib.resources import files

import pytest
import yaml
from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.consensus.constants import replace_str_to_bytes
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.condition_opcodes import ConditionOpcode as Op
from chia_rs import AugSchemeMPL, Coin, MEMPOOL_MODE, SpendBundle, get_flags_for_height_and_constants, validate_clvm_and_signature
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_api.protocol_admission import admission_conditions
from solslot_api.protocol_submission import ProtocolSubmissionError


DOMAINS = (Op.AGG_SIG_PARENT, Op.AGG_SIG_PUZZLE, Op.AGG_SIG_AMOUNT, Op.AGG_SIG_PUZZLE_AMOUNT,
           Op.AGG_SIG_PARENT_AMOUNT, Op.AGG_SIG_PARENT_PUZZLE, Op.AGG_SIG_ME)
HEIGHT = 5_049_437


@lru_cache
def distribution(network):
    override = yaml.safe_load(files('chia.util').joinpath('initial-config.yaml').read_text())['network_overrides']['constants'][network]
    return replace_str_to_bytes(DEFAULT_CONSTANTS, **override)


def wallet_spend(op, network):
    constants = distribution(network)
    sk = AugSchemeMPL.key_gen(b'synthetic, local Chia test only!' * 2)
    to = bytes32(b'R'*32)
    puzzle = Program.to((1, [[op, bytes(sk.get_g1()), b'receive one test deed'], [51, to, 2000]]))
    coin = Coin(bytes32(b'P'*32), puzzle.get_tree_hash(), uint64(2000))
    spend = make_spend(coin, puzzle, Program.to([]))
    conditions = conditions_dict_for_solution(spend.puzzle_reveal, spend.solution, constants.MAX_BLOCK_COST_CLVM)
    ((pk,message),) = pkm_pairs_for_conditions_dict(conditions, coin, constants.AGG_SIG_ME_ADDITIONAL_DATA)
    assert pk == sk.get_g1()
    return SpendBundle([spend], AugSchemeMPL.sign(sk,message))


def native(bundle, network):
    cc = distribution(network)
    flags = MEMPOOL_MODE | get_flags_for_height_and_constants(HEIGHT, cc)
    return validate_clvm_and_signature(bundle, cc.MAX_BLOCK_COST_CLVM, cc, flags)[0]


@pytest.mark.parametrize('op',DOMAINS,ids=[o.name for o in DOMAINS])
def test_all_scoped_signatures_follow_real_testnet11_wallet_and_node(op):
    good = wallet_spend(op,'testnet11')
    other_chain = wallet_spend(op,'mainnet')
    assert good.coin_spends == other_chain.coin_spends
    assert good.aggregated_signature != other_chain.aggregated_signature
    assert native(good,'testnet11').cost > 0
    assert native(other_chain,'mainnet').cost > 0
    with pytest.raises(ValueError, match='(?i)signature'):
        native(good,'mainnet')
    with pytest.raises(ValueError, match='(?i)signature'):
        native(other_chain,'testnet11')
    assert admission_conditions(good,HEIGHT,'testnet11').cost > 0
    with pytest.raises(ProtocolSubmissionError,match='signature'):
        admission_conditions(other_chain,HEIGHT,'testnet11')
    with pytest.raises(ProtocolSubmissionError,match='restricted'):
        admission_conditions(other_chain,HEIGHT,'mainnet')


def test_generic_unscoped_signature_keeps_chia_semantics_and_no_new_network_opens():
    # AGG_SIG_UNSAFE deliberately has no network suffix; this tests Chia compatibility,
    # not permission for a buyer action. Escrow and vault signers require their own specific spend.
    raw=wallet_spend(Op.AGG_SIG_UNSAFE,'testnet11')
    assert raw==wallet_spend(Op.AGG_SIG_UNSAFE,'mainnet')
    assert admission_conditions(raw,HEIGHT,'testnet11').cost>0
    with pytest.raises(ProtocolSubmissionError,match='restricted'):
        admission_conditions(raw,HEIGHT,'mainnet')
