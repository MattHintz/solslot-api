"""A real mainnet-domain vault launch and ID stamp in Chia's isolated simulator."""
from dataclasses import replace
from secrets import token_bytes

import pytest
from chia._tests.util.spend_sim import SpendSim, SimClient
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (generate_launcher_coin,launch_conditions_and_coinsol,puzzle_for_singleton)
from chia_rs import AugSchemeMPL,Coin,G2Element,SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint32,uint64
from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_keys import keys

from solslot_api.generation_customer_vault import resolve_native_identity_vault
from solslot_api.mainnet_card_receipts import match_owner
from solslot_puzzles.generation_vault import vault_inner,vault_module
from solslot_puzzles.generation_vault_identity import build_generation_identity_bundle
from solslot_puzzles.vault_driver import (AUTH_TYPE_BLS,AUTH_TYPE_SECP256K1,compact_signature_from_evm,
    eip712_typed_data_for_vault_spend,one_leaf_merkle_root,puzzle_hash_for_p2_vault)
from solslot_puzzles.zkpassport_bridge_driver import make_bridge_policy_hash
from .test_generation_customer_launch import fixture


@pytest.mark.asyncio
@pytest.mark.parametrize('scheme',['chia_bls','evm'])
async def test_mainnet_owner_reconstructs_original_launch_bridge_and_latest_coin(scheme):
    from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE
    assert bytes(DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA)==bytes(MAINNET_GENESIS_CHALLENGE)
    validators=[AugSchemeMPL.key_gen(token_bytes(32)) for _ in range(3)]
    pubkeys=[bytes(k.get_g1()) for k in validators]
    policy=make_bridge_policy_hash(pubkeys,2)
    bindings=replace(fixture()[2],network='mainnet',vault_module=vault_module('mainnet').get_tree_hash(),bridge_policy=policy)
    if scheme=='chia_bls':
        owner=AugSchemeMPL.key_gen(token_bytes(32));key=bytes(owner.get_g1());kind=AUTH_TYPE_BLS;identity='0x'+key.hex()
    else:
        owner=Account.create();key=keys.PrivateKey(owner.key).public_key.to_compressed_bytes();kind=AUTH_TYPE_SECP256K1;identity=owner.address.lower()
    async with SpendSim.managed(None,defaults=DEFAULT_CONSTANTS) as sim:
        cli=SimClient(sim);acs=Program.to(1)
        for _ in range(3): await sim.farm_block(acs.get_tree_hash())
        parents=[r.coin for r in await cli.get_coin_records_by_puzzle_hash(acs.get_tree_hash())]
        launcher=generate_launcher_coin(parents[0],uint64(1)).name()
        args=dict(vault_launcher_id=launcher,owner_pubkey=key,auth_type=kind,members_merkle_root=one_leaf_merkle_root(key),
                  pool_launcher_id=bindings.pool_launcher,zkpassport_bridge_policy_hash=policy,network='mainnet')
        inner=vault_inner(**args)
        conds,launch=launch_conditions_and_coinsol(parents[0],inner,[],uint64(1))
        bridge=Coin(parents[1].name(),policy,1)
        bundle=SpendBundle([make_spend(parents[0],acs,Program.to(conds+[[51,acs.get_tree_hash(),parents[0].amount-1]])),launch,
                            make_spend(parents[1],acs,Program.to([[51,policy,1],[51,acs.get_tree_hash(),parents[1].amount-1]]))],G2Element())
        assert await cli.push_tx(bundle)==(MempoolInclusionStatus.SUCCESS,None)
        await sim.farm_block()
        eve=Coin(launcher,puzzle_for_singleton(launcher,inner).get_tree_hash(),1)
        stamp=bytes32(b'r'*32); t=int(sim.timestamp); compact=None
        if scheme=='evm':
            typed=eip712_typed_data_for_vault_spend(b'z',stamp,eve.name(),network='mainnet')
            compact=compact_signature_from_evm('0x'+Account.sign_message(encode_typed_data(full_message=typed),owner.key).signature.hex())
        stamped=build_generation_identity_bundle(network='mainnet',bridge_parent_id=bridge.parent_coin_info,bridge_amount=1,
              validator_pubkeys=pubkeys,threshold=2,signer_indices=[0,1],vault_coin=eve,vault_launcher_id=launcher,
              owner_pubkey_bytes=key,auth_type=kind,members_merkle_root=one_leaf_merkle_root(key),pool_launcher_id=bindings.pool_launcher,
              new_identity_attest_root=stamp,attestation_leaf_hash=bytes32(b'l'*32),scoped_nullifier=bytes32(b'n'*32),nullifier_type=1,
              service_scope_hash=bytes32(b's'*32),service_subscope_hash=bytes32(b'u'*32),current_timestamp=t,proof_timestamp=t,
              lineage_proof=LineageProof(parent_name=parents[0].name(),amount=uint64(1)),signature_data=compact)
        sigs=[AugSchemeMPL.sign(k,bytes(stamped.bridge.validator_message)+bridge.name()+MAINNET_GENESIS_CHALLENGE) for k in validators[:2]]
        if scheme=='chia_bls':
            sigs.append(AugSchemeMPL.sign(owner,bytes(Program.to([b'z',stamp,eve.name()]).get_tree_hash())+eve.name()+MAINNET_GENESIS_CHALLENGE))
        assert await cli.push_tx(SpendBundle(list(stamped.spend_bundle.coin_spends),AugSchemeMPL.aggregate(sigs)))==(MempoolInclusionStatus.SUCCESS,None)
        await sim.farm_block()
        class Primary:
            async def get_network_info_primary(self):return {'network_name':'mainnet','network_prefix':'xch','genesis_challenge':'0x'+MAINNET_GENESIS_CHALLENGE.hex()}
            async def get_blockchain_state_primary(self):return {'blockchain_state':{'sync':{'synced':True,'sync_mode':False}}}
            async def get_coin_record_by_name_primary(self,id):
                r=await cli.get_coin_record_by_name(bytes32.from_hexstr(id))
                return r.to_json_dict() if r else None
            async def get_puzzle_and_solution_primary(self,id,height):
                return (await cli.get_puzzle_and_solution(bytes32.from_hexstr(id),uint32(height))).to_json_dict()
        tip=await resolve_native_identity_vault(bindings=bindings,launcher=launcher,provider=Primary(),network='mainnet')
        assert tip.network=='mainnet' and tip.root==stamp and tip.bridge_coin_id==bridge.name() and tip.coin.parent_coin_info==eve.name()
        assert match_owner({'authType':scheme,'sub':identity},'0x'+launcher.hex(),tip,'0x'+bindings.generation.hex())==(
               kind,key,'0x'+puzzle_hash_for_p2_vault(launcher).hex())
        with pytest.raises(ValueError): await resolve_native_identity_vault(bindings=bindings,launcher=launcher,provider=Primary(),network='testnet11')
