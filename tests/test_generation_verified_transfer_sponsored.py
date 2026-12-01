"""Public Testnet-like fixture, no live keys, nodes, wallets or payment."""
import asyncio
import gzip
import json
from pathlib import Path
from time import time
from types import SimpleNamespace as NS

import pytest
from chia.consensus.condition_tools import conditions_dict_for_solution,pkm_pairs_for_conditions_dict
from chia.types.blockchain_format.program import Program
from chia_rs import AugSchemeMPL,Coin,CoinSpend,SpendBundle
from chia_rs.sized_bytes import bytes32
from eth_keys import keys
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip

from solslot_api import generation_verified_deed_transfer as transfer
from solslot_api.evm_auth import _eip712_digest
from solslot_api.faucet import AGG_SIG_ME_DATA,Faucet
from solslot_api.generation_deed_swap_scope import CompanySwapGrant
from solslot_api.protocol_submission import ProtocolFeePolicy
from solslot_api.sols_swap_funding import hx
from solslot_api.sols_swap_store import SolsSwapStore


def fixture_inputs():
    saved=json.loads(gzip.decompress(Path(__file__).with_name("fixtures").joinpath("verified-transfer-native-inputs.json.gz").read_bytes()))
    def row(item):
        return (bytes32.from_hexstr(item["launcher"]),Program.from_bytes(bytes.fromhex(item["inner"][2:])),
                Coin.from_json_dict(item["coin"]),CoinSpend.from_json_dict(item["parent"]))
    return dict(generation=bytes32.from_hexstr(saved["generation"]),sender=SingletonTip(*row(saved["sender"])),
                recipient=SingletonTip(*row(saved["recipient"])),
                deed=HeldSmartDeedTip(bytes32.from_hexstr(saved["deed"]["mint"]),*row(saved["deed"])))


class Primary:
    config=NS(network="testnet11",primary_required=True)
    def __init__(self,company,when):
        self.company=company
        self.when=when
        self.sent=None
        self.sends=0
        self.confirmed=False
    async def get_fee_estimate(self,**args):
        assert args["require_primary"]
        return dict(full_node_synced=True,peak_height=5_000_000,mempool_size=0,mempool_max_size=100_000_000_000,
                    last_peak_timestamp=self.when,node_time_utc=int(time()),estimates=[10500],target_times=[300])
    async def get_coin_record_by_name_primary(self,name):
        coins=[self.company] if self.sent is None else [*self.sent.removals(),*self.sent.additions()]
        for coin in coins:
            if name==hx(coin.name()):
                removal=self.sent and coin in self.sent.removals()
                spent=5_000_001 if self.confirmed and removal else 0
                return dict(coin=coin.to_json_dict(),spent=bool(spent),spent_block_index=spent,
                            confirmed_block_index=4_999_980 if removal or self.sent is None else 5_000_001,
                            timestamp=self.when-40,coinbase=False)
    async def get_mempool_items_by_coin_name(self,name):
        return []
    async def observe_exact_protocol_bundle(self,raw):
        if self.sent is None:
            return None
        assert SpendBundle.from_json_dict(raw)==self.sent
        return dict(status="CONFIRMED" if self.confirmed else "MEMPOOL",confirmed_height=5_000_001 if self.confirmed else None)
    async def push_tx_confirmed_in_primary_mempool(self,raw,**limits):
        self.sent=SpendBundle.from_json_dict(raw)
        assert limits["required_coin_id"]==hx(self.company.name()) and limits["required_spend_bundle_id"]==hx(self.sent.name())
        self.sends+=1
        return dict(status="MEMPOOL")
    async def get_blockchain_state_primary(self):
        return dict(success=True,blockchain_state=dict(peak=dict(height=5_000_002,header_hash="0x"+"99"*32),
                                                        sync=dict(synced=True,sync_mode=False)))
    async def get_puzzle_and_solution_primary(self,name,height):
        spend,=(s for s in self.sent.coin_spends if hx(s.coin.name())==name)
        return spend.to_json_dict()
    async def get_block_record_by_height_primary(self,height):
        return dict(block_record=dict(height=height,header_hash="0x"+"99"*32))


@pytest.mark.asyncio
@pytest.mark.parametrize("first",["sender","recipient"])
async def test_signed_transfer_checkpoint_replay_and_recovery(first,tmp_path,monkeypatch):
    native=fixture_inputs()
    sender=AugSchemeMPL.key_gen(bytes([41])*32)
    recipient=keys.PrivateKey(bytes([42])*32)
    company=Faucet.from_seed_hex("88"*32,"testnet11")
    balance=2_000_000
    coin=Coin(bytes32.zeros,company.address_puzzle_hash,balance)
    now=int(time())
    node=Primary(coin,now-4)
    runtime=NS(provider=node)
    service=NS(provider=node,faucet=company,funding_guard=asyncio.Lock(),
               policy=ProtocolFeePolicy(enabled=True,maximum_mojos=100_000,maximum_funding_coin_mojos=balance),
               signing_public_key=company.key.wallet_pk)
    async def fee_signature(kind,operation,coin,conditions):
        assert kind=="TRANSFER"
        return company.sign_delegated_spend(coin,conditions)
    # Exercise the public-only client and the signer's independent native reconstruction.
    from solslot_api import generation_sponsor_transport as transport
    other_coin=Coin(bytes32(bytes([1])*32),coin.puzzle_hash,coin.amount)
    other_grant=CompanySwapGrant(recipient.public_key.to_checksum_address().lower(),hx(other_coin.name()),
                                company.address_hex,100_000,900_900,balance)
    scope=transfer.VerifiedTransferScope(hx(native["generation"]),hx(native["sender"].launcher_id),
        hx(native["recipient"].launcher_id),hx(native["deed"].launcher_id),hx(native["deed"].coin.name()),
        CompanySwapGrant(recipient.public_key.to_checksum_address().lower(),hx(coin.name()),company.address_hex,100_000,0,balance),
        now-5,now+200)
    snapshot=dict(owner=hx(sender.get_g1()),ownerPublicKey=hx(sender.get_g1()),vaultSessionFingerprint="scope-test")
    async def actual(*args):
        return native
    monkeypatch.setattr(transfer,"read_transfer_inputs",actual)
    store=SolsSwapStore(str(tmp_path/"wallet.sqlite"))
    runtime.settings=NS(network="testnet11",deployment_generation_id=scope.generation)
    runtime.current_vault_snapshot=lambda source:snapshot
    grants={"TRANSFER":scope.sponsor,"SWAP":other_grant}
    packets=transport.FeeRequests(store)
    journal=transport.SponsorSigningJournal(SolsSwapStore(str(tmp_path/"dedicated-fee.sqlite")))
    async def reconstruct(kind,op):
        return await transport.reconstruct_field_fee(kind,op,proposed=packets,store=store,runtime=runtime,
            company=service,transfer_scope=scope,swap_scope=None)
    async def request(kind,op):
        return await transport.sign_reviewed_testnet_fee(kind,op,grants=grants,ends=scope.ends,
            reconstruct=reconstruct,record=journal,sign=company.sign_delegated_spend)
    service=transport.CompanyFeeClient(provider=node,public_key=company.key.wallet_pk,policy=service.policy,
        request_signature=request,grants=grants,ends=scope.ends,requests=packets)
    args=dict(runtime=runtime,scope=scope,snapshot=snapshot,store=store)
    with pytest.raises(transfer.TransferReviewNotFound):
        await transfer.prepare_transfer(**args,service=service,recover_only=True)
    review=await transfer.prepare_transfer(**args,service=service,recover_only=False)
    assert (await transfer.prepare_transfer(**args,service=service,recover_only=True))==review
    refreshed=snapshot|dict(vaultSessionFingerprint="renewed-cookie")
    assert await transfer.prepare_transfer(**(args|dict(snapshot=refreshed)),service=service,recover_only=True)==review
    with pytest.raises(ValueError):
        await transfer.prepare_transfer(**(args|dict(snapshot=refreshed|dict(ownerPublicKey=hx(AugSchemeMPL.key_gen(bytes([46])*32).get_g1())))),service=service,recover_only=True)
    args["snapshot"]=refreshed
    r=review["review"]
    sp=transfer.sender_review_spend({**native,"timestamp":r["timestamp"]})
    pairs=pkm_pairs_for_conditions_dict(conditions_dict_for_solution(sp.puzzle_reveal,sp.solution,700_000_000),
                                         sp.coin,AGG_SIG_ME_DATA["testnet11"])
    sage=hx(AugSchemeMPL.aggregate([AugSchemeMPL.sign(sender,m) for pk,m in pairs if pk==sender.get_g1()]))
    meta=hx(recipient.sign_msg_hash(_eip712_digest(r["recipientTypedData"])).to_bytes())
    signatures=dict(sender=sage,recipient=meta)
    returns=dict(service=service,operation=review["operationHash"],hash_value=review["reviewHash"])
    with pytest.raises(ValueError):
        await transfer.return_transfer(**args,**returns,side="recipient",signature=hx(keys.PrivateKey(bytes([43])*32).sign_msg_hash(
            _eip712_digest(r["recipientTypedData"])).to_bytes()))
    first_reply=await transfer.return_transfer(**args,**returns,side=first,signature=signatures[first])
    assert first_reply[first+"Signed"] and first_reply["stage"]=="AWAITING_SIGNATURES" and node.sends==0
    with pytest.raises(ValueError):
        await transfer.observe_transfer(**args,operation=review["operationHash"],send=True)
    args["store"]=SolsSwapStore(store.path)
    second="recipient" if first=="sender" else "sender"
    sealed=await transfer.return_transfer(**args,**returns,side=second,signature=signatures[second])
    assert sealed["stage"]=="SEALED" and node.sends==0
    assert sealed==await transfer.return_transfer(**args,**returns,side=second,signature=signatures[second])
    args["store"]=SolsSwapStore(store.path)
    for _ in range(2):
        assert (await transfer.observe_transfer(**args,operation=review["operationHash"],send=True))["stage"]=="MEMPOOL"
    assert node.sends==1
    node.confirmed=True
    confirmed=await transfer.observe_transfer(**args,operation=review["operationHash"])
    assert confirmed["stage"]=="CONFIRMED" and confirmed["confirmedHeight"]==5_000_001 and node.sends==1
    assert (await transfer.prepare_transfer(**args,service=service,recover_only=False))==confirmed
