"""Chia SpendSim transport for the production exact-bundle reconciliation code."""
from chia_rs import SpendBundle
from chia_rs.sized_bytes import bytes32
from types import SimpleNamespace as NS
from solslot_api.chia_provider import ChiaProvider
from tests.test_generation_recipient_evidence import Primary

class SimPrimary(Primary):
    def __init__(self,c):
        super().__init__(c.client)
        self.sim=c.sim
        self.primary=self
        self.config=NS(network='testnet11')
        self.pushes=[]
        self.advice=9999999
        self.minimum=0
        self.used=0
        self.reject_next=False

    async def get_network_info(self):
        return {'success':True,'network_name':'testnet11'}
    get_network_info_primary=get_network_info

    async def _primary_available(self):
        return True

    async def get_blockchain_state(self):
        return dict(success=True,blockchain_state={'sync':{'synced':True,'sync_mode':False},'mempool_min_fees':{'cost_5000000':self.minimum},
                    'peak':{'height':int(self.sim.block_height),'header_hash':self.sim.block_records[-1].header_hash.hex()}})
    get_blockchain_state_primary=get_blockchain_state

    async def get_fee_estimate(self,*,target_times,cost,require_primary):
        assert target_times==[300] and cost>0 and require_primary
        return dict(success=True,full_node_synced=True,peak_height=int(self.sim.block_height),
                    last_peak_timestamp=int(self.sim.timestamp),node_time_utc=int(self.sim.timestamp),
                    mempool_size=self.used,mempool_max_size=100_000_000_000,estimates=[self.advice])

    async def get_mempool_items_by_coin_name(self,name):
        coin=bytes32.from_hexstr(name)
        return [{'spend_bundle_id':identity.hex()} for identity,item in (await self.client.get_all_mempool_items()).items()
                if coin in {c.name() for c in item.to_spend_bundle().removals()}]
    async def get_coin_record_by_name(self,id):
        return await self.get_coin_record_by_name_primary(id)
    async def get_puzzle_and_solution(self,id,height):
        return await self.get_puzzle_and_solution_primary(id,height)
    observe_exact_protocol_bundle=ChiaProvider.observe_exact_protocol_bundle

    async def push_tx_confirmed_in_primary_mempool(self,data,*,required_coin_id,required_spend_bundle_id,**kwargs):
        bundle=SpendBundle.from_json_dict(data)
        assert required_coin_id in {'0x'+c.name().hex() for c in bundle.removals()}
        assert required_spend_bundle_id=='0x'+bundle.name().hex()
        self.pushes.append(required_spend_bundle_id)
        status,error=await self.client.push_tx(bundle)
        assert status.name=='SUCCESS' and error is None
        if self.reject_next:
            self.reject_next=False
            raise TimeoutError('lost response after mempool accepted')
        return await self.observe_exact_protocol_bundle(data)
