"""Confirm a single reviewed Ethereum Sepolia order from independent public nodes."""
from __future__ import annotations

import hashlib
from pathlib import Path

from eth_abi import decode, encode
from pydantic import BaseModel, ConfigDict, Field, model_validator
from typing import Annotated, Literal
from web3 import Web3

from solslot_puzzles.payment_artifacts_v3 import purchase_batch_from_json
from solslot_puzzles.sepolia_primary_payment import is_sepolia_usdc
from .base_settlement_proof import settlement_hint, verify_base_settlement
from .escrow_deposit import ESCROW_DEPOSIT_ABI, _deposit, rpc_hex
from .external_settlement import base_evidence_hash
from .inventory_recovery import hx
from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault

ETH, BASE = 11155111, 84532
ETH_SELECTOR, BASE_SELECTOR = 16015286601757825753, 10344971235874465080
USDC = '0x1c7d4b196cb0c7b01d743fbc6116a902379c7238'
Hash = Annotated[str, Field(pattern=r'^0x[0-9a-f]{64}$')]
Address = Annotated[str, Field(pattern=r'^0x[0-9a-f]{40}$')]


class Target(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    address: Address
    runtimeHash: Hash


class ReceiptProfile(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    schemaName: Literal['solslot.ethereum-sepolia-order-receipt.v1']
    network: Literal['testnet11']
    paymentId: Hash
    purchaseId: Hash
    batchHash: Hash
    buyer: Address
    merchant: Address
    vault: Hash
    deeds: tuple[Hash, Hash]
    spoke: Target
    sourceRouter: Target
    token: Target
    gateway: Target
    hubRouter: Target
    portal: Target
    returnPuzzleHash: Hash

    @model_validator(mode='after')
    def exact_assets(self):
        if self.deeds[0] == self.deeds[1] or self.token.address != USDC or self.buyer == self.merchant:
            raise ValueError('Invalid Ethereum order profile')
        return self


class ReceiptHints(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    outcome: Literal['DELIVERED', 'REFUNDED']
    sourceTransactionHash: Hash
    hubWarpResultTransactionHash: Hash | None = None
    hubForwardTransactionHash: Hash | None = None
    sourceResultTransactionHash: Hash | None = None
    refundScheduleTransactionHash: Hash | None = None

    @model_validator(mode='after')
    def exact_hints(self):
        result = (self.hubWarpResultTransactionHash, self.hubForwardTransactionHash, self.sourceResultTransactionHash)
        if self.outcome == 'DELIVERED' and (not all(result) or self.refundScheduleTransactionHash):
            raise ValueError('All three relay transactions are required for a delivery')
        if self.outcome == 'REFUNDED' and (any(result) or not self.refundScheduleTransactionHash):
            raise ValueError('The original refund schedule is required')
        return self


class ReceiptUnavailable(RuntimeError):
    pass


def must(ok, text):
    if not ok:
        raise ValueError(text)


def load_profile(settings):
    path = settings.ethereum_sepolia_receipt_profile_path
    pin = settings.ethereum_sepolia_receipt_profile_sha256
    if settings.network != 'testnet11' or not path or not pin:
        raise ReceiptUnavailable('This Ethereum order observer is disabled')
    with Path(path).open('rb') as stream:
        data = stream.read(16385)
    must(len(data) < 16385 and hashlib.sha256(data).hexdigest() == pin, 'Ethereum order profile changed')
    return ReceiptProfile.model_validate_json(data)


def make_clients(settings):
    urls = (settings.ethereum_sepolia_receipt_rpc_url, settings.payment_omnichain_rpc_url)
    if not all(url and url.startswith('https://') for url in urls) or urls[0] == urls[1]:
        raise ReceiptUnavailable('Independent Ethereum and Base HTTPS readers are required')
    return tuple(Web3(Web3.HTTPProvider(url, request_kwargs={'timeout': 2}, exception_retry_configuration=None)) for url in urls)


def final_receipt(node, tx, final):
    receipt = node.eth.get_transaction_receipt(tx)
    block = node.eth.get_block(receipt.blockNumber)
    must(receipt.status == 1 and rpc_hex(receipt.transactionHash) == tx and receipt.blockHash == block.hash
         and block.number <= final.number and len(receipt.logs) <= 4096, 'Missing or unfinalized transaction')
    return receipt, block


def event(receipt, target, sig, indexed, argtypes):
    topics = [Web3.keccak(text=sig), *indexed]
    logs = [log for log in receipt.logs if log.address.lower() == target and log.topics[:len(topics)] == topics]
    must(len(logs) == 1, 'Required event is absent or ambiguous')
    row = logs[0]
    must(not row.get('removed', False) and row.blockHash == receipt.blockHash and row.transactionHash == receipt.transactionHash,
         'Event provenance changed')
    value = decode(argtypes, bytes(row.data), strict=True)
    must(encode(argtypes,value) == bytes(row.data), 'Noncanonical event data')
    return row, value


def code_at(node, targets, heights):
    for height in set(heights):
        for t in targets:
            code = node.eth.get_code(Web3.to_checksum_address(t.address),block_identifier=height)
            must(bool(code) and rpc_hex(Web3.keccak(code)) == t.runtimeHash, 'Contract code changed')


def purchase_inputs(profile, operation, stored):
    e = operation.evidence
    batch = purchase_batch_from_json(stored.purchase_artifact)
    first = batch.artifacts[0]
    must(stored.external_message == e and stored.rail in ('evm_usdc','base_usdc') and operation.payment_rail=='base_usdc'
         and operation.delivery_kind=='smartdeed' and profile.paymentId==operation.external_payment_id==e['globalPaymentId']
         and profile.purchaseId==operation.purchase_id==stored.purchase_id==hx(batch.purchase_id)
         and profile.batchHash==stored.artifact_hash==hx(batch.batch_hash) and profile.buyer==e['depositor']
         and profile.vault==hx(first.vault_launcher_id) and profile.deeds==tuple(hx(a.deed_launcher_id) for a in batch.artifacts)
         and batch.quantity==2 and batch.total_rail_amount==int(e['amount'])==1000000
         and all(a.rail_chain_id == ETH and is_sepolia_usdc(a) and a.rail_asset_decimals == 6
                 and a.rail_amount == 500000 and a.base_amount_minor == 49 and a.technology_fee_minor == 1
                 and a.vault_launcher_id == first.vault_launcher_id and a.vault_p2_puzzle_hash == puzzle_hash_for_p2_vault(a.vault_launcher_id)
                 for a in batch.artifacts)
         and e['settlementToken']==USDC and e['source']['spoke']==profile.spoke.address and e['source']['chainId']==ETH
         and e['hub']['chainId']==BASE, 'Original Ethereum payment does not match both Chia deeds')
    return batch


def verify_chains(profile, clients, e, batch, hints, source_url):
    source, hub = clients
    must((source.eth.chain_id, hub.eth.chain_id)==(ETH, BASE), 'Source or hub chain changed')
    sf,hf = source.eth.get_block('finalized'), hub.eth.get_block('finalized')
    origin,ob = final_receipt(source,e['source']['transactionHash'],sf)
    queue,qb = final_receipt(hub,e['hub']['transactionHash'],hf)
    request,wb = final_receipt(hub,e['hub']['warpTransactionHash'],hf)
    terminal,tb = final_receipt(source,hints.sourceTransactionHash,sf)
    must(ob.number==e['source']['blockNumber'] and rpc_hex(ob.hash)==e['source']['blockHash']
         and ob.timestamp==e['source']['blockTimestamp'] and rpc_hex(qb.hash)==e['hub']['blockHash']
         and tb.number>=ob.number and wb.number>=qb.number, 'Original Ethereum or Base block changed')
    gid=bytes.fromhex(profile.paymentId[2:])
    contract=source.eth.contract(address=Web3.to_checksum_address(profile.spoke.address),abi=ESCROW_DEPOSIT_ABI)
    initial=_deposit(contract.functions.getDeposit(gid).call(block_identifier=ob.number))
    end=_deposit(contract.functions.getDeposit(gid).call(block_identifier=tb.number))
    first=batch.artifacts[0]
    msg=bytes.fromhex(e['hub']['requestMessageId'][2:])
    expected_global=Web3.keccak(encode(['uint8','uint64','address','address','bytes32','bytes32','bytes32'],
        [3,ETH_SELECTOR,profile.spoke.address,USDC,bytes.fromhex(initial['localPaymentId'][2:]),batch.purchase_id,batch.batch_hash]))
    must(expected_global==gid and any(msg) and initial['requestMessageId']==rpc_hex(msg) and
         initial['hubChainSelector']==BASE_SELECTOR and initial['hubGateway']==profile.gateway.address,
         'Payment or source routing commitment changed')
    dep={**e,'source':{**e['source'],'confirmations':1},'amount':batch.total_rail_amount,'quantity':2,
         'purchaseId':hx(batch.purchase_id),'artifactHash':hx(batch.batch_hash),'deedLauncherId':hx(first.deed_launcher_id),
         'vaultLauncherId':profile.vault,'destinationPuzzle':hx(first.vault_p2_puzzle_hash),'collectionId':hx(first.delivery_context_hash),
         'quoteExpiresAt':first.quote_expires_at,'localPaymentId':initial['localPaymentId']}
    q, fields=event(queue,profile.gateway.address,'RequestQueued(bytes32,bytes32,uint64,address,uint256)',
        [gid,msg,ETH_SELECTOR.to_bytes(32,'big')],['address','uint256'])
    must(len(q.topics)==4 and fields==(profile.spoke.address,1000000),'CCIP source was not authenticated by the Base gateway')
    wire,args=event(request,profile.portal.address,'MessageSent(bytes32,address,bytes3,bytes32,bytes32[])',[],
        ['address','bytes3','bytes32','bytes32[]'])
    words=(gid,batch.purchase_id,batch.batch_hash,(1000000).to_bytes(32,'big'),(2).to_bytes(32,'big'),first.delivery_context_hash,
           first.deed_launcher_id,first.vault_launcher_id,first.vault_p2_puzzle_hash,first.quote_expires_at.to_bytes(32,'big'))
    must(len(wire.topics)==2 and any(wire.topics[1]) and args==(profile.gateway.address,b'xch',bytes.fromhex(profile.returnPuzzleHash[2:]),words),
         'Base Warp message differs from the purchased pair')
    _, moved=event(origin,USDC,'Transfer(address,address,uint256)',
        [bytes.fromhex(profile.buyer[2:]).rjust(32,b'\0'),bytes.fromhex(profile.spoke.address[2:]).rjust(32,b'\0')],['uint256'])
    must(moved==(1000000,), 'Original USDC transfer differs from purchase')
    recipient = profile.merchant if hints.outcome=='DELIVERED' else profile.buyer
    # The existing ERC20 verifier authenticates the original storage/transaction, the
    # terminal event, and the exact token transfer in the same canonical source receipt.
    cap={'chainId':ETH,'spoke':profile.spoke.address}
    position=settlement_hint(rpc_url=source_url,transaction_hash=hints.sourceTransactionHash,cap=cap,global_payment_id=profile.paymentId)
    paid=verify_base_settlement(rpc_url=source_url,evidence=dep,settlement=position,chain_id=ETH,spoke=profile.spoke.address,
                 token=USDC,confirmations=1,recipient=recipient,outcome=hints.outcome)
    source_blocks=[ob,tb,sf]; hub_blocks=[qb,wb,hf]
    if hints.outcome=='DELIVERED':
        wr,wbh=final_receipt(hub,hints.hubWarpResultTransactionHash,hf)
        send,sbh=final_receipt(hub,hints.hubForwardTransactionHash,hf)
        recv,rb=final_receipt(source,hints.sourceResultTransactionHash,sf)
        nonce=bytes.fromhex(end['warpNonce'][2:]);mid=bytes.fromhex(end['resultMessageId'][2:])
        must(any(nonce) and any(mid) and wb.number<=wbh.number<=sbh.number and ob.number<=rb.number<=tb.number and not paid['emergency'],
             'Return path or outcome changed')
        _,result=event(wr,profile.gateway.address,'WarpResultQueued(bytes32,bytes32,bool)',[gid,nonce],['bool'])
        _,_=event(send,profile.gateway.address,'ResultForwarded(bytes32,bytes32,uint256)',[gid,mid],['uint256'])
        _,accepted=event(recv,profile.spoke.address,'ResultReceived(bytes32,bytes32,bytes32,bool)',[gid,mid,nonce],['bool'])
        must(result==(True,) and accepted==(True,), 'CCIP or Warp returned a different result')
        source_blocks.append(rb);hub_blocks.extend([wbh,sbh])
    else:
        sched,sb=final_receipt(source,hints.refundScheduleTransactionHash,sf)
        _,(available,)=event(sched,profile.spoke.address,'EmergencyRefundScheduled(bytes32,uint256)',[gid],['uint256'])
        must(ob.number<=sb.number<tb.number and available>=sb.timestamp+604800 and tb.timestamp>=available and paid['emergency'],
             'Refund was not confirmed under the seven-day owner procedure')
        data=Web3.keccak(text='emergencyRefundAvailableAt(bytes32)')[:4]+encode(['bytes32'],[gid])
        raw=source.eth.call({'to':contract.address,'data':data},block_identifier=tb.number-1)
        must(decode(['uint256'],raw)==(available,),'The provided owner schedule was superseded')
        source_blocks.append(sb)
    code_at(source,(profile.spoke,profile.sourceRouter,profile.token),[b.number for b in source_blocks])
    code_at(hub,(profile.gateway,profile.hubRouter,profile.portal),[b.number for b in hub_blocks])
    for client,contract_target,contracts,height_list in (
        (source,profile.spoke,{'getRouter()':profile.sourceRouter.address,'payoutAddress()':profile.merchant,
                               'usdcToken()':USDC,'hubGateway()':profile.gateway.address},source_blocks),
        (hub,profile.gateway,{'getRouter()':profile.hubRouter.address,'warpPortal()':profile.portal.address},hub_blocks)):
        address=Web3.to_checksum_address(contract_target.address)
        for height in {b.number for b in height_list}:
            for sig,expected in contracts.items():
                raw=client.eth.call({'to':address,'data':Web3.keccak(text=sig)[:4]},block_identifier=height)
                must(decode(['address'],raw)==(expected,), 'Reviewed contract routing changed')
            if client is hub:
                call=Web3.keccak(text='trustedSpokes(uint64)')[:4]+encode(['uint64'],[ETH_SELECTOR])
                raw=client.eth.call({'to':address,'data':call},block_identifier=height)
                must(decode(['address'],raw)==(profile.spoke.address,), 'Base no longer trusts this source')
    for node,blocks in ((source,source_blocks),(hub,hub_blocks)):
        for block in blocks:
            must(node.eth.get_block(block.number).hash==block.hash,'Canonical settlement blocks changed')
    return {'schema':'solslot.ethereum-sepolia-confirmed-order.v1','purchaseId':profile.purchaseId,'globalPaymentId':profile.paymentId,
            'vaultLauncherId':profile.vault,'deedLauncherIds':list(profile.deeds),'paymentChainId':ETH,'hubChainId':BASE,
            'token':USDC,'assetDecimals':6,'amountAtomic':1000000,'recipient':recipient,
            'originalPayer':profile.buyer,'merchant':profile.merchant,'escrow':profile.spoke.address,
            'perDeedAmountAtomic':[a.rail_amount for a in batch.artifacts],'vaultPuzzleHash':hx(first.vault_p2_puzzle_hash),
            'originalDepositTransactionHash':rpc_hex(origin.transactionHash),'hubRequestTransactionHash':rpc_hex(request.transactionHash),
            'sourceBlock':tb.number,'sourceBlockHash':rpc_hex(tb.hash),
            'depositEvidenceHash':hx(base_evidence_hash(e)),**hints.model_dump(exclude_none=True)}

async def confirm_native_receipt(purchases, worker, batch, op, outcome):
    from dataclasses import replace
    from .base_direct_settlement import build_direct_settlement_authorization
    from .direct_refund_review import review_direct_returns
    from .inventory_recovery import release_peak
    from .stripe_delivery_worker import StripeDeliveryManualReview
    if outcome == 'REFUNDED':
        # Rebuild the terminal proof even on a duplicate. Peak height moves, so
        # store the immutable return outputs and each confirming height only.
        proof = await review_direct_returns(purchases,worker.provider,op)
        return dict(state='BOTH_DEEDS_RETURNED',items=[{k:v for k,v in item.items()
                    if k in ('ordinal','deedLauncherId','reservedCoinId','availableCoinId','availablePuzzleHash','confirmationHeight')}
                    for item in proof['chia']['items']])
    must(op.state in ('EXTERNAL_SETTLEMENT_PENDING','FINALIZED') and op.confirmation_height and op.settlement_authorization_id,
         'Saved Chia delivery or authorization is missing')
    phase=replace(op,state='EXTERNAL_SETTLEMENT_PENDING')
    identity,auth=build_direct_settlement_authorization(operation=phase,purchase=batch)
    must(identity==op.settlement_authorization_id and auth==op.settlement_authorization
         and len(set(op.expected_delivery_output_coin_ids))==2 and len(set(op.expected_treasury_output_coin_ids))==2,
         'Saved confirmation differs from the two-deed purchase')
    try:
        height=await worker._delivery_confirmation(op)
    except StripeDeliveryManualReview as exc:
        raise ValueError('Native delivery does not match') from exc
    peak,_ = await release_peak(worker.provider,'testnet11')
    must(height==op.confirmation_height and peak-height+1>=3,'Native delivery has insufficient confirmations')
    return dict(state='BOTH_DEEDS_DELIVERED',confirmationHeight=height,authorizationId=identity,
                deedCoinIds=list(op.expected_delivery_output_coin_ids),resultCoinIds=list(op.expected_treasury_output_coin_ids))
