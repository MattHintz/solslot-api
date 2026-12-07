"""Verify the existing owner-plus-one launch rule for Base or Chia founders.

These messages permit a specific reviewed genesis. They cannot sign its funding
coins. This module has no web endpoint, wallet, secret, RPC or submission method.
"""
from .generation_preparation import MainnetGenerationPreparation, commitment
from . import native_admin_identity as native

_PURPOSE = 'authorize-mainnet-genesis'


def launch_message(*, preparation, review, review_digest, release_digest, slot, now):
    if (type(preparation) is not MainnetGenerationPreparation or type(slot) is not int or slot not in (1, 2, 3)
            or type(now) is not int or review.get('purpose') != 'UNSIGNED_MAINNET_GENESIS_PREVIEW'
            or review.get('canBroadcast') is not False or review.get('network') != 'mainnet'
            or native.checked_digest(review_digest) != commitment(review)
            or preparation.generation_id != review.get('generationId')
            or preparation.manifest_hash != review.get('preparationManifest')
            or not review['validFrom'] <= now < review['validUntil']):
        raise ValueError('A current, selected genesis review for the assigned slot is required')
    amounts = review['supply']
    if (amounts['total'], amounts['distributed'], amounts['reserve']) != (1_000_000,30_000,970_000):
        raise ValueError('Incorrect founding allocation')
    expected = sorted([(a.sgt_owner_puzzle_hash,10000) for a in preparation.administrators]
                      + [(preparation.reserve_owner_puzzle_hash,970000)])
    if expected != sorted((c['ownerPuzzleHash'],c['amount']) for c in review['sgtOutputs']):
        raise ValueError('The founding allocations do not match the selected recipients')
    wallet = preparation.administrators[slot-1].wallet
    fields = dict(action='Authorize the founding transaction on Chia mainnet',reviewHash=review_digest,
                  releaseHash=native.checked_digest(release_digest),transactionPlan=native.checked_digest(review['assemblyHash']),
                  administratorSlot=slot,eachFounderSGT=10000,protocolReserveSGT=970000,
                  totalSGT=1000000,founder1Destination=preparation.administrators[0].sgt_owner_puzzle_hash,
                  founder2Destination=preparation.administrators[1].sgt_owner_puzzle_hash,
                  founder3Destination=preparation.administrators[2].sgt_owner_puzzle_hash,
                  reserveDestination=preparation.reserve_owner_puzzle_hash,networkFeeMojos=review['networkFeeMojos'],
                  fundingWalletChangeMojos=review['fundingChangeMojos'],validFrom=review['validFrom'],validUntil=review['validUntil'])
    if native.is_native(wallet):
        return native.message(_PURPOSE,wallet=wallet,generation=preparation.generation_id,slot=slot,
                              commitment=review_digest,fields=fields)
    types = {'action':'string', 'administratorSlot':'uint8', **{k:'uint64' for k in
             ('eachFounderSGT','protocolReserveSGT','totalSGT','networkFeeMojos','fundingWalletChangeMojos','validFrom','validUntil')}}
    return {'types':{'EIP712Domain':[{'name':k,'type':t} for k,t in
                  [('name','string'),('version','string'),('chainId','uint256'),('salt','bytes32')]],
                  'SolslotMainnetGenesis':[{'name':k,'type':types.get(k,'bytes32')} for k in fields]},
            'primaryType':'SolslotMainnetGenesis','domain':{'name':'Solslot mainnet genesis','version':'1',
            'chainId':8453,'salt':preparation.generation_id},'message':fields}


def inspect_launch_signatures(*, signatures, **selected):
    # Rebuild messages independently. A caller cannot substitute a wallet-provided display or slot.
    if (type(signatures) is not dict or any(type(s) is not int for s in signatures)
            or set(signatures) not in ({1,2}, {1,3}, {1,2,3})):
        raise ValueError('The owner and at least one coadministrator must approve the same founding transaction')
    p=selected['preparation']
    for slot, signature in sorted(signatures.items()):
        recovered=native.verified(launch_message(slot=slot,**selected),signature)
        if recovered.address.lower() != p.administrators[slot-1].wallet.lower():
            raise ValueError('Founding signature differs from the enrolled signer')
    return {'network':'mainnet','reviewHash':selected['review_digest'],'releaseHash':selected['release_digest'],
            'approvedSlots':sorted(signatures),'fundingWalletSigned':False,'canBroadcast':False}
