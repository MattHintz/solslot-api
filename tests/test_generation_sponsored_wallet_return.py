"""The public review fixture contains no funding signature or private key."""
import asyncio
from pathlib import Path
import gzip
import json
from types import SimpleNamespace

import pytest
from chia_rs import G2Element
from eth_keys import keys
from solslot_api.evm_auth import recover_evm_signer,_eip712_digest
from solslot_api.generation_deed_swap_wallet import WalletReturn,_returned_bundle
from solslot_api.generation_deed_swap_scope import CompanySwapGrant,NativeDeedSwapScope
from solslot_api.generation_sponsored_deed_swap import SponsorReturn, sponsored_wallet_review
from solslot_api.sols_swap_funding import digest,hx


def test_exact_owner_and_journal_response_survive_restart():
    public=json.loads(gzip.decompress(Path(__file__).with_name("fixtures").joinpath("sponsored-evm-public-review.json.gz").read_bytes()))
    saved=public["saved"];r=saved["review"];policy=r["sponsorPolicy"];identity=saved["reviewHash"]
    assert identity==digest(r) and r["fundingMode"]=="SOL_SLOT_SPONSORED" and "fundingBundle" not in r
    assert recover_evm_signer(r["vaultTypedData"],public["ownerReply"]).address.lower()==r["owner"].lower()
    grant=CompanySwapGrant(r["owner"].lower(),policy["feeCoinId"],policy["feeCoinPuzzleHash"],int(policy["maximumFeeMojos"]),
                           int(policy["maximumBackingMojos"]),int(policy["feeCoinAmountMojos"]))
    permit=NativeDeedSwapScope(r["generationId"],r["vaultLauncherId"],r["deedLauncherId"],r["deedCoinId"],1,r["expiresAt"],True,grant)
    snap=dict(authType=r["authType"],owner=r["owner"],network="testnet11",generationId=r["generationId"],
              vault=dict(identityVerified=True,vaultLauncherId=r["vaultLauncherId"],currentCoinId=r["vaultCoinId"]),
              vaultSessionFingerprint="synthetic-session")
    owner=public["ownerReply"]
    bundle=_returned_bundle(r,WalletReturn(reviewHash=identity,aggregatedSignature=hx(G2Element()),vaultOwnerAuthorization=owner))
    execution=dict(sponsorFunding={"reviewHash":identity},spendBundle=bundle.to_json_dict(),spendBundleId=hx(bundle.name()))
    class ReadOnlyJournal:
        def execution(self,operation):
            assert operation==r["operationHash"]
            return execution
        def buyer_wallet_review(self,operation,fingerprint):
            assert operation==r["operationHash"] and fingerprint=="synthetic-session"
            return identity,r
    args=dict(store=ReadOnlyJournal(),runtime=None,service=None,authorize=lambda:snap,permit=permit,operation=r["operationHash"])
    restored=asyncio.run(sponsored_wallet_review(**args,returned=SponsorReturn(reviewHash=identity,vaultOwnerAuthorization=owner)))
    assert restored["stage"]=="SEALED" and restored["transactionId"]==hx(bundle.name())
    wrong=hx(keys.PrivateKey(bytes([81])*32).sign_msg_hash(_eip712_digest(r["vaultTypedData"])).to_bytes())
    with pytest.raises(ValueError):
        asyncio.run(sponsored_wallet_review(**args,returned=SponsorReturn(reviewHash=identity,vaultOwnerAuthorization=wrong)))
