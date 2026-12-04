"""Immutable operator bounds for exactly one Testnet Stripe sandbox attempt."""
import hashlib, json
from pathlib import Path
import pytest
from pydantic import ValidationError
from solslot_api.vault_card_native import VaultCardRelease, EASTMORELAND_INDEPENDENT_CARD_RELEASE
root=Path(__file__).resolve().parents[1]
profile=json.loads((root/'release-manifests/independent-field-card-tomorrow-20261203.json').read_text())
terms=profile['terms']
def test_one_exact_dated_native_scope():
    doc=profile['releaseDocument']; target='0x'+hashlib.sha256(json.dumps(doc,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    assert target==terms['release']==EASTMORELAND_INDEPENDENT_CARD_RELEASE
    row=VaultCardRelease.model_validate(doc)
    assert row.network=='testnet11' and row.mode=='test' and row.signerIndices==(0,1)
    assert terms['amountUsdTestMinor']==606000 and terms['maxOrders']==1 and len(terms['cardRoots'])==6
    assert row.paymentExpiresAt-row.validFrom==7200 and row.expiresAt-row.paymentExpiresAt==14400
    assert terms['accessEnd']-row.expiresAt==7200 and terms['lastAdmission']-terms['latestBuyerStart']==900
    assert row.paymentExpiresAt-terms['lastAdmission']>=1950
@pytest.mark.parametrize('edit',[{'expiresAt':terms['nativeEnd']+1},{'paymentExpiresAt':terms['paymentEnd']+1},{'validFrom':terms['validFrom']-36000},{'network':'mainnet'}])
def test_other_clocks_or_network_never_match(edit):
    with pytest.raises(ValidationError):VaultCardRelease.model_validate({**profile['releaseDocument'],**edit})
def test_other_option_is_not_enabled_by_this_binary():
    with pytest.raises(ValidationError):VaultCardRelease.model_validate({'accountId': 'acct_1PxCSJ01pkGGFwXD', 'authorizationNonce': '0x98fc693e9a94265766d5359bc8d7ea8bb9057ff347bcb033387528f590069d69', 'batchNonce': '0xd36bbfdfe5fa5e28a76d778119aca6a465bbde59b572f1fe0168878f0438ad5b', 'collectionId': '0x2186273445db018251c1d046f09f48f9a1d978aa373bac4bea126ebe5fd98653', 'credentialPolicyVersion': 2, 'deedLauncherIds': ['0x3b4798d99c17f7309e6fa7d07588ad62d296198fe281a9cecb59989a5a4b878d', '0x6fb06c06b31466f45dde0a52ae9e1a5ad407b560a955503da11ec54a64e21f67'], 'editionId': '0xc1568fc3d2bbe4d2d19dc21359d12df15974baa49c239ef5aecedbcadcfdade6', 'expiresAt': 1796376600, 'generationAnchorHash': '0xdab695b2acfe04394a44381f392a933133bfae902286bd922b1b79132617c0b3', 'generationId': '0x2219d1e2dba64ceb4df84e70ce14b6b2d8d94b0e99350664dd3371c2f3234d57', 'maximumFeePerStageMojos': 343089406, 'maximumTotalFeeMojos': 1715447032, 'metadataRoot': '0x86570ba629b3c4e2cd9f35b081cbba7963f1a0b9a62830d92d2460b8d4bbf74d', 'mode': 'test', 'network': 'testnet11', 'originalCoinIds': ['0x86a0f283dec469d116d7d8f320c51bcb5c80074e9072b493fee4b2d921a2cb58', '0x3b9b964f1c333a511877ef5560da7c2af89d83ca2f9366be3005fc5c4f966976'], 'paymentExpiresAt': 1796362200, 'primaryProceedsPuzzleHash': '0x436a8de10b4cd2618b99f673d1688b3c7317f5372756ce32a01f84aa625d2a85', 'schemaVersion': 'solslot.vault-card-release.v3', 'senderSourceCommit': '8c7d9f78c173ac2e4f38115592c6158173d20534', 'signerIndices': [0, 1], 'technologyFeePuzzleHash': '0x7ea99cba05fa4fd81abffdb2b2501d5b1b8c116d88e8e18c0c4ed2b0a80e8ad3', 'validFrom': 1796355000, 'vaultLauncherId': '0xee7fc9daeb6b72a140439557ca1bf3cdfa4d946bad3f7afe050ede41a9e26eca'})

def test_exact_confirmed_six_fee_ids_and_single_buyer_deadline(tmp_path):
    from solslot_api.vault_card_field import authorization as a
    from solslot_api.vault_card_field.intake_window import IntakeWindow
    assert (a.PURCHASE,a.BATCH,a.COMPANY_CHANGE)==(profile['purchaseId'],profile['batchHash'],terms['source'])
    assert ['0x'+c.name().hex() for c in a.funding_coins().values()]==terms['cardRoots']
    assert (a.ACCESS_FROM,a.INTAKE_FROM,a.LATEST_START,a.LAST_ADMISSION,a.PAYMENT_END,a.NATIVE_END,a.ACCESS_END)==tuple(terms[k] for k in ('privateFrom','validFrom','latestBuyerStart','lastAdmission','paymentEnd','nativeEnd','accessEnd'))
    db=tmp_path/'isolated.sqlite'; win=IntakeWindow(db,a.PURCHASE,a.INTAKE_FROM,a.LATEST_START,a.LAST_ADMISSION)
    assert win.deadline() is None and not win.admit('checkout',a.INTAKE_FROM,preflight_ready=True)
    assert not win.admit('prepare',a.LATEST_START,preflight_ready=False)
    assert win.admit('prepare',a.LATEST_START,preflight_ready=True) and win.deadline()==a.LAST_ADMISSION
    assert not win.admit('prepare',a.LAST_ADMISSION,preflight_ready=True)

def test_single_decision_and_positive_no_use_observation():
    from solslot_api.vault_card_field import dated_selection as ds
    scope=terms['release'];p=profile['purchaseId']
    choice={'decision':ds.DECISION,'schedule':ds.SCHEDULE,'activeScopes':[scope],'purchase':p,'proofSha256':'a'*64}
    prior={'release':ds.ALTERNATE,'observedAll':True,**{k:0 for k in ds.ZERO_FIELDS}}
    if ds.SCHEDULE=='tomorrow':
        assert not ds.accepted({'selectionEvidence':choice},scope,p)
        for k in ds.ZERO_FIELDS:
            assert not ds.accepted({'selectionEvidence':{**choice,'tonightUse':{**prior,k:1}}},scope,p)
            assert not ds.accepted({'selectionEvidence':{**choice,'tonightUse':{**prior,k:False}}},scope,p)
        choice['tonightUse']=prior
    assert ds.accepted({'selectionEvidence':choice},scope,p)
    assert not ds.accepted({'selectionEvidence':{**choice,'activeScopes':[scope,ds.ALTERNATE]}},scope,p)
    assert not ds.accepted({'selectionEvidence':{**choice,'proofSha256':''}},scope,p)
    assert not ds.accepted({'selectionEvidence':choice},scope,'other-purchase')
