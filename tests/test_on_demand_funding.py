"""Disposable signing tests for one original native order and the established split."""
from dataclasses import replace
import hashlib,json,pytest
from solslot_api.vault_card_field import on_demand_funding as fld,on_demand_binding as b
from solslot_api.vault_card_field.private_fee_policy import canonical
from tests.test_returned_card_split import trial

def original(tmp,mp):
 a,obs,opened,coin=trial(tmp,mp)
 # Use the native test harness to replace only the known company coin/puzzle.
 now=1796360000
 fixed={'accountId': 'acct_1PxCSJ01pkGGFwXD', 'collectionId': '0x2186273445db018251c1d046f09f48f9a1d978aa373bac4bea126ebe5fd98653', 'credentialPolicyVersion': 2, 'deedLauncherIds': ['0x3b4798d99c17f7309e6fa7d07588ad62d296198fe281a9cecb59989a5a4b878d', '0x6fb06c06b31466f45dde0a52ae9e1a5ad407b560a955503da11ec54a64e21f67'], 'editionId': '0xc1568fc3d2bbe4d2d19dc21359d12df15974baa49c239ef5aecedbcadcfdade6', 'generationAnchorHash': '0xdab695b2acfe04394a44381f392a933133bfae902286bd922b1b79132617c0b3', 'generationId': '0x2219d1e2dba64ceb4df84e70ce14b6b2d8d94b0e99350664dd3371c2f3234d57', 'maximumFeePerStageMojos': 343089406, 'maximumTotalFeeMojos': 1715447032, 'metadataRoot': '0x86570ba629b3c4e2cd9f35b081cbba7963f1a0b9a62830d92d2460b8d4bbf74d', 'mode': 'test', 'network': 'testnet11', 'originalCoinIds': ['0x86a0f283dec469d116d7d8f320c51bcb5c80074e9072b493fee4b2d921a2cb58', '0x3b9b964f1c333a511877ef5560da7c2af89d83ca2f9366be3005fc5c4f966976'], 'primaryProceedsPuzzleHash': '0x436a8de10b4cd2618b99f673d1688b3c7317f5372756ce32a01f84aa625d2a85', 'schemaVersion': 'solslot.vault-card-release.v3', 'senderSourceCommit': '8c7d9f78c173ac2e4f38115592c6158173d20534', 'signerIndices': [0, 1], 'technologyFeePuzzleHash': '0x7ea99cba05fa4fd81abffdb2b2501d5b1b8c116d88e8e18c0c4ed2b0a80e8ad3', 'vaultLauncherId': '0xee7fc9daeb6b72a140439557ca1bf3cdfa4d946bad3f7afe050ede41a9e26eca'}
 fixed.update(validFrom=now-20,paymentExpiresAt=now-20+7200,expiresAt=now-20+21600,authorizationNonce='0x'+'1'*64,batchNonce='0x'+'2'*64)
 r=b.scope_reference(fixed)
 agreement=dict(schema='solslot.on-demand-native-card-binding.v1',templateSha256=b.TEMPLATE_SHA,vaultCoinId='0x'+'5'*64,ownerPublicKey='0x'+'6'*96,releaseId=r,purchaseId='0x'+'3'*64,batchHash='0x'+'4'*64,scope=fixed,reservedCoinIds=['0x'+'91'*32,'0x'+'92'*32],fundingSource=b.FUNDING,originalCoinIds=fixed['originalCoinIds'],recoveryExpiresAt=fixed['expiresAt']+7200)
 # Production fixed funding is the chain-verified company coin; this fixture has a disposable owner.
 mp.setattr(b,'FUNDING',a['grant']['source']);agreement['fundingSource']=a['grant']['source']
 p,g=fld.public_plan(a['grant'],agreement)
 observation=replace(obs,observed_at=now,claims_checked_at=now,protected_inputs_checked_at=now,fee_checked_at=now)
 ctrl=dict(bindingSha256=b.check(agreement),release=r,purchase=agreement['purchaseId'],batch=agreement['batchHash'],activeReleases=[r],checkedAt=now,bankHealthy=True,sourceAndRestoreVerified=True,cutoffArmed=True,state='UNSPENT_SOURCE',confirmedOutputs=[],grantSHA256=p['grantSHA256'])
 return dict(profile=p,grant=g,unsigned=a['unsigned'],control_reader=lambda:ctrl,observe=lambda _:observation,journal=a['journal'],original_signer=a['faucet_factory'],load=lambda:agreement,clock=lambda:now),ctrl,agreement,opened,coin

def test_one_persisted_verified_signature_replays_without_opening_owner(tmp_path,monkeypatch):
 a,ctrl,agreement,opened,coin=original(tmp_path,monkeypatch)
 first=fld.sign_once(**a);second=fld.sign_once(**a)
 assert first==second and first['state']=='SIGNED_RETAINED' and not first['submitted'] and len(opened)==1

@pytest.mark.parametrize('fault',['old-release','other-order','other-batch','changed-binding','cap','input','children','fee','pending','expired','no-custody','bank','restore','unconfirmed','dual','stale','unknown-owner'])
def test_deny_before_original_owner_is_requested(tmp_path,monkeypatch,fault):
 a,c,binding,opened,_=original(tmp_path,monkeypatch)
 if fault=='old-release':binding['releaseId']=next(iter(b.RETIRED))
 if fault=='other-order':c['purchase']='0x'+'a'*64
 if fault=='other-batch':c['batch']='0x'+'a'*64
 if fault=='changed-binding':c['bindingSha256']='f'*64
 if fault=='cap':a['grant']['splitCap']+=1
 if fault=='input':a['grant']['source']='0x'+'e'*64
 if fault=='children':a['grant']['children']=a['grant']['children'][::-1]
 if fault=='fee':a['grant']['fee']+=1
 if fault=='pending':
  old=a['observe'](None);a['observe']=lambda _:replace(old,pending=True)
 if fault=='expired':a['clock']=lambda:binding['scope']['paymentExpiresAt']
 if fault=='no-custody':c['cutoffArmed']=False
 if fault=='bank':c['bankHealthy']=False
 if fault=='restore':c['sourceAndRestoreVerified']=False
 if fault=='unconfirmed':c['state']='PENDING'
 if fault=='dual':c['activeReleases'].append(next(iter(b.RETIRED)))
 if fault=='stale':c['checkedAt']-=61
 if fault=='unknown-owner':a['load']=lambda:(_ for _ in ()).throw(ValueError('no binding'))
 with pytest.raises((ValueError,KeyError)):fld.sign_once(**a)
 assert opened==[]

def test_phase_fee_owner_requires_six_exact_confirmed_field_children(tmp_path,monkeypatch):
 from chia_rs import Coin
 a,c,binding,opened,coin=original(tmp_path,monkeypatch)
 def access():
  return fld.qualify(fld.UNIT_FEES,profile=a['profile'],grant=a['grant'],unsigned=a['unsigned'],control=c,observe=a['observe'],clock=a['clock'],load=a['load'])
 with pytest.raises(ValueError):access()
 c['state']='SPLIT_CONFIRMED';c['confirmedOutputs']=['0x'+Coin(coin.name(),coin.puzzle_hash,n).name().hex() for n in a['grant']['children']]
 assert access()==binding['recoveryExpiresAt']
 c['confirmedOutputs'][2]='0x'+'f'*64
 with pytest.raises(ValueError):access()
 assert not opened
