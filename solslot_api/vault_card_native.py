"""Prepare one release-authorized order from confirmed issuance and stamped native custody."""
import asyncio
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from typing import Annotated, Literal

from chia.wallet.util.compute_additions import compute_additions
from chia_rs.sized_bytes import bytes32
from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, model_serializer, model_validator
from solslot_puzzles.payment_artifacts_v3 import build_purchase_batch_v1, purchase_batch_to_json
from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault

from .vault_card_window import V3_DELIVERY_GRACE_SECONDS, V3_PAYMENT_WINDOW_SECONDS
from .bootstrap_manifest import content_hash
from .generation_chain_evidence import current_evidence_unchanged
from .generation_coin_evidence import read_confirmed_coin
from .generation_customer_context import customer_bindings_from_evidence
from .generation_customer_inventory import h, resolve_current_primary_inventory
from .vault_card_basket import check_mainnet_card_shape, permits_quantity
from .generation_customer_stripe_order import original_reservation, prove_receipt_shape, stripe_artifact
from .generation_customer_vault import resolve_native_identity_vault
from .generation_preparation import read_generation_preparation
from .generation_index import load_generation_read_anchor
from .generation_registry_evidence import _spend
from .generation_sols_batch_execution import inventory_lineage, unspent
from .vault_card_store import VaultCardRecord

Hash = Annotated[str, Field(pattern=r'^0x[0-9a-f]{64}$')]
R3_SENDER = '8c7d9f78c173ac2e4f38115592c6158173d20534'
R3_PREPARATION_SENDER = 'f2194a3be59cd9f218fa4f5332381dfedb5e8ca5'
# Canonical SHA-256 of the reviewed native scope, excluding its opening/closing times and sender amendment.
# Immutable Eastmoreland generation, edition, vault, destinations, signers and fee ceilings.
R3_BANK_COLLECTION_SCOPE = '6b69fb2de4788ad2d0a3d8b3e0111d39e14af5839665daf192cfe7d7dbf6bb06'
R3_ORDER_SCOPE = 'e70b044c0c02b1be722ac9455e8a8acab87d061209e9b48825ee2672d77e6638'
R3_RETURNED_ORDER_SCOPE = '689207df3452ee57a93ad8220a09ae43c6cee64c6b8dcc6927bd2a5033cf7ac6'
# Full canonical release, including the successor coins, signer pair, nonces, fee caps and timestamps.
EASTMORELAND_DECEMBER_2_RELEASE = '0x8fa104a655aa1f5b81835989c3ca6b8cc566ce6daff4acce2e99a64fdcaa4140'


EASTMORELAND_SEPARATE_CARD_RELEASE = '0xae1f20637eeecd59138a1654f6e336c5ff24b692e57348ddc3fd52e63a8f369c'
from .vault_card_window import INDEPENDENT_EVENING_RELEASE as EASTMORELAND_INDEPENDENT_CARD_RELEASE


_READ_ONLY_ORIGINAL_SCOPE = object()


class VaultCardRelease(BaseModel):
    @classmethod
    def for_original_native_read(cls, retained):
        from .vault_card_field import on_demand_binding as binding
        digest = binding.check(retained)
        if digest != binding.check(binding.load_binding()):
            raise ValueError('Original selected native read changed')
        # Pydantic validation context is not a request field. Write handlers never supply it.
        return cls.model_validate(retained['scope'], context=(_READ_ONLY_ORIGINAL_SCOPE, retained['releaseId']))

    model_config = ConfigDict(extra='forbid', frozen=True)
    schemaVersion: Literal['solslot.vault-card-release.v2', 'solslot.vault-card-release.v3', 'solslot.vault-bank-release.v1', 'solslot.vault-bank-release.v2']
    bankPaymentConfiguration: Annotated[str, Field(pattern=r'^pmc_[A-Za-z0-9]{1,128}$')] | None = None
    network: Literal['testnet11', 'mainnet']
    mode: Literal['test', 'live']
    accountId: Annotated[str, Field(pattern=r'^acct_[A-Za-z0-9]+$')]
    generationId: Hash
    generationAnchorHash: Hash
    technologyFeePuzzleHash: Hash
    primaryProceedsPuzzleHash: Hash
    collectionId: Hash
    editionId: Hash
    metadataRoot: Hash
    vaultLauncherId: Hash
    deedLauncherIds: tuple[Hash, ...]
    originalCoinIds: tuple[Hash, ...]
    authorizationNonce: Hash
    batchNonce: Hash
    signerIndices: tuple[int, int]
    validFrom: int
    expiresAt: int
    paymentExpiresAt: Annotated[int, Field(strict=True)] | None = None
    credentialPolicyVersion: int = Field(ge=2)
    maximumFeePerStageMojos: int = Field(gt=0,lt=2**64,strict=True)
    maximumTotalFeeMojos: int = Field(gt=0,lt=2**64,strict=True)
    senderSourceCommit: str | None = None

    @model_serializer(mode='wrap')
    def serialize_release(self, serialize):
        document = serialize(self)
        if self.paymentExpiresAt is None:
            document.pop('paymentExpiresAt', None)
        return document

    @model_validator(mode='after')
    def check(self, info: ValidationInfo):
        hashes = (self.generationId,self.generationAnchorHash,self.technologyFeePuzzleHash,self.primaryProceedsPuzzleHash,self.collectionId,self.editionId,self.metadataRoot,
                  self.vaultLauncherId,self.authorizationNonce,self.batchNonce,*self.originalCoinIds,*self.deedLauncherIds)
        quantity = len(self.deedLauncherIds)
        if (not permits_quantity(self.network, self.mode, self.bankPaymentConfiguration, quantity)
                or (quantity != 2 and (self.schemaVersion != "solslot.vault-card-release.v2" or self.senderSourceCommit is not None))
                or any(int(v,16)==0 for v in hashes)
                or len(self.originalCoinIds) != quantity or len(set(self.originalCoinIds)) != quantity
                or tuple(sorted(set(self.deedLauncherIds))) != self.deedLauncherIds
                or self.signerIndices not in ((0,1),(0,2),(1,2))
                or ('test' if self.network=='testnet11' else 'live') != self.mode
                or self.maximumTotalFeeMojos < self.maximumFeePerStageMojos*max(5,3+quantity)
                or not 0 < self.validFrom < self.expiresAt):
            raise ValueError('Invalid vault card scope')
        bank = self.schemaVersion in ('solslot.vault-bank-release.v1', 'solslot.vault-bank-release.v2')
        if bank != (self.bankPaymentConfiguration is not None):
            raise ValueError('A bank-only release requires its explicit payment method configuration')
        separate = self.schemaVersion == 'solslot.vault-card-release.v3'
        if separate != (self.paymentExpiresAt is not None):
            raise ValueError('Separate payment deadline requires a v3 card release')
        if separate:
            document = self.model_dump(mode='json', exclude={'bankPaymentConfiguration'})
            canonical = json.dumps(document, sort_keys=True, separators=(',', ':')).encode()
            if (self.network != 'testnet11' or self.senderSourceCommit != R3_SENDER
                    or self.paymentExpiresAt - self.validFrom != V3_PAYMENT_WINDOW_SECONDS or self.expiresAt - self.paymentExpiresAt != V3_DELIVERY_GRACE_SECONDS
                    or ('0x' + hashlib.sha256(canonical).hexdigest() not in (
                        EASTMORELAND_SEPARATE_CARD_RELEASE, EASTMORELAND_INDEPENDENT_CARD_RELEASE)
                        and info.context != (_READ_ONLY_ORIGINAL_SCOPE, '0x' + hashlib.sha256(canonical).hexdigest()))):
                raise ValueError('Separated card window differs from the reviewed Testnet order')
            return self
        if bank:
            from .vault_bank_policy import BANK_COVERAGE_SECONDS, CHECKOUT_WINDOW_SECONDS
            span = self.expiresAt - self.validFrom
            if (self.network != 'testnet11' or self.senderSourceCommit != R3_SENDER
                    or not BANK_COVERAGE_SECONDS < span <= BANK_COVERAGE_SECONDS + CHECKOUT_WINDOW_SECONDS):
                raise ValueError('Bank reservation and delivery coverage exceeds the supported Testnet scope')
        if self.senderSourceCommit is not None:
            fixed=self.model_dump(mode='json',exclude={'validFrom','expiresAt','senderSourceCommit','bankPaymentConfiguration','paymentExpiresAt'})
            # Retain every reviewed order coordinate. Only the separately pinned bank release changes the method and window.
            fixed['schemaVersion'] = 'solslot.vault-card-release.v2'
            if bank:
                # Different original unspent deeds need new nonces, a new full scope hash and separate approval.
                for key in ('deedLauncherIds','originalCoinIds','authorizationNonce','batchNonce'):
                    fixed.pop(key)
            digest=hashlib.sha256(json.dumps(fixed,sort_keys=True,separators=(',',':')).encode()).hexdigest()
            if bank:
                approved = digest == R3_BANK_COLLECTION_SCOPE
            else:
                # Preserve fingerprints for card scopes saved before the bank option existed.
                document = self.model_dump(mode='json', exclude={'bankPaymentConfiguration','paymentExpiresAt'})
                canonical = json.dumps(document, sort_keys=True, separators=(',', ':')).encode()
                exact_release = '0x' + hashlib.sha256(canonical).hexdigest()
                approved = (digest in (R3_ORDER_SCOPE, R3_RETURNED_ORDER_SCOPE) or exact_release == EASTMORELAND_DECEMBER_2_RELEASE) and self.expiresAt - self.validFrom == 7200
            if self.senderSourceCommit != R3_SENDER or not approved:
                raise ValueError('Sender amendment requires the exact approved two-hour card release')
        return self

    @property
    def bank_checkout_method(self):
        return "us_bank_account" if self.schemaVersion == "solslot.vault-bank-release.v2" else None

    def executor_source(self, historical):
        if self.senderSourceCommit is None:
            return historical
        if historical!=R3_PREPARATION_SENDER:
            raise ValueError('Historical generation sender differs from reviewed predecessor')
        return self.senderSourceCommit


@dataclass(frozen=True)
class VaultCardEvidence:
    order: VaultCardRecord
    items: tuple
    vault: object
    transitions: tuple
    inventory: object


def verified_read_anchor(settings, expected):
    """Compare the canonical on-chain puzzles and use the independently verified file."""
    selected = (load_generation_read_anchor(settings, include_mainnet=True)
                if settings.network == "mainnet" else load_generation_read_anchor(settings))
    if selected is expected:
        return selected

    def commitments(anchor):
        return (
            anchor.issuance,
            anchor.registry,
            anchor.administrator,
            anchor.governance.inner().get_tree_hash(),
            tuple((type(state), state.launcher_id, state.inner().get_tree_hash())
                  for state in anchor.economic_components),
        )

    if commitments(selected) != commitments(expected):
        raise ValueError('Current generation launch anchor changed')
    return selected


class VaultCardNative:
    def __init__(self,settings,scope,release_id):
        self.settings,self.scope,self.release_id=settings,scope,release_id

    @classmethod
    def configured(cls, settings):
        with os.fdopen(os.open(settings.vault_card_release_file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            info=os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0,os.geteuid())
                    or info.st_mode & 0o022 or not 0 < info.st_size <= 16384):
                raise ValueError('Protected card release required')
            raw=f.read(16385)
        digest=h(hashlib.sha256(raw).digest())
        if digest != settings.vault_card_release_sha256:
            raise ValueError('Vault card release digest differs')
        scope=VaultCardRelease.model_validate_json(raw)
        if scope.bankPaymentConfiguration and digest != getattr(settings, 'vault_bank_approved_scope_sha256', None):
            raise ValueError('This exact bank release requires its separate reviewed approval')
        native=cls(settings,scope,digest)
        native.check_profile()
        return native

    def check_profile(self):
        s=self.scope
        if ((s.network,s.mode,s.accountId,s.generationId,s.generationAnchorHash)
                != (self.settings.network,self.settings.stripe_mode,self.settings.stripe_account_id,
                    self.settings.deployment_generation_id,self.settings.generation_chain_anchor_hash)):
            raise ValueError('Vault card release belongs to another deployment')
        version=getattr(self.settings,'zkpassport_policy_version',getattr(self.settings,'credential_policy_version',None))
        if version!=s.credentialPolicyVersion:
            raise ValueError('Current credential policy changed')

    async def reconstruct(self,customers,snapshot):
        return await self.from_primary(customers.index.anchor,customers.provider,snapshot)

    async def from_primary(self,anchor,provider,snapshot=None):
        self.check_profile()
        s=self.scope
        mainnet = s.network == 'mainnet'
        if mainnet:
            from .native_admin_identity import check_primary_network
            await check_primary_network(provider, 'mainnet')
        elif (await provider.get_network_info_primary()).get('network_name') != s.network:
            raise ValueError('Primary node network differs')
        anchor = verified_read_anchor(self.settings, anchor)
        b=bytes32.from_hexstr
        inventory=await resolve_current_primary_inventory(settings=self.settings,anchor=anchor,provider=provider,
            collection=b(s.collectionId),edition_hash=b(s.editionId),metadata_root=b(s.metadataRoot),
            deed_launchers=tuple(b(launcher) for launcher in s.deedLauncherIds), checkout_release=self.release_id, network=s.network)
        preparation = (read_generation_preparation(self.settings, include_mainnet=True) if mainnet
                       else read_generation_preparation(self.settings))
        bindings=customer_bindings_from_evidence(preparation,anchor,inventory.evidence)
        vault=await resolve_native_identity_vault(bindings=bindings,launcher=b(s.vaultLauncherId),provider=provider,network=s.network)
        _,values=vault.inner.uncurry()
        _,owner_key,kind,*_=values.as_iter()
        owner_key,kind=h(owner_key.as_atom()),kind.as_int()
        if (not vault.identity_verified or h(vault.generation)!=s.generationId or h(vault.launcher)!=s.vaultLauncherId
                or vault.public()['network']!=s.network or kind not in (1,3)):
            raise ValueError('Confirmed vault differs')
        if snapshot is not None and (snapshot['vault']!=vault.public() or snapshot['network']!=s.network
                or snapshot['generationId']!=s.generationId or snapshot['ownerPublicKey'].lower()!=owner_key
                or {'evm':3,'chia_bls':1}.get(snapshot['authType'])!=kind
                or snapshot['p2VaultPuzzleHash']!=h(puzzle_hash_for_p2_vault(vault.launcher))):
            raise ValueError('Receiving vault registration changed')
        originals={h(item.original.terms.deed_launcher_id):item.original for item in inventory.items}
        items=[]
        transitions=[]
        for launcher,original in zip(s.deedLauncherIds,s.originalCoinIds,strict=True):
            item=originals[launcher]
            lineage=None
            if h(item.coin.name())!=original:
                item,lineage,_=await inventory_lineage(item,provider,target=b(original))
            items.append(item)
            t=item.terms
            if (t.network!=s.network or h(t.collection_id)!=s.collectionId or h(t.metadata_root)!=s.metadataRoot
                    or h(t.metadata_anchor_id)!=s.editionId or h(item.coin.name())!=original
                    or h(t.protocol_treasury_puzzle_hash)!=s.technologyFeePuzzleHash or h(t.protocol_puzhash)!=s.primaryProceedsPuzzleHash
                    or t.validator_pubkeys!=items[0].terms.validator_pubkeys):
                raise ValueError('Original deeds differ from release')
            artifact=stripe_artifact(t,vault.launcher,vault.root,b(s.authorizationNonce),s.expiresAt,s.expiresAt)
            transition=original_reservation(item,artifact,s.signerIndices,lineage=lineage)
            if compute_additions(transition.spend)!=[transition.reserved_coin]:
                raise ValueError('Reserved successor differs')
            transitions.append(transition)
        batch=build_purchase_batch_v1(batch_nonce=b(s.batchNonce),artifacts=tuple(t.reservation.artifact for t in transitions))
        if s.network == "mainnet":
            from .inventory_recovery import release_peak
            height, _ = await release_peak(provider.primary, s.network)
            probe = prove_receipt_shape(batch, items[0].terms.validator_pubkeys, s.validFrom, signer_indices=s.signerIndices)
            check_mainnet_card_shape(transitions, tuple(i.terms for i in items), probe, height)
        else:
            prove_receipt_shape(batch,items[0].terms.validator_pubkeys,s.validFrom)
        if not await current_evidence_unchanged(inventory.evidence,provider=provider):
            raise ValueError('Current issuance changed during review')
        order=VaultCardRecord(purchase_id=h(batch.purchase_id),batch_hash=h(batch.batch_hash),generation_id=s.generationId,
            collection_id=s.collectionId,vault_launcher_id=s.vaultLauncherId,destination_puzzle_hash=h(batch.vault_p2_puzzle_hash),
            deed_launcher_ids=s.deedLauncherIds,reserved_coin_ids=tuple(h(t.reserved_coin.name()) for t in transitions),
            network=s.network,mode=s.mode,account_id=s.accountId,amount_minor=batch.total_rail_amount,currency='usd',
            expires_at=s.expiresAt,payment_expires_at=s.paymentExpiresAt,batch=purchase_batch_to_json(batch),release_id=self.release_id,
            original_coin_ids=s.originalCoinIds,vault_coin_id=h(vault.coin.name()),credential_root=h(vault.root),
            owner_key=owner_key,owner_auth_type=kind,policy_version=s.credentialPolicyVersion,
            bridge_policy_hash=h(bindings.bridge_policy),generation_anchor_hash=s.generationAnchorHash,
            technology_fee_puzzle_hash=s.technologyFeePuzzleHash,primary_proceeds_puzzle_hash=s.primaryProceedsPuzzleHash,
            maximum_fee_per_stage_mojos=s.maximumFeePerStageMojos,maximum_total_fee_mojos=s.maximumTotalFeeMojos,
            bank_payment_configuration=s.bankPaymentConfiguration,
            bank_checkout_method=s.bank_checkout_method).check()
        return VaultCardEvidence(order,tuple(items),vault,tuple(transitions),inventory)

    @staticmethod
    async def stage(evidence,provider):
        from .vault_card_pending_read import card_coin_pending
        await unspent(provider,evidence.vault.coin)
        if await card_coin_pending(provider.primary,evidence.order,h(evidence.vault.coin.name())):
            raise ValueError('Vault has a pending spend')
        async def inspect(t):
            coin=t.spend.coin
            old=read_confirmed_coin(await provider.get_coin_record_by_name_primary(h(coin.name())),coin.name())
            if old.coin!=coin:
                raise ValueError('Incorrect original coin')
            if not old.spent_height:
                pending=await card_coin_pending(provider.primary,evidence.order,h(coin.name()))
                return ('PENDING' if pending else 'AVAILABLE'), None
            actual=_spend(await provider.get_puzzle_and_solution_primary(h(coin.name()),old.spent_height),coin)
            if actual != t.spend:
                raise ValueError('Original deed went to another order')
            nxt=await unspent(provider,t.reserved_coin)
            if nxt.confirmed_height!=old.spent_height or await card_coin_pending(provider.primary,evidence.order,h(nxt.coin.name())):
                raise ValueError('Reservation no longer available')
            return 'CONFIRMED', nxt.confirmed_height

        # Require every independent input to have the same stage and confirmation height.
        results = await asyncio.gather(*(inspect(t) for t in evidence.transitions), return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result
        if not results or len(set(results)) != 1:
            raise ValueError('All selected deeds must be reserved atomically')
        return results[0]

    @staticmethod
    def retain(purchases,evidence,now):
        o=evidence.order
        receipt=dict(vaultLauncherId=o.vault_launcher_id,vaultP2PuzzleHash=o.destination_puzzle_hash,
            chiaVaultCoinId=o.vault_coin_id,identityAttestRoot=o.credential_root,policyVersion=o.policy_version,
            bridgePolicyHash=o.bridge_policy_hash,ownerAuthType=o.owner_auth_type,ownerKey=o.owner_key,
            stampCoinId=h(evidence.vault.stamp_coin_id),bridgeCoinId=h(evidence.vault.bridge_coin_id),
            stampHeight=evidence.vault.stamp_height)
        intent='vault-card-'+o.purchase_id[2:]
        protocol=dict(purchaseIntentId=intent,rail='stripe',quantity=len(o.deed_launcher_ids),
            vaultLauncherId=o.vault_launcher_id,zkPassportRequired=True,collectionId=o.collection_id,
            purchaseId=o.purchase_id,purchaseArtifactHash=o.batch_hash,deedLauncherIds=list(o.deed_launcher_ids))
        offer=dict(schemaVersion=4,kind='solslot_protocol_offer',protocolVersion='solslot-v2',network=o.network,
            generationAnchorHash=o.generation_anchor_hash,generationId=o.generation_id,vaultCardReleaseId=o.release_id,purchaseBatchV1=o.batch,vaultCredentialReceipt=receipt,protocol=protocol)
        return purchases.save(purchase_intent_id=intent,rail='stripe',offer_artifact_hash=content_hash(offer),
            offer_artifact=offer,purchase_artifact=o.batch,created_at=now)
