"""Authority for one production card release. No service startup, signer, or HTTP entry point."""
from contextlib import contextmanager

from chia.types.blockchain_format.program import Program
from chia_rs import Coin
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.payment_artifacts_v3 import STRIPE_PAYMENT_PROVIDER_ID, purchase_batch_from_json

from .generation_admission import GenerationAdmission
from .generation_preparation import read_generation_preparation
from .generation_storage import _payment_role
from .mainnet_card_reconciliation import journal_roles
from .payment_purchase_store import PaymentPurchaseConflict
from .validator_quorum import configured_validator_pubkeys
from .vault_card_native import VaultCardNative, verified_read_anchor
from .vault_card_store import VaultCardStore


def require(ok, message):
    if not ok:
        raise PaymentPurchaseConflict(message)


def worker_profile(s):
    require(s.network == 'mainnet' and s.stripe_mode == 'live' and s.runtime_environment == 'production'
            and s.vault_card_delivery_enabled and not s.mainnet_card_reconciliation_only
            and not any((s.alpha_writes_enabled, s.minting_enabled, s.stripe_settlement_enabled,
                         s.protocol_fee_funding_enabled, s.stripe_delivery_worker_enabled)),
            'Mainnet card requires a separate exact-order worker')


@contextmanager
def original_card_journals(settings, admission):
    """Private worker boundary; callers supply the independently confirmed deployment."""
    worker_profile(settings)
    require(type(admission) is GenerationAdmission and admission.settings is settings and admission.evidence is not None,
            'Confirmed generation is unavailable for mainnet card recovery')
    with admission.request_context():
        token = _payment_role.set((journal_roles(settings), admission))
        try:
            yield
        finally:
            _payment_role.reset(token)


def original_card(settings, order):
    """Only accept production genesis and the original protected issuer release, even after expiry."""
    worker_profile(settings)
    context = _payment_role.get()
    roles = journal_roles(settings)
    require(context and context[0] == roles and roles.get(settings.payment_purchase_db_path) == 'orders',
            'Missing separate production card journals')
    admission = context[1]
    require(type(admission) is GenerationAdmission and admission.settings is settings and admission.evidence is not None,
            'Mainnet card generation evidence missing')
    order.check()
    with admission.request_context():
        native = VaultCardNative.configured(settings)
        scope = native.scope
        require(native.release_id == order.release_id and scope.schemaVersion == 'solslot.vault-card-release.v2'
                and not order.bank_payment_configuration and not order.payment_expires_at
                and (scope.generationId, scope.generationAnchorHash, scope.accountId, scope.network, scope.mode,
                     scope.collectionId, scope.vaultLauncherId, scope.deedLauncherIds, scope.originalCoinIds,
                     scope.technologyFeePuzzleHash, scope.primaryProceedsPuzzleHash, scope.credentialPolicyVersion,
                     scope.expiresAt, scope.maximumFeePerStageMojos, scope.maximumTotalFeeMojos)
                == (order.generation_id, order.generation_anchor_hash, order.account_id, order.network, order.mode,
                    order.collection_id, order.vault_launcher_id, order.deed_launcher_ids, order.original_coin_ids,
                    order.technology_fee_puzzle_hash, order.primary_proceeds_puzzle_hash, order.policy_version,
                    order.expires_at, order.maximum_fee_per_stage_mojos, order.maximum_total_fee_mojos),
                'Mainnet card scope differs from the original protected release')
        batch = purchase_batch_from_json(order.batch)
        require(h(batch.batch_nonce) == scope.batchNonce and all(
            (h(a.authorization_nonce), h(a.metadata_anchor_id), h(a.metadata_root)) ==
            (scope.authorizationNonce, scope.editionId, scope.metadataRoot)
            for a in batch.artifacts), 'Mainnet card purchase differs from original issuer terms')
        anchor = verified_read_anchor(settings, admission.anchor)
        preparation = read_generation_preparation(settings, include_mainnet=True)
        mints = [m for m in anchor.economic_components if isinstance(m, GenerationMint)]
        require(len(mints) == 1, 'Confirmed Chia issuer missing')
        mint = mints[0]
        require(preparation.generation_id == h(anchor.issuance.generation) == h(mint.generation) == order.generation_id
                and mint.inventory_version == 6 and mint.primary_batch_bindings is not None
                and mint.provider_id == STRIPE_PAYMENT_PROVIDER_ID
                and h(mint.treasury_puzzle_hash) == order.technology_fee_puzzle_hash
                and h(mint.protocol_puzzle_hash) == order.primary_proceeds_puzzle_hash
                and mint.validator_pubkeys == configured_validator_pubkeys(settings),
                'Mainnet card differs from the confirmed production mint')
        return native, mint, preparation


def h(value):
    return '0x' + bytes(value).hex()


def verify_order(worker, order, store):
    from .vault_stripe_protection import bound, reservation_fee
    from .inventory_recovery import timeout_items
    from .vault_card_native import content_hash

    native, mint, _ = original_card(worker.settings, order)
    roles, admission = _payment_role.get()
    require(worker.provider is admission.provider and roles.get(store.path) == 'orders'
            and roles.get(worker.submitter.funding_store.path) == 'fee-allocation'
            and roles.get(worker.store.path) == 'kos-delivery',
            'Mainnet card provider or funding journals changed')
    original = VaultCardStore(store.path).get(order.purchase_id)
    require(original and bound(original) == bound(order) and original.batch == order.batch, 'Original card order is missing')
    stored = store.get(order.purchase_id)
    offer = stored.offer_artifact
    require(stored.rail == 'stripe' and stored.purchase_intent_id == 'vault-card-'+order.purchase_id[2:]
            and stored.purchase_artifact == order.batch and stored.inventory_expires_at == order.expires_at
            and stored.offer_artifact_hash == content_hash(offer) and offer.get('purchaseBatchV1') == order.batch
            and (offer.get('network'), offer.get('generationId'), offer.get('generationAnchorHash'), offer.get('vaultCardReleaseId'))
            == ('mainnet',order.generation_id,order.generation_anchor_hash,order.release_id),
            'Retained card purchase differs from the signed release')
    credential = offer.get('vaultCredentialReceipt', {})
    require(all(credential.get(k) == v for k,v in dict(vaultLauncherId=order.vault_launcher_id,
        vaultP2PuzzleHash=order.destination_puzzle_hash, chiaVaultCoinId=order.vault_coin_id,
        identityAttestRoot=order.credential_root, policyVersion=order.policy_version, bridgePolicyHash=order.bridge_policy_hash,
        ownerKey=order.owner_key, ownerAuthType=order.owner_auth_type).items()), 'Original buyer vault credential differs')
    items = timeout_items(store, order.purchase_id)
    require(tuple(i.launcher for i in items) == order.deed_launcher_ids
            and tuple(h(i.release_spend.coin.name()) for i in items) == order.reserved_coin_ids
            and tuple(h(i.reservation_spend.coin.name()) for i in items) == order.original_coin_ids,
            'Mainnet inventory differs from the exact original coins')
    for row, item in zip(store.inventory_items(order.purchase_id), items, strict=True):
        _, outer = Program.from_bytes(bytes(item.reservation_spend.puzzle_reveal)).uncurry()
        _, args = list(outer.as_iter())[1].uncurry()
        a = list(args.as_iter())
        require(len(a) == 24 and a[23] == mint.primary_batch_bindings and a[22].as_atom() == mint.provider_id
                and tuple(v.as_atom() for v in a[21].as_iter()) == mint.validator_pubkeys
                and a[20].as_atom() == mint.protocol_puzzle_hash and a[19].as_atom() == mint.treasury_puzzle_hash
                and tuple(row.signer_indices) == native.scope.signerIndices,
                'Reservation does not belong to the exact confirmed issuer or validator pair')
    return reservation_fee(worker, order, native.scope)


def exact_outputs(bundle, fee_coin, fee, expected):
    require(0 < fee <= fee_coin.amount and fee_coin in bundle.removals(), 'Mainnet card fee input differs')
    change = [] if fee == fee_coin.amount else [Coin(fee_coin.name(), fee_coin.puzzle_hash, int(fee_coin.amount)-fee)]
    require(sorted(c.name() for c in bundle.additions()) == sorted(c.name() for c in [*expected, *change]),
            'Mainnet card output or fee change differs')


def return_authority(store, node, submitter, purchase_id, binding):
    from .vault_stripe_protection import ReturnSubmitter, bound, card
    from .vault_card_settlement import current_card_artifact, card_return_binding
    require(type(submitter) is ReturnSubmitter, 'Mainnet timeout requires the original private card return')
    worker = submitter.worker
    require(worker.provider.primary is node and store.path == worker.settings.payment_purchase_db_path,
            'Mainnet return node or orders journal changed')
    order = VaultCardStore(store.path).get(purchase_id)
    require(order is not None, 'Original mainnet card order is missing')
    cap = verify_order(worker, order, store)
    row = card(worker,purchase_id)
    require(row and row == submitter.row and row['purchase'] == purchase_id
            and row['state'] in ('RETURNING','UNPAID_RETURNING') and row['binding'] == bound(order)
            and row['cap'] == cap and row['till'] == worker.faucet.address_hex
            and binding == card_return_binding(order, current_card_artifact(worker.settings,order),'production-alpha'),
            'Mainnet return requires the original fee allocation and approved issuer')
    return row
