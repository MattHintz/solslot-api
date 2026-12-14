"""Construct an order-scoped Testnet worker without providing a public fee submitter."""

import logging
import os
import re
import stat

from chia_rs import Coin

from .faucet import Faucet
from .protocol_submission import ProtocolBundleSubmitter, ProtocolFeePolicy
from .stripe_delivery_store import get_stripe_delivery_store
from .stripe_delivery_worker import StripeDeliveryWorker, StripeDeliveryWorkerConfig
from .vault_card_native import (EASTMORELAND_DECEMBER_2_RELEASE, EASTMORELAND_SEPARATE_CARD_RELEASE,
                                EASTMORELAND_INDEPENDENT_CARD_RELEASE, VaultCardNative)

logger = logging.getLogger(__name__)

# This SHA-256 commits to the two deeds, buyer vault, fees and exact Testnet window.
EASTMORELAND_CARD_RELEASE = "0xccdcf4b4405b7718d6797f6db537a50df31b0e7d4133f0e0d910a6b7272d94d7"
EASTMORELAND_BANK_RELEASE = "0xebef1f68dac8f99be6e8642da5dafc3f84f76bc14b5aeebd65756a2edd151ffe"

# The eight fee inputs for this single release exclude the separate governance treasury coin.
EASTMORELAND_FEE_PUZZLE = "0x985f94630074ea217d92a3bbe39813e9d7a1757405773a345b449b699150d8e0"
EASTMORELAND_DECEMBER_2_FEE_INPUTS = frozenset({
    "355a26e4247839c1179a2db12f44371ec8bc83b915580d3c6e0503a7b51f2835",
    "71b717e6991162bcb8018c499e7d1cddde56169c7e38266a46436de4ca1d2bdb",
    "8daf1125c26b01ba16cda5d68d7197043d6b5be807f5b56e08c20fa1de372529",
    "be4d26ac0ec7eeb6c77c02f2b3c641297472a4f3e8a333ae3c61f28b05525752",
    "ca845ce167378e7270327d59417db2cb44524881c757aa8df5cffa0179c69873",
    "e9ce88ec5ce14169177adb20c4fd4522afe14f544563a3c3b4b2a560f4e8fb06",
    "ead1c5691f47372be539a081f81d9daa61b0640d1bae183b479f205d210de9a8",
    "fb2e530781b3555306461adffe370923d2da27aa409165a1b2123cc41de4d65a",
})


class CardPrimary:
    """Use the selected native primary for canonical inputs, outputs and mempool observations."""

    def __init__(self, provider, *, external_advice_limit=None, funding_inputs=None, require_returned_inputs=False):
        self.provider = provider
        self.primary = provider.primary
        self.external_advice_limit = external_advice_limit
        self.funding_inputs = funding_inputs
        self.require_returned_inputs = require_returned_inputs

    @classmethod
    def for_release(cls, provider, release_id, fee_cap, settings, *, separated_card=False):
        if separated_card and release_id not in (EASTMORELAND_SEPARATE_CARD_RELEASE, EASTMORELAND_INDEPENDENT_CARD_RELEASE):
            raise ValueError("Separated card scope must match the exact reviewed bytes")
        if release_id not in (EASTMORELAND_CARD_RELEASE, EASTMORELAND_DECEMBER_2_RELEASE, EASTMORELAND_BANK_RELEASE, EASTMORELAND_SEPARATE_CARD_RELEASE, EASTMORELAND_INDEPENDENT_CARD_RELEASE):
            return cls(provider)
        if not settings.protocol_fee_native_admission_enabled:
            raise ValueError("The approved card fee requires primary native admission")
        # Compare unbuffered advice with the remaining budget before rounding.
        # Native admission and the sponsor-inclusive reprice use the ordinary submitter.
        limit = fee_cap * 10_000 // settings.protocol_fee_estimate_buffer_bps
        if release_id == EASTMORELAND_INDEPENDENT_CARD_RELEASE:
            from .vault_card_field.authorization import build_primary
            return build_primary(provider, fee_cap, settings, limit)
        if release_id == EASTMORELAND_SEPARATE_CARD_RELEASE:
            ids = getattr(settings, "vault_card_retest_fee_input_ids", ())
            if (settings.vault_card_fee_puzzle_hash != EASTMORELAND_FEE_PUZZLE
                    or not 1 <= len(ids) <= len(EASTMORELAND_DECEMBER_2_FEE_INPUTS) or len(set(ids)) != len(ids)
                    or not all(isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]{64}", value) for value in ids)):
                raise ValueError("The Testnet card retest requires its reconciled company fee inputs")
            return cls(provider, external_advice_limit=limit, funding_inputs=frozenset(value[2:] for value in ids),
                       require_returned_inputs=True)
        if release_id == EASTMORELAND_BANK_RELEASE:
            ids = settings.vault_bank_fee_input_ids
            if (settings.vault_card_fee_puzzle_hash != EASTMORELAND_FEE_PUZZLE
                    or not 6 <= len(ids) <= 8 or len(set(ids)) != len(ids)
                    or not all(re.fullmatch(r"0x[0-9a-f]{64}", coin_id) for coin_id in ids)):
                raise ValueError("The bank order requires the reconciled company fee inputs")
            return cls(provider, external_advice_limit=limit, funding_inputs=frozenset(i[2:] for i in ids),
                       require_returned_inputs=True)
        if release_id == EASTMORELAND_DECEMBER_2_RELEASE:
            if settings.vault_card_fee_puzzle_hash != EASTMORELAND_FEE_PUZZLE:
                raise ValueError("Card fee wallet differs from the reviewed funding inputs")
            return cls(provider, external_advice_limit=limit, funding_inputs=EASTMORELAND_DECEMBER_2_FEE_INPUTS)
        return cls(provider, external_advice_limit=limit)

    async def get_cost_fee_advice(self, *, cost, target_seconds):
        advice = await self.provider.get_cost_fee_advice(cost=cost, target_seconds=target_seconds)
        if (self.external_advice_limit is not None and advice is not None
                and advice.source == "coinset-advisory" and advice.tier.fee_mojos > self.external_advice_limit):
            logger.info("vault_card_external_advice_over_budget cost=%d fee_mojos=%d limit_mojos=%d",
                        cost, advice.tier.fee_mojos, self.external_advice_limit)
            return None
        return advice

    async def get_coin_record_by_name(self, coin):
        return await self.provider.get_coin_record_by_name_primary(coin)

    async def get_coin_records_by_puzzle_hash(self, puzzle_hash, *, include_spent):
        records = await self.provider.get_coin_records_by_puzzle_hash_primary(puzzle_hash, include_spent=include_spent)
        if self.funding_inputs is None or include_spent or puzzle_hash != EASTMORELAND_FEE_PUZZLE:
            return records
        selected = []
        for record in records:
            coin = Coin.from_json_dict(record["coin"])
            coin_id = coin.name().hex()
            if coin_id not in self.funding_inputs:
                continue
            if self.require_returned_inputs and (
                    coin_id not in EASTMORELAND_DECEMBER_2_FEE_INPUTS
                    and coin.parent_coin_info.hex() not in EASTMORELAND_DECEMBER_2_FEE_INPUTS):
                continue
            if self.require_returned_inputs and "0x" + coin.puzzle_hash.hex() != EASTMORELAND_FEE_PUZZLE:
                continue
            selected.append(record)
        return selected

    async def get_mempool_items_by_coin_name(self, coin):
        return await self.primary.get_mempool_items_by_coin_name(coin)

    def __getattr__(self, name):
        if name.endswith("_primary") or name in {
            "_primary_inputs_clear",
            "get_fee_estimate",
            "primary_expiry_input_evidence",
            "push_tx_confirmed_in_primary_mempool",
            "observe_exact_protocol_bundle",
        }:
            return getattr(self.provider, name)
        raise AttributeError(name)


def _local_fee_wallet(settings):
    with os.fdopen(
        os.open(
            settings.vault_card_fee_seed_file,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        ),
        "rb",
    ) as source:
        info = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o077
            or info.st_size > 128
        ):
            raise ValueError("Private operator card funding credential is unavailable")
        encoded_key = source.read(129).strip().decode("ascii")
        kind = getattr(settings, "vault_card_fee_key_kind", "seed")
        if kind == "master":
            till = Faucet.from_master_private_key_hex(encoded_key, settings.network)
        elif kind == "seed":
            till = Faucet.from_seed_hex(encoded_key, settings.network)
        else:
            raise ValueError("Unrecognized card funding credential format")
    return till


def build_worker(app, settings, executor):
    from .payment_purchase_store import get_payment_purchase_store

    native = VaultCardNative.configured(settings)
    if (
        settings.network != "testnet11"
        or settings.stripe_mode != "test"
        or not settings.generation_customer_enabled
        or settings.stripe_settlement_enabled
        or not settings.chia_primary_url
        or settings.alpha_writes_enabled
        or settings.minting_enabled
        or settings.protocol_fee_funding_enabled
        or settings.stripe_delivery_worker_enabled
        or settings.voucher_issuance_worker_enabled
        or (native.release_id != EASTMORELAND_INDEPENDENT_CARD_RELEASE and not settings.vault_card_fee_seed_file)
    ):
        raise ValueError(
            "A separate current-generation Testnet card configuration is required"
        )
    if native.release_id == EASTMORELAND_INDEPENDENT_CARD_RELEASE:
        from .vault_card_field.remote_wallet import FieldFeeWallet
        till = FieldFeeWallet.configured(settings)
    else:
        till = _local_fee_wallet(settings)
    return _build_exact_worker(app, settings, executor, native, till)


def _build_exact_worker(app,settings,executor,native,till,*,primary=None,worker_class=StripeDeliveryWorker):
    from .payment_purchase_store import get_payment_purchase_store
    if till.address_hex != settings.vault_card_fee_puzzle_hash:
        raise ValueError("Current card funding address differs")
    ordinary = getattr(app.state, "faucet", None)
    if ordinary and ordinary.address_hex == till.address_hex:
        raise ValueError("Card sponsor must be independently held")
    for name in (
        "stamp_funding_store",
        "redemption_review_store",
        "generation_operations",
        "generation_mint_reviews",
        "sols_swap_store",
    ):
        store = getattr(app.state, name, None)
        if store:
            source = (
                getattr(store, "reserved_input_coin_ids", None)
                or store.reserved_coin_ids
            )
            till.add_coin_reservation_source(source)
    db = get_payment_purchase_store(settings.payment_purchase_db_path)
    deliveries = get_stripe_delivery_store(settings.stripe_delivery_db_path)
    for source in (
        db.pending_timeout_fee_coin_ids,
        db.pending_extension_fee_coin_ids,
        deliveries.pending_exact_fee_coin_ids,
    ):
        till.add_coin_reservation_source(source)
    cap = min(native.scope.maximumFeePerStageMojos, settings.protocol_maximum_fee_mojos)
    if not 0 < settings.protocol_minimum_fee_mojos <= cap:
        raise ValueError("Card fee minimum exceeds approved cap")
    primary = primary or CardPrimary.for_release(app.state.coinset, native.release_id, cap, settings,
                                      separated_card=getattr(native.scope, "paymentExpiresAt", None) is not None)
    submitter = ProtocolBundleSubmitter(
        provider=primary,
        faucet=till,
        funding_store=app.state.protocol_funding_store,
        policy=ProtocolFeePolicy(
            enabled=True,
            minimum_mojos=settings.protocol_minimum_fee_mojos,
            maximum_mojos=cap,
            maximum_funding_coin_mojos=settings.faucet_max_spend_mojos,
            target_seconds=settings.protocol_medium_fee_target_seconds,
            estimate_buffer_bps=settings.protocol_fee_estimate_buffer_bps,
            native_admission_enabled=settings.protocol_fee_native_admission_enabled,
            cost_fee_tiers_enabled=settings.protocol_fee_cost_tiers_enabled,
            mempool_timeout_seconds=settings.protocol_mempool_timeout_seconds,
            mempool_poll_seconds=settings.protocol_mempool_poll_seconds,
        ),
    )
    config = StripeDeliveryWorkerConfig(
        enabled=True,
        interval_seconds=settings.stripe_delivery_interval_seconds,
        lease_seconds=settings.stripe_delivery_lease_seconds,
    )
    if primary is not None and settings.network == 'mainnet':
        # Independent canonical replay can exceed a minute. Keep one exclusive lease until it finishes.
        config=StripeDeliveryWorkerConfig(enabled=True,interval_seconds=config.interval_seconds,
            advance_timeout_seconds=180,lease_seconds=max(210,config.lease_seconds))
    if native.release_id == EASTMORELAND_BANK_RELEASE and settings.vault_bank_approved_scope_sha256 == EASTMORELAND_BANK_RELEASE:
        # Both registered validators independently reconstruct both reserved deeds.
        # Keep their checks and the exact receipt submission inside one exclusive lease.
        config = StripeDeliveryWorkerConfig(
            enabled=True,
            interval_seconds=config.interval_seconds,
            advance_timeout_seconds=180,
            lease_seconds=max(210, config.lease_seconds),
        )
    if native.release_id == EASTMORELAND_INDEPENDENT_CARD_RELEASE:
        from .vault_card_field import authorization as field
        from .vault_card_field.scoped_sender import ScopedSender
        from .vault_card_store import VaultCardStore
        import time
        executor = ScopedSender(executor, receipt_store=deliveries,
                                order_store=VaultCardStore(settings.payment_purchase_db_path),
                                release=field.RELEASE, purchase=field.PURCHASE, batch=field.BATCH,
                                max_fee=cap, allow_until=field.NATIVE_END, clock=time.time)
    worker = worker_class(
        settings=settings,
        faucet=till,
        provider=primary,
        submitter=submitter,
        exact_executor=executor,
        store=deliveries,
        config=config,
    )

    if os.getenv('SOLSLOT_ONE_NATIVE_CARD')=='1' and native.release_id==EASTMORELAND_INDEPENDENT_CARD_RELEASE:
        from .kos_exact_execution import KeyOfSolomonExactExecutor
        from .vault_card_field.inventory_sender import BoundInventorySender
        if not isinstance(executor.delegate,KeyOfSolomonExactExecutor) or executor.delegate.url!='http://127.0.0.1:8794':
            raise ValueError('Exact inventory sender must be the enrolled separate field Key of Solomon')
        primary.inventory_sender=BoundInventorySender(worker,executor.delegate)
    return worker
