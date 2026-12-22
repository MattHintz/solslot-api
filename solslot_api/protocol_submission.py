"""Mempool-aware Chia submission with bounded fee and issuance funding."""
from __future__ import annotations

import asyncio
import inspect
import hashlib
import logging
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Mapping

from chia.types.blockchain_format.program import Program, INFINITE_COST
from chia.consensus.condition_tools import conditions_dict_for_solution
from chia.types.condition_opcodes import ConditionOpcode
from chia.types.coin_spend import make_spend
from chia_rs import Coin, G2Element, SpendBundle

from .chia_provider import ChiaProvider, ChiaProviderError
from .faucet import Faucet

CREATE_COIN = 51
RESERVE_FEE = 52
logger = logging.getLogger(__name__)


def bundle_id_for_expiry(bundle):
    return '0x' + bundle.name().hex()


class ProtocolSubmissionError(RuntimeError):
    """A server-funded protocol bundle cannot be safely submitted."""

    def __init__(
        self,
        message: str,
        *,
        submission_attempted: bool = False,
        code: str = 'PROTOCOL_SUBMISSION_FAILED',
    ) -> None:
        super().__init__(message)
        self.submission_attempted = submission_attempted
        self.code = code


@dataclass(frozen=True)
class ProtocolFeePolicy:
    enabled: bool = False
    target_seconds: int = 300
    minimum_mojos: int = 1
    maximum_mojos: int = 10_000_000
    maximum_funding_coin_mojos: int = 10_000_000
    maximum_backing_mojos: int = 0
    mempool_timeout_seconds: float = 20.0
    mempool_poll_seconds: float = 0.5
    estimate_buffer_bps: int = 10_000
    native_admission_enabled: bool = False
    cost_fee_tiers_enabled: bool = False
    native_admission_network: str = 'testnet11'
    # Internal policy set only by the two existing Mainnet sponsor factories.
    customer_priority: str | None = None


def customer_priority_fee(required: int, *, lane: str, cost: int, used: int,
                          capacity: int, maximum: int, available: int) -> int:
    # Optional urgency premium for a new, fully priced customer bundle.
    if (lane not in ('registration', 'identity') or
            any(type(v) is not int for v in (required, cost, used, capacity, maximum, available)) or
            not 0 < cost <= 11_000_000_000 or not 0 <= used <= capacity or capacity < 1 or
            not 0 < required <= maximum or available < 0 or
            (lane == 'identity' and maximum > 2_000_000_000)
            or (lane == 'registration' and maximum > 1_000_000_000
                and maximum != 100_000_000_000)):
        raise ProtocolSubmissionError('Customer fee scope or required fee is invalid')
    # Cost units, not a number of transactions. No extra bid at >= two
    # blocks of free space. Keep a small guard band as a block fills up.
    free = capacity - used
    if free >= 22_000_000_000:
        return required
    percent = 20 if free < 11_000_000_000 else 10
    # Never clip a required fee, change an input, or consume a change output
    # for an optional premium. The existing coin selection still handles
    # insufficient capacity for the required amount.
    room = min(maximum, available - 1)
    return max(required, min(required + required * percent // 100, room))



@dataclass(frozen=True)
class PreparedProtocolBundle:
    bundle: SpendBundle
    fee_mojos: int
    fee_coin_id: str
    backing_mojos: int = 0

    @property
    def spend_bundle_id(self) -> str:
        return "0x" + self.bundle.name().hex()

    def to_json(self) -> dict[str, Any]:
        return {
            "spendBundleId": self.spend_bundle_id,
            "feeMojos": str(self.fee_mojos),
            "feeCoinId": self.fee_coin_id,
            "backingMojos": str(self.backing_mojos),
            "spendBundle": self.bundle.to_json_dict(),
        }


class ProtocolBundleSubmitter:
    """Fund one exact protocol bundle and prove local mempool propagation."""

    def __init__(
        self,
        *,
        provider: ChiaProvider,
        faucet: Faucet,
        policy: ProtocolFeePolicy,
        funding_store=None,
        mainnet_sols_batch: bool = False,
    ) -> None:
        self.provider = provider
        self.faucet = faucet
        self.policy = policy
        if type(mainnet_sols_batch) is not bool:
            raise ValueError('Invalid SOLS funding selector')
        batch_generation = getattr(funding_store, 'mainnet_sols_generation', None)
        if mainnet_sols_batch != (batch_generation is not None):
            raise ValueError('Mainnet SOLS funding and dispatch must have the same role')
        if mainnet_sols_batch and (faucet.network != 'mainnet' or not policy.native_admission_enabled
                                   or not policy.enabled or policy.native_admission_network != 'mainnet'):
            raise ValueError('Mainnet batch dispatch requires native admission and durable funding')
        self.mainnet_sols_batch = mainnet_sols_batch
        self._lock = asyncio.Lock()
        self._fee_coin_reservation_sources: list[
            Callable[[], Iterable[str | bytes]]
        ] = []
        self.funding_store = funding_store
        if funding_store is not None:
            self.add_fee_coin_reservation_source(funding_store.reserved_coin_ids)
            self.faucet.add_coin_reservation_source(funding_store.reserved_coin_ids)

    @property
    def funding_guard(self) -> asyncio.Lock:
        """Shared coordinator guard for voucher launcher and fee-till selection."""
        return self._lock

    def reserved_funding_coin_ids(self) -> set[bytes]:
        return self._reserved_fee_coin_ids()

    def add_fee_coin_reservation_source(
        self,
        source: Callable[[], Iterable[str | bytes]],
    ) -> None:
        """Exclude fee coins sealed in durable exact executions."""

        if source not in self._fee_coin_reservation_sources:
            self._fee_coin_reservation_sources.append(source)

    async def submit(
        self,
        protocol_bundle_json: dict[str, Any],
        *,
        before_push: Callable[
            [PreparedProtocolBundle], Awaitable[None] | None
        ]
        | None = None,
        selection_purpose: str | None = None,
        expected_backing_mojos: int = 0,
        dispatch_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        if self.mainnet_sols_batch and (not callable(before_push) or not callable(dispatch_check)):
            raise ProtocolSubmissionError("Mainnet SOLS admission required")
        # Production keeps one worker for faucet-backed writes. Holding this
        # lock until mempool observation prevents reuse of an unconfirmed coin.
        async with self._lock:
            try:
                original = SpendBundle.from_json_dict(protocol_bundle_json)
            except Exception as exc:
                raise ProtocolSubmissionError("protocol spend bundle is malformed") from exc
            original_id = "0x" + original.name().hex()
            context = {"feeTill": self.faucet.address_hex,
                       "purpose": selection_purpose, "backingMojos": expected_backing_mojos}
            store = self.funding_store
            try:
                saved = store.lookup(self.faucet.network, original_id, context) if store else None
                if saved:
                    if self.mainnet_sols_batch:
                        raise ProtocolSubmissionError("Reconcile the existing SOLS reservation",
                                                      code="RECONCILIATION_REQUIRED")
                    if store.is_released(self.faucet.network, original_id):
                        raise ProtocolSubmissionError("Saved transaction expired and was reconciled; prepare the current reviewed action")
                    if not self.policy.enabled:
                        raise ProtocolSubmissionError("protocol fee funding is disabled")
                    prepared = PreparedProtocolBundle(
                        SpendBundle.from_json_dict(saved["spendBundle"]), int(saved["feeMojos"]),
                        saved["feeCoinId"], int(saved["backingMojos"]))
                    if not 0 <= prepared.fee_mojos <= self.policy.maximum_mojos:
                        raise ProtocolSubmissionError("saved protocol fee is outside policy")
                    if not 0 <= prepared.backing_mojos <= self.policy.maximum_backing_mojos:
                        raise ProtocolSubmissionError("saved issuance backing is outside policy")
                else:
                    prepared = await self._prepare_locked(
                        protocol_bundle_json, selection_purpose=selection_purpose,
                        expected_backing_mojos=expected_backing_mojos
                    )
                    if store:
                        store.reserve(self.faucet.network, original_id, context, {
                            **prepared.to_json(), "protocolSpendBundle": original.to_json_dict(),
                        })
            except ProtocolSubmissionError:
                raise
            except Exception as exc:
                raise ProtocolSubmissionError("durable protocol funding could not be reconciled; saved transactions are retained") from exc
            if before_push is not None:
                callback_result = before_push(prepared)
                if inspect.isawaitable(callback_result):
                    await callback_result
            try:
                # On retry observe the exact original spends before any RPC
                # write. A spent coin alone is never proof of confirmation.
                mempool = await self.provider.observe_exact_protocol_bundle(prepared.bundle.to_json_dict()) if saved else None
                if store:
                    store.event(self.faucet.network, original_id, "observed" if mempool else "dispatching")
                if mempool is None:
                    if self.policy.native_admission_enabled:
                        required_fee = await self._estimate_fee(prepared.bundle)
                        if required_fee > prepared.fee_mojos:
                            raise ProtocolSubmissionError(
                                "Network fees changed. The exact saved transaction is retained; check it again before retrying. No replacement was sent."
                            )
                    if self.mainnet_sols_batch and dispatch_check() is not True:
                        raise ProtocolSubmissionError("SOLS order window changed", code="RECONCILIATION_REQUIRED")
                    mempool = await self.provider.push_tx_confirmed_in_primary_mempool(
                        prepared.bundle.to_json_dict(),
                        required_coin_id=prepared.fee_coin_id,
                        required_spend_bundle_id=prepared.spend_bundle_id,
                        timeout_seconds=self.policy.mempool_timeout_seconds,
                        poll_seconds=self.policy.mempool_poll_seconds,
                    )
                if store:
                    store.event(self.faucet.network, original_id, mempool.get("status", "MEMPOOL").lower())
            except ChiaProviderError as exc:
                if store:
                    from .submission_errors import error_code
                    store.event(self.faucet.network, original_id, "reconciliation_required", error_code(exc))
                raise ProtocolSubmissionError(
                    (f"Saved protocol transaction requires reconciliation ({error_code(exc)})" if store else str(exc)),
                    submission_attempted=True,
                ) from exc

        return {
            "schemaVersion": 1,
            "status": mempool.get("status", "MEMPOOL"),
            "network": self.faucet.network,
            **prepared.to_json(),
            "feeTargetSeconds": self.policy.target_seconds,
            "feeTillPuzzleHash": self.faucet.address_hex,
            "submissionProvider": mempool["provider"],
            "mempoolObservedAt": mempool["observed_at"],
            "ambiguousPushRecovered": bool(mempool["ambiguous_push"]),
            **({"confirmedHeight": mempool["confirmed_height"]} if "confirmed_height" in mempool else {}),
        }

    async def prove_expired_bundle(self, bundle, *, allow_confirmed_conflicts=False) -> dict:
        """Prove that these exact bytes cannot execute, without selecting inputs.

        The batch route may contain an independently cancelled buyer offer.
        In that case every external input still needs an exact, confirmed
        primary record, no mempool spend, and a stable synced chain tip.
        """
        from .protocol_admission import admission_conditions, primary_admission_state
        from .generation_coin_evidence import primary_network_matches
        network = 'mainnet' if self.mainnet_sols_batch else 'testnet11'
        if (network != self.faucet.network or network != self.policy.native_admission_network
                or not primary_network_matches(await self.provider.get_network_info_primary(), network)):
            raise ProtocolSubmissionError('Expiry reconciliation requires the configured primary Chia network')
        response = await self.provider.get_fee_estimate(target_times=[self.policy.target_seconds],
            spend_bundle=bundle.to_json_dict(), require_primary=True)
        height, _, _, peak_time = primary_admission_state(response)
        conditions = admission_conditions(bundle, height, network, reviewed_network=self.policy.native_admission_network,
                                          mainnet_sols_batch=self.mainnet_sols_batch)
        expiry = conditions.before_seconds_absolute
        if expiry is None or peak_time < int(expiry):
            raise ProtocolSubmissionError('Saved transaction is not proven expired on chain; its inputs remain reserved')
        input_evidence = None
        if allow_confirmed_conflicts:
            input_evidence = await self.provider.primary_expiry_input_evidence(bundle.to_json_dict(), height=height)
            if input_evidence is None:
                raise ProtocolSubmissionError('Saved transaction has pending or unknown inputs; its reservation is retained')
            if all(r['spentHeight'] and r.get('matchesSavedSpend') is True for r in input_evidence):
                raise ProtocolSubmissionError('Saved spends may already be confirmed. Reconcile the exact settlement before releasing it.')
        elif not await self.provider._primary_inputs_clear(bundle.to_json_dict()):
            raise ProtocolSubmissionError('Saved transaction has spent, pending or unknown inputs; its reservation is retained')
        final_quote = await self.provider.get_fee_estimate(target_times=[self.policy.target_seconds],
            cost=int(conditions.cost), require_primary=True)
        final_height, _, _, final_peak_time = primary_admission_state(final_quote)
        if (final_height, final_peak_time) != (height, peak_time):
            raise ProtocolSubmissionError('Chain changed during expiry reconciliation; check the saved transaction again')
        if allow_confirmed_conflicts and input_evidence != await self.provider.primary_expiry_input_evidence(bundle.to_json_dict(), height=height):
            raise ProtocolSubmissionError('Input evidence changed during expiry reconciliation; its reservation is retained')
        return {'bundleId': bundle_id_for_expiry(bundle), 'absoluteExpiry': int(expiry),
            'peakHeight': height, 'peakTimestamp': peak_time,
            'inputIds': sorted('0x' + coin.name().hex() for coin in bundle.removals()),
            'allInputsUnspentAndClear': input_evidence is None or all(not r['spentHeight'] for r in input_evidence),
            **({'externalInputEvidence': input_evidence, 'allInputsKnownAndNoPendingSpends': True} if input_evidence is not None else {})}

    async def release_expired_saved(self, original_id: str, *, expected_backing_mojos=0,
                                    allow_confirmed_conflicts=False) -> dict:
        """Release inputs only after native expiry and a healthy primary prove safety.

        This is an explicit reconciliation operation, never an automatic fee
        replacement. Private bundle bytes remain in the original journal.
        """
        async with self._lock:
            store = self.funding_store
            if store is None:
                raise ProtocolSubmissionError('Durable funding journal is unavailable')
            if type(expected_backing_mojos) is not int or not 0 <= expected_backing_mojos < 2**64:
                raise ValueError('expiry requires the exact reviewed issuance backing')
            context = {'feeTill': self.faucet.address_hex, 'purpose': None, 'backingMojos': expected_backing_mojos}
            document = store.lookup(self.faucet.network, original_id, context)
            if document is None:
                raise ProtocolSubmissionError('Saved transaction is unavailable')
            bundle = SpendBundle.from_json_dict(document['spendBundle'])
            retained = store.expiry_proof(self.faucet.network, original_id)
            if retained is not None: return retained
            proof = await self.prove_expired_bundle(bundle, allow_confirmed_conflicts=allow_confirmed_conflicts)
            store.release_expired(self.faucet.network, original_id, proof)
            return proof

    async def prepare_and_dispatch(
        self,
        protocol_bundle_json: dict[str, Any],
        dispatcher: Callable[
            [PreparedProtocolBundle],
            Awaitable[Mapping[str, Any] | None],
        ],
        *,
        selection_purpose: str | None = None,
        expected_protocol_fee_mojos: int = 0,
        bind_protocol: bool = False,
        sponsor_deadline: int | None = None,
    ) -> dict[str, Any]:
        """Fund, persist, and hand one exact bundle to its sole executor."""
        if self.mainnet_sols_batch:
            raise ProtocolSubmissionError("Use the saved Mainnet SOLS operation journal")

        async with self._lock:
            prepared = await self._prepare_locked(
                protocol_bundle_json, selection_purpose=selection_purpose,
                expected_protocol_fee_mojos=expected_protocol_fee_mojos,
                bind_protocol=bind_protocol,
                sponsor_deadline=sponsor_deadline,
            )
            try:
                dispatch_result = await dispatcher(prepared)
            except ProtocolSubmissionError:
                raise
            except Exception as exc:
                raise ProtocolSubmissionError(
                    "exact protocol executor did not accept the funded bundle",
                    submission_attempted=True,
                ) from exc
        return {
            "schemaVersion": 2,
            "status": "DISPATCHED",
            "network": self.faucet.network,
            **prepared.to_json(),
            "feeTargetSeconds": self.policy.target_seconds,
            "feeTillPuzzleHash": self.faucet.address_hex,
            "dispatchResult": dict(dispatch_result or {}),
        }

    async def reconcile_reserved(
        self,
        reservation: Mapping[str, Any],
        *,
        before_push: Callable[[], Awaitable[None] | None] | None = None,
    ) -> dict[str, Any]:
        """Idempotently replay one exact durable bundle after an unknown push."""
        if self.mainnet_sols_batch:
            raise ProtocolSubmissionError("Reconcile Mainnet SOLS by observation only")

        try:
            bundle_json = reservation["spendBundle"]
            bundle = SpendBundle.from_json_dict(bundle_json)
            spend_bundle_id = "0x" + bytes(bundle.name()).hex()
            expected_bundle_id = str(reservation["spendBundleId"])
            fee_coin_id = str(reservation["feeCoinId"])
            fee_mojos = int(str(reservation["feeMojos"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise ProtocolSubmissionError(
                "durable protocol reservation is malformed"
            ) from exc
        if spend_bundle_id != expected_bundle_id:
            raise ProtocolSubmissionError(
                "durable protocol reservation changed its bundle id"
            )
        removal_ids = {"0x" + coin.name().hex() for coin in bundle.removals()}
        if fee_coin_id not in removal_ids:
            raise ProtocolSubmissionError(
                "durable protocol reservation fee coin is not an input"
            )
        if fee_mojos < 0 or fee_mojos > self.policy.maximum_mojos:
            raise ProtocolSubmissionError(
                "durable protocol reservation fee is outside policy"
            )
        async with self._lock:
            if before_push is not None:
                callback_result = before_push()
                if inspect.isawaitable(callback_result):
                    await callback_result
            try:
                mempool = await self.provider.push_tx_confirmed_in_primary_mempool(
                    dict(bundle_json),
                    required_coin_id=fee_coin_id,
                    required_spend_bundle_id=spend_bundle_id,
                    timeout_seconds=self.policy.mempool_timeout_seconds,
                    poll_seconds=self.policy.mempool_poll_seconds,
                )
            except ChiaProviderError as exc:
                raise ProtocolSubmissionError(
                    str(exc), submission_attempted=True
                ) from exc
        return {
            "schemaVersion": 1,
            "status": "MEMPOOL_RECONCILED",
            "network": self.faucet.network,
            "spendBundleId": spend_bundle_id,
            "feeMojos": str(fee_mojos),
            "feeCoinId": fee_coin_id,
            "spendBundle": dict(bundle_json),
            "feeTargetSeconds": self.policy.target_seconds,
            "feeTillPuzzleHash": self.faucet.address_hex,
            "submissionProvider": mempool["provider"],
            "mempoolObservedAt": mempool["observed_at"],
            "ambiguousPushRecovered": True,
        }

    async def _prepare_locked(
        self,
        protocol_bundle_json: dict[str, Any],
        *,
        selection_purpose: str | None = None,
        expected_backing_mojos: int = 0,
        expected_protocol_fee_mojos: int = 0,
        bind_protocol: bool = False,
        sponsor_deadline: int | None = None,
    ) -> PreparedProtocolBundle:
        if not self.policy.enabled:
            raise ProtocolSubmissionError("protocol fee funding is disabled")
        try:
            protocol_bundle = SpendBundle.from_json_dict(protocol_bundle_json)
        except Exception as exc:
            raise ProtocolSubmissionError("protocol spend bundle is malformed") from exc
        if not protocol_bundle.coin_spends:
            raise ProtocolSubmissionError("protocol spend bundle has no coin spends")
        try:
            existing_fee = sum(
                int(coin.amount) for coin in protocol_bundle.removals()
            ) - sum(int(coin.amount) for coin in protocol_bundle.additions())
        except Exception as exc:
            raise ProtocolSubmissionError(
                "protocol spend bundle conditions cannot be evaluated"
            ) from exc
        if (type(expected_backing_mojos) is not int or expected_backing_mojos < 0
                or expected_backing_mojos > self.policy.maximum_backing_mojos):
            raise ProtocolSubmissionError("issuance backing exceeds configured cap or is invalid")
        if expected_backing_mojos and existing_fee != -expected_backing_mojos:
            raise ProtocolSubmissionError("bundle deficit does not match authorized issuance backing")
        # Only the trusted Stripe terminal caller opts into its pinned one-mojo
        # receipt burn. This is part of the total network fee, not an extra fee.
        if (type(expected_protocol_fee_mojos) is not int
                or expected_protocol_fee_mojos not in (0, 1)
                or (expected_protocol_fee_mojos and expected_backing_mojos)
                or expected_protocol_fee_mojos > self.policy.maximum_mojos):
            raise ProtocolSubmissionError("authorized protocol receipt fee is invalid")
        if not expected_backing_mojos and existing_fee != expected_protocol_fee_mojos:
            raise ProtocolSubmissionError(
                "protocol spend bundle must not carry a separate user-funded fee"
            )
        # The node prevalidates fee-estimate bundles and rejects unfunded
        # issuance as MintingCoin. Estimate only after attaching its backing.
        preliminary_fee = (self.policy.minimum_mojos if expected_backing_mojos
                           else await self._estimate_fee(protocol_bundle))
        preliminary_fee = max(preliminary_fee, expected_protocol_fee_mojos)
        protocol_input_ids = {
            bytes(coin.name()) for coin in protocol_bundle.removals()
        }
        if self.funding_store is not None and hasattr(self.funding_store,"cards"):
            if self.funding_store.cards.protected_input(protocol_input_ids):
                raise ProtocolSubmissionError("Protocol input is reserved by a protected card purchase")
        fee_coin = await self._select_fee_coin(
            preliminary_fee + expected_backing_mojos - expected_protocol_fee_mojos,
            excluded_coin_ids=protocol_input_ids,
            selection_purpose=selection_purpose,
        )
        # A fee subsidy must never be extractable as a standalone spend. Even
        # ordinary transfers require every reviewed input in the same bundle.
        # Issuance and explicitly bound executions additionally require an
        # announcement commitment, as before.
        binding_conditions = self._backing_conditions(
            protocol_bundle,
            require_announcements=bool(expected_backing_mojos or bind_protocol),
        )
        if sponsor_deadline is not None:
            if not bind_protocol or type(sponsor_deadline) is not int or sponsor_deadline <= 0:
                raise ProtocolSubmissionError("fee sponsor deadline requires a bound protocol")
            binding_conditions += (Program.to([ConditionOpcode.ASSERT_BEFORE_SECONDS_ABSOLUTE, sponsor_deadline]),)
        final_bundle, fee, fee_coin = await self._converge_fee(
            protocol_bundle,
            fee_coin,
            preliminary_fee,
            selection_purpose=selection_purpose,
            backing_mojos=expected_backing_mojos,
            backing_conditions=binding_conditions,
            protocol_fee_mojos=expected_protocol_fee_mojos,
        )
        return PreparedProtocolBundle(
            bundle=final_bundle,
            fee_mojos=fee,
            fee_coin_id="0x" + fee_coin.name().hex(),
            backing_mojos=expected_backing_mojos,
        )

    @staticmethod
    def _backing_conditions(bundle: SpendBundle, *, require_announcements: bool = True) -> tuple[Program, ...]:
        """Tie the subsidy to every protocol input and its emitted commitments."""
        conditions = []
        announcements = 0
        for spend in bundle.coin_spends:
            conditions.append(Program.to([ConditionOpcode.ASSERT_CONCURRENT_SPEND, spend.coin.name()]))
            emitted = conditions_dict_for_solution(
                Program.from_bytes(bytes(spend.puzzle_reveal)),
                Program.from_bytes(bytes(spend.solution)), INFINITE_COST,
            )
            for create, assertion, origin in (
                (ConditionOpcode.CREATE_COIN_ANNOUNCEMENT, ConditionOpcode.ASSERT_COIN_ANNOUNCEMENT, spend.coin.name()),
                (ConditionOpcode.CREATE_PUZZLE_ANNOUNCEMENT, ConditionOpcode.ASSERT_PUZZLE_ANNOUNCEMENT, spend.coin.puzzle_hash),
            ):
                for condition in emitted.get(create, []):
                    announcements += 1
                    digest = hashlib.sha256(bytes(origin) + condition.vars[0]).digest()
                    conditions.append(Program.to([assertion, digest]))
        if require_announcements and not announcements:
            raise ProtocolSubmissionError("issuance backing requires protocol announcement commitments")
        return tuple(conditions)

    async def _estimate_fee(self, bundle: SpendBundle, *, fresh_capacity: int | None = None) -> int:
        try:
            response = await self.provider.get_fee_estimate(
                target_times=[self.policy.target_seconds],
                spend_bundle=bundle.to_json_dict(),
                require_primary=True,
            )
        except ChiaProviderError as exc:
            raise ProtocolSubmissionError(str(exc)) from exc
        estimates = response.get("estimates")
        target_times = response.get("target_times")
        if (
            not isinstance(estimates, list)
            or len(estimates) != 1
            or not isinstance(target_times, list)
            or target_times != [self.policy.target_seconds]
        ):
            raise ProtocolSubmissionError("local node returned a malformed fee estimate")
        raw_estimate = estimates[0]
        if isinstance(raw_estimate, bool) or not isinstance(raw_estimate, int):
            raise ProtocolSubmissionError(
                "local node returned a non-integer fee estimate"
            )
        estimate = raw_estimate
        if estimate < 0:
            raise ProtocolSubmissionError("local node returned a negative fee estimate")
        if not 10_000 <= self.policy.estimate_buffer_bps <= 30_000:
            raise ProtocolSubmissionError("fee estimate buffer is outside its approved bound")
        fee = max((estimate * self.policy.estimate_buffer_bps + 9_999) // 10_000,
                  self.policy.minimum_mojos)
        if self.policy.native_admission_enabled:
            from .protocol_admission import admission_conditions, mempool_fee_floor, primary_admission_state, require_absolute_admission, require_relative_admission
            from .generation_coin_evidence import primary_network_matches
            network = self.faucet.network
            if network == 'mainnet' and not primary_network_matches(await self.provider.get_network_info_primary(), network):
                raise ProtocolSubmissionError('The primary node does not match the reviewed Mainnet genesis')
            height, used, capacity, peak_time = primary_admission_state(response)
            conditions = admission_conditions(bundle, height, network, reviewed_network=self.policy.native_admission_network,
                                              mainnet_sols_batch=self.mainnet_sols_batch)
            require_absolute_admission(conditions, height=height, peak_time=peak_time)
            await require_relative_admission(conditions, bundle, provider=self.provider, height=height,
                                             peak_time=peak_time, network=network)
            cost = int(conditions.cost)
            if self.policy.cost_fee_tiers_enabled:
                try:
                    advice = await self.provider.get_cost_fee_advice(cost=cost, target_seconds=self.policy.target_seconds)
                except ChiaProviderError as exc:
                    raise ProtocolSubmissionError(str(exc)) from exc
                if advice is not None:
                    fee = max(fee, (advice.tier.fee_mojos * self.policy.estimate_buffer_bps + 9_999) // 10_000)
                    logger.info('protocol_cost_fee source=%s tier=%s cost=%d fee_mojos=%d',
                        advice.source, advice.tier.name, cost, advice.tier.fee_mojos)
            # Historical confirmation estimates do not enforce Chia's busy
            # mempool floor. Price the whole bundle, including its sponsor.
            floor = mempool_fee_floor(cost, used, capacity)
            fee = max(fee, floor)
            logger.info("protocol_admission bundle_id=%s cost=%d used=%d capacity=%d floor_mojos=%d",
                        "0x" + bundle.name().hex(), cost, used, capacity, floor)
        elif self.policy.cost_fee_tiers_enabled:
            raise ProtocolSubmissionError('Cost fee advice requires native whole-bundle admission')
        logger.info("protocol_fee_quote bundle_id=%s target_seconds=%d estimate_mojos=%d buffer_bps=%d fee_mojos=%d cap_mojos=%d",
            "0x" + bundle.name().hex(), self.policy.target_seconds, estimate,
            self.policy.estimate_buffer_bps, fee, self.policy.maximum_mojos)
        if fee > self.policy.maximum_mojos:
            raise ProtocolSubmissionError(
                f"Network busy: required fee {fee} exceeds the existing limit {self.policy.maximum_mojos}. "
                "Approvals are retained. Wait and check again; no transaction was sent.",
                code='FEE_CAP_EXCEEDED',
            )
        if fresh_capacity is not None:
            lane = self.policy.customer_priority
            if (not self.policy.enabled or not self.policy.native_admission_enabled
                    or self.policy.native_admission_network != 'mainnet' or self.faucet.network != 'mainnet'
                    or getattr(self, 'mainnet_sols_batch', False) or self.policy.maximum_backing_mojos != 0
                    or self.policy.estimate_buffer_bps != 10_000
                    or (lane, self.policy.target_seconds) not in (('registration', 300), ('identity', 60))):
                raise ProtocolSubmissionError('Customer priority requires the matching Mainnet service')
            required = fee
            fee = customer_priority_fee(required, lane=lane, cost=cost, used=used, capacity=capacity,
                                        maximum=self.policy.maximum_mojos, available=fresh_capacity)
            logger.info('customer_priority lane=%s required=%d bid=%d cap=%d free_cost=%d',
                        lane, required, fee, self.policy.maximum_mojos, capacity - used)
        return fee

    async def _select_fee_coin(
        self,
        fee: int,
        *,
        excluded_coin_ids: set[bytes],
        selection_purpose: str | None,
    ):
        try:
            records = await self.provider.get_coin_records_by_puzzle_hash(
                self.faucet.address_hex,
                include_spent=False,
            )
        except ChiaProviderError as exc:
            raise ProtocolSubmissionError(str(exc)) from exc

        reserved_coin_ids = self._reserved_fee_coin_ids()
        available: list[dict[str, Any]] = []
        # Public creation may have 32 pending reviews and 32 fee inputs.
        # Avoid verifying every pending signature for each unrelated coin.
        # The final choice below and the signer always re-read live holds.
        from .generation_customer_signer import CustomerFeeFaucet

        public_creation = (type(self.faucet) is CustomerFeeFaucet
                           and self.faucet.public_funding is not None)

        def candidates():
            if public_creation:
                yield from self.faucet.fee_candidates(
                    records, minimum=fee, maximum=self.policy.maximum_funding_coin_mojos,
                    purpose=selection_purpose,
                )
                return
            for record in records:
                try:
                    coin = self.faucet.select_coin(
                        [record], min_amount=fee,
                        max_amount=self.policy.maximum_funding_coin_mojos,
                        purpose=selection_purpose,
                    )
                except RuntimeError as exc:
                    raise ProtocolSubmissionError(str(exc)) from exc
                except (KeyError, TypeError, ValueError):
                    continue
                yield record, coin

        for record, coin in candidates():
            if coin is None:
                continue
            if bytes(coin.name()) in excluded_coin_ids:
                continue
            if bytes(coin.name()) in reserved_coin_ids:
                continue
            try:
                pending = await self.provider.get_mempool_items_by_coin_name(
                    "0x" + coin.name().hex()
                )
            except ChiaProviderError as exc:
                raise ProtocolSubmissionError(str(exc)) from exc
            if not pending:
                available.append(record)

        try:
            selected = self.faucet.select_coin(
                available,
                min_amount=fee,
                max_amount=self.policy.maximum_funding_coin_mojos,
                purpose=selection_purpose,
            )
        except RuntimeError as exc:
            raise ProtocolSubmissionError(str(exc)) from exc
        if selected is not None and public_creation:
            # Extra submitter holds can also change while the RPCs are in flight.
            if bytes(selected.name()) in self._reserved_fee_coin_ids():
                selected = None
        if selected is None:
            raise ProtocolSubmissionError(
                "protocol fee till has no eligible confirmed, unreserved coin", code="NO_ELIGIBLE_FEE_COIN"
            )
        return selected

    def _reserved_fee_coin_ids(self) -> set[bytes]:
        reserved: set[bytes] = set()
        for source in self._fee_coin_reservation_sources:
            try:
                values = source()
                for value in values:
                    if isinstance(value, bytes):
                        raw = value
                    elif isinstance(value, str):
                        normalized = value.removeprefix("0x")
                        raw = bytes.fromhex(normalized)
                    else:
                        raise TypeError("fee coin reservation is not bytes or hex")
                    if len(raw) != 32:
                        raise ValueError("fee coin reservation is not bytes32")
                    reserved.add(raw)
            except (TypeError, ValueError) as exc:
                raise ProtocolSubmissionError(
                    "durable fee coin reservation is malformed"
                ) from exc
            except Exception as exc:
                raise ProtocolSubmissionError(
                    "durable fee coin reservations are unavailable"
                ) from exc
        return reserved

    async def _converge_fee(
        self,
        protocol_bundle: SpendBundle,
        fee_coin,
        preliminary_fee: int,
        *,
        selection_purpose: str | None,
        backing_mojos: int = 0,
        backing_conditions: tuple[Program, ...] = (),
        protocol_fee_mojos: int = 0,
    ) -> tuple[SpendBundle, int, Coin]:
        if self.policy.customer_priority is not None:
            # Every sponsored spend must stay bound to the customer inputs.
            # Binding conditions are distinct from issuance backing.
            lane = self.policy.customer_priority
            if (backing_mojos or not backing_conditions or selection_purpose is not None
                    or (lane, protocol_fee_mojos) not in (('registration', 0), ('identity', 1))
                    or (lane == 'registration' and getattr(self.faucet, 'public_funding', None) is None)
                    or (lane == 'identity' and not getattr(getattr(self.faucet, 'authority', None),
                                                           'pool_commitment', None))):
                raise ProtocolSubmissionError('Ineligible use of customer priority')
        fee = preliminary_fee
        for _ in range(3):
            sponsor_fee = fee - protocol_fee_mojos
            if sponsor_fee + backing_mojos > int(fee_coin.amount):
                fee_coin = await self._select_fee_coin(
                    sponsor_fee + backing_mojos,
                    excluded_coin_ids={bytes(c.name()) for c in protocol_bundle.removals()},
                    selection_purpose=selection_purpose,
                )
            aggregate = SpendBundle.aggregate(
                [
                    protocol_bundle,
                    self._fee_bundle(
                        fee_coin,
                        sponsor_fee,
                        selection_purpose=selection_purpose,
                        backing_mojos=backing_mojos,
                        backing_conditions=backing_conditions,
                    ),
                ]
            )
            if self.policy.customer_priority is None:
                estimated = await self._estimate_fee(aggregate)
            else:
                # Only apply urgency while preparing a fresh funded bundle.
                estimated = await self._estimate_fee(
                    aggregate, fresh_capacity=int(fee_coin.amount) + protocol_fee_mojos)
            next_fee = max(fee, estimated)
            if next_fee == fee:
                net_fee = sum(int(c.amount) for c in aggregate.removals()) - sum(
                    int(c.amount) for c in aggregate.additions())
                if net_fee != fee:
                    raise ProtocolSubmissionError("funded bundle does not preserve the reserved fee")
                return aggregate, fee, fee_coin
            fee = next_fee
        raise ProtocolSubmissionError("medium fee estimate did not converge")

    def _fee_bundle(
        self,
        coin,
        fee: int,
        *,
        selection_purpose: str | None,
        backing_mojos: int = 0,
        backing_conditions: tuple[Program, ...] = (),
    ) -> SpendBundle:
        conditions = [Program.to([RESERVE_FEE, fee]), *backing_conditions]
        change = int(coin.amount) - fee - backing_mojos
        if change:
            conditions.insert(
                0,
                Program.to(
                    [CREATE_COIN, self.faucet.address_puzzle_hash, change]
                ),
            )
        condition_program = Program.to(conditions)
        delegated = Program.to((1, condition_program))
        solution = Program.to([0, delegated, Program.to(0)])
        spend = make_spend(coin, self.faucet.key.puzzle, solution)
        signature = G2Element.from_bytes(
            self.faucet.sign_delegated_spend(
                coin,
                condition_program,
                purpose=selection_purpose,
            )
        )
        return SpendBundle([spend], signature)


__all__ = [
    "PreparedProtocolBundle",
    "ProtocolBundleSubmitter",
    "ProtocolFeePolicy",
    "ProtocolSubmissionError",
]
