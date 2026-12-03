"""Retain and reconcile an owner-reviewed, buyer-funded Testnet SmartDeed deposit."""
from __future__ import annotations

from time import time

from .generation_deed_swap_review import verify_signed_native_deposit
from .protocol_admission import (
    admission_conditions,
    mempool_fee_floor,
    primary_admission_state,
    require_absolute_admission,
    require_relative_admission,
)
from .protocol_submission import PreparedProtocolBundle
from .sols_swap_execution import execution_confirmation_height, hx, validate_execution


def _owner(snapshot):
    if snapshot["network"] != "testnet11" or snapshot["vault"]["identityVerified"] is not True:
        raise ValueError("A verified Testnet vault is required")
    return {
        "generationId": snapshot["generationId"],
        "vaultLauncherId": snapshot["vault"]["vaultLauncherId"],
        "owner": snapshot["owner"],
        "authType": snapshot["authType"],
    }


def retain_signed_deposit(
    store, snapshot, receipt, candidate, signed, *, registry, payer_coin, public_key,
    key_kind, fee_mojos, fee_cap_mojos, height, peak_time, expected_operation, wallet_review_hash=None,
    sponsor_reservation_hash=None,
):
    """Accept a wallet reply against a server-reconstructed, authenticated review."""
    owner = _owner(snapshot)
    operation = hx(receipt.operation_hash)
    if (
        expected_operation != operation
        or owner["generationId"] != hx(registry.registry.generation)
        or owner["vaultLauncherId"] != hx(receipt.vault_launcher_id)
        or snapshot["vault"]["currentCoinId"] != hx(receipt.vault_coin_id)
        or type(fee_cap_mojos) is not int
        or type(fee_mojos) is not int
        or not 0 < fee_mojos <= fee_cap_mojos < 2**64
    ):
        raise ValueError("The signed order differs from the owner-approved vault or fee")
    bundle = verify_signed_native_deposit(
        receipt, candidate, signed, registry=registry, payer_coin=payer_coin,
        public_key=public_key, key_kind=key_kind, fee_mojos=fee_mojos,
        height=height, peak_time=peak_time,
    )
    successors = [
        coin for coin in bundle.additions()
        if coin.parent_coin_info == receipt.pool_coin_id and coin.amount == 1
    ]
    if len(successors) != 1:
        raise ValueError("A unique signed pool successor is required")
    deed = hx(receipt.record.deed_launcher_id)
    execution = PreparedProtocolBundle(
        bundle, fee_mojos, hx(payer_coin.name()), candidate.required_backing_mojos,
    ).to_json()
    funding_field = "sponsorFunding" if sponsor_reservation_hash is not None else "buyerFunding"
    execution.update(
        network="testnet11", feeTargetSeconds=300,
    )
    execution[funding_field] = dict(
            owner, feeCapMojos=str(fee_cap_mojos), feeCoinPuzzleHash=hx(payer_coin.puzzle_hash),
            direction="DEED_TO_SOLS", deedLauncherId=deed, operationHash=operation,
            deedCoinId=hx(candidate.coin_spends[candidate.spend_roles.index("held_deed")].coin.name()),
    )
    if wallet_review_hash is not None:
        session = snapshot["vaultSessionFingerprint"]
        saved_hash, saved = store.buyer_wallet_review(operation, session)
        if (
            wallet_review_hash != saved_hash or saved["feeCoinId"] != execution["feeCoinId"]
            or saved["feeMojos"] != str(fee_mojos) or saved["feeCapMojos"] != str(fee_cap_mojos)
            or any(saved[k] != value for k, value in owner.items())
        ):
            raise ValueError("The signed operation differs from the retained owner review")
        if sponsor_reservation_hash is not None:
            if (saved.get("fundingMode") != "SOL_SLOT_SPONSORED"
                    or saved.get("reservationHash") != sponsor_reservation_hash
                    or saved.get("backingMojos") != str(candidate.required_backing_mojos)):
                raise ValueError("The signed exchange differs from the company funding reservation")
            from .sols_swap_funding import digest
            execution["fundingReservationHash"] = sponsor_reservation_hash
            execution[funding_field].update(reservationHash=sponsor_reservation_hash,
                                            sponsorGrantHash=digest(saved["sponsorPolicy"]))
        execution[funding_field].update(reviewHash=saved_hash, sessionFingerprint=session)
    store.record_prepared(
        operation_hash=operation, direction="DEED_TO_SOLS", vault_launcher_id=owner["vaultLauncherId"],
        deed_launcher_id=deed, quote_expires_at=receipt.quote_expires_at,
        pool_input_coin_id=hx(receipt.pool_coin_id), expected_pool_output_coin_id=hx(successors[0].name()),
        destination_puzzle_hash=hx(receipt.counterparty_puzzle_hash),
    )
    # Claim every input in the same SQLite transaction that seals the signed bytes and amounts.
    store.reserve_execution(operation, execution, funding_reservation_hash=sponsor_reservation_hash)
    return operation


async def _require_admission(provider, execution, bundle, expires_at):
    target = execution["feeTargetSeconds"]
    quote = await provider.get_fee_estimate(
        target_times=[target], spend_bundle=execution["spendBundle"], require_primary=True,
    )
    height, used, capacity, peak_time = primary_admission_state(quote)
    if peak_time >= expires_at:
        raise ValueError("The native quote expired")
    conditions = admission_conditions(bundle, height, "testnet11")
    require_absolute_admission(conditions, height=height, peak_time=peak_time)
    await require_relative_admission(
        conditions, bundle, provider=provider, height=height, peak_time=peak_time,
    )
    estimates = quote.get("estimates")
    if (
        quote.get("target_times") != [target] or not isinstance(estimates, list)
        or len(estimates) != 1 or type(estimates[0]) is not int or estimates[0] < 0
        or max(estimates[0], mempool_fee_floor(int(conditions.cost), used, capacity)) > int(execution["feeMojos"])
    ):
        raise ValueError("The signed fee does not satisfy current primary admission")


async def _deposit_confirmation(provider, bundle, output, observed_height, *, buyer_funded, read_only):
    height = await execution_confirmation_height(provider, bundle, output, concurrent_inputs=buyer_funded)
    if height is None and read_only and buyer_funded:
        # A moving peak or incomplete observation can be checked again without resubmission.
        # RuntimeError is mapped to a temporary status response by the owner-bound GET.
        raise RuntimeError("The primary node is still verifying this signed swap")
    if height is None or observed_height != height:
        raise ValueError("The pool successor and all nine inputs require stable confirmation")
    return height


async def recover_buyer_deposit(*, store, provider, authorize, launcher, deed, operation, send):
    """Observe before retry. Only the exact durable bytes may be sent by this owner."""
    record = store.get(operation)
    if record is None or (record.vault_launcher_id, record.deed_launcher_id, record.direction) != (
        launcher, deed, "DEED_TO_SOLS",
    ):
        raise ValueError("No saved buyer-funded operation for this vault and deed")
    if not provider.config.primary_required or provider.config.network != "testnet11":
        raise ValueError("A synced Testnet11 primary is required")
    execution = store.execution(operation)
    if execution is None:
        raise ValueError("No signed transaction is retained")
    funding_fields = [key for key in ("buyerFunding", "sponsorFunding") if isinstance(execution.get(key), dict)]
    if len(funding_fields) != 1:
        raise ValueError("The retained operation has no unique funding source")
    bound = execution[funding_fields[0]]

    def check_owner():
        snapshot = authorize()
        if funding_fields == ["sponsorFunding"]:
            if snapshot.get("authType") != "evm" or (send and snapshot.get("sponsorGrantHash") != bound.get("sponsorGrantHash")):
                raise ValueError("Company-funded exchanges require the original EVM vault and exact active sponsor grant")
        owner = _owner(snapshot)
        if "sessionFingerprint" in bound and snapshot.get("vaultSessionFingerprint") != bound["sessionFingerprint"]:
            raise ValueError("This buyer review requires its original authenticated session")
        if (snapshot["authorizedDeedCoin"] != bound.get("deedCoinId")
                or owner["vaultLauncherId"] != launcher or any(bound.get(k) != v for k, v in owner.items())):
            raise ValueError("The saved swap belongs to a different authenticated owner")

    check_owner()
    bundle = validate_execution(
        execution, pool_input_id=record.pool_input_coin_id, pool_output_id=record.expected_pool_output_coin_id,
    )
    payer = next(spend.coin for spend in bundle.coin_spends if hx(spend.coin.name()) == execution["feeCoinId"])
    if (
        len(bundle.coin_spends) != 9 or bound.get("operationHash") != operation
        or bound.get("deedLauncherId") != deed or bound.get("direction") != "DEED_TO_SOLS"
        or bound.get("feeCoinPuzzleHash") != hx(payer.puzzle_hash)
        or int(bound["feeCapMojos"]) < int(execution["feeMojos"])
    ):
        raise ValueError("Retained buyer funding differs from the review")
    txid = execution["spendBundleId"]
    response = dict(operationHash=operation, transactionId=txid, feeMojos=execution["feeMojos"])
    seen = await provider.observe_exact_protocol_bundle(execution["spendBundle"])
    check_owner()
    if seen is None:
        if not send or record.status == "CONFIRMED" or time() >= record.quote_expires_at:
            # Cached confirmations can disappear on reorganization. A status read never resends.
            return dict(response, stage="RECONCILIATION_REQUIRED")
        await _require_admission(provider, execution, bundle, record.quote_expires_at)
        check_owner()
        if time() >= record.quote_expires_at:
            raise ValueError("The signed swap expired")
        seen = await provider.push_tx_confirmed_in_primary_mempool(
            execution["spendBundle"], required_coin_id=execution["feeCoinId"],
            required_spend_bundle_id=txid, timeout_seconds=10, poll_seconds=1,
        )
    if seen["status"] == "CONFIRMED":
        await _deposit_confirmation(
            provider, bundle, record.expected_pool_output_coin_id, seen.get("confirmed_height"),
            buyer_funded=funding_fields == ["buyerFunding"], read_only=not send,
        )
        check_owner()
        store.mark_confirmed(operation)
    elif seen["status"] == "MEMPOOL":
        if record.status != "CONFIRMED":
            store.mark_submitted(
                operation, transaction_id=txid, fee_mojos=execution["feeMojos"],
                fee_target_seconds=execution["feeTargetSeconds"], submission_provider=seen["provider"],
                mempool_observed_at=str(seen["observed_at"]),
            )
    else:
        raise ValueError("The primary returned an unexpected execution status")
    return dict(response, stage=seen["status"])
