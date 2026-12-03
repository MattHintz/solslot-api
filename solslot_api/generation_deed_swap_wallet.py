"""Reconstruct a current buyer review and compare a wallet reply with its persisted owner selection."""
from time import time
from types import SimpleNamespace
from typing import Literal

from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import CoinSpend, G1Element, G2Element, SpendBundle, get_conditions_from_spendbundle
from chia_rs.sized_bytes import bytes32
from pydantic import field_validator, Field, StrictInt, model_validator
from solslot_puzzles.generation_transactions import MAX_NATIVE_COST
from solslot_puzzles.vault_driver import compact_signature_from_evm
from solslot_puzzles.vault_v2_driver import eip712_typed_data_for_sols_swap

from .evm_auth import recover_evm_signer
from .generation_deed_swap_review import inner_solution

from .generation_coin_evidence import read_confirmed_coin
from .generation_deed_swap import prepare_buyer_fee_spend
from .generation_deed_swap_execution import retain_signed_deposit
from .generation_deed_swap_reader import read_native_deposit
from .generation_execution import Hash, Model
from .protocol_admission import primary_admission_state
from .protocol_submission import ProtocolSubmissionError
from .sols_swap_execution import hx
from .sols_swap_funding import digest, public_spend
from .sols_swaps import _unsigned_protocol_evidence_json


class BuyerReviewExpiredUnsigned(ValueError):
    """Only the authenticated holder may obtain this terminal disposition."""


class BuyerWalletReturnError(ValueError):
    """A signed return failed a specific check, before submission to Chia."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class BuyerDepositFeeTooLow(ValueError):
    def __init__(self, minimum):
        whole, remainder = divmod(minimum, 10**12)
        amount = f"{whole}.{remainder:012d}".rstrip("0").rstrip(".")
        super().__init__(f"The network now requires at least {amount} TXCH. Review the fee again.")


class BuyerSelection(Model):
    payout_mode: Literal["transferable_v1"] | None = Field(default=None, alias="payoutMode")
    fee_coin_id: Hash = Field(alias="feeCoinId")
    fee_public_key: str = Field(alias="feePublicKey", pattern=r"^0x[0-9a-f]{96}$")
    key_kind: Literal["raw", "synthetic"] = Field(alias="publicKeyKind")
    fee: str = Field(alias="feeMojos", pattern=r"^[1-9][0-9]{0,19}$")
    cap: str = Field(alias="feeCapMojos", pattern=r"^[1-9][0-9]{0,19}$")
    expires: StrictInt = Field(alias="expiresAt", gt=0, lt=2**63)

    @field_validator("payout_mode", mode="before")
    @classmethod
    def explicit_payout_mode(cls, value):
        if value is None:
            raise ValueError("Omit payoutMode for the original custody, or select transferable_v1")
        return value


class WalletReturn(Model):
    review_hash: Hash = Field(alias="reviewHash")
    signed: str | None = Field(default=None, alias="spendBundleHex", min_length=4,
                               max_length=4_000_002, pattern=r"^0x[0-9a-f]+$")
    aggregate: str | None = Field(default=None, alias="aggregatedSignature", pattern=r"^0x[0-9a-f]{192}$")
    evm: str | None = Field(default=None, alias="vaultOwnerAuthorization", pattern=r"^0x[0-9a-fA-F]{130}$")

    @model_validator(mode="after")
    def single_return_form(self):
        if (self.signed is None) == (self.aggregate is None) or (self.signed is not None and self.evm is not None):
            raise ValueError("Return either a complete bundle or the wallet signatures")
        return self


def _evm_typed_data(receipt, vault):
    auth = list(inner_solution(vault)[4].as_iter())
    transfer, context = list(auth[3].as_iter()), list(auth[4].as_iter())
    return eip712_typed_data_for_sols_swap(
        receipt.operation_hash, vault.coin.name(), pool_coin_id=bytes32(context[0].as_atom()),
        pool_inner_puzzle_hash=bytes32(context[1].as_atom()), quote_expires_at=receipt.quote_expires_at,
        deed_launcher_id=bytes32(transfer[0].as_atom()), p2_vault_coin_id=bytes32(transfer[1].as_atom()),
        smart_deed_inner_puzzle_hash=bytes32(transfer[2].as_atom()),
    )


def _returned_bundle(saved, returned):
    if returned.signed is not None:
        raw = bytes.fromhex(returned.signed[2:])
        signed = SpendBundle.from_bytes(raw)
        if bytes(signed) != raw or len(signed.coin_spends) != 9:
            raise ValueError("Expected the exact nine-input wallet bundle")
        return signed

    if (saved["authType"] == "evm") != (returned.evm is not None):
        raise ValueError("The returned signature type differs from the reviewed vault")
    compact = None
    if returned.evm is not None:
        recovered = recover_evm_signer(saved["vaultTypedData"], returned.evm)
        if recovered.address.lower() != saved["owner"].lower():
            raise ValueError("Wallet authorization was signed by a different vault owner")
        compact = compact_signature_from_evm(returned.evm)
    spends = []
    for part in [*saved["evidence"]["coinSpends"], saved["feeSpend"]]:
        coin = part["coin"]
        spend = CoinSpend.from_json_dict({
            "coin": {"parent_coin_info": coin["parentCoinInfo"], "puzzle_hash": coin["puzzleHash"],
                     "amount": int(coin["amount"])},
            "puzzle_reveal": part["puzzleReveal"], "solution": part["solution"],
        })
        if compact is not None and part.get("role") == "vault":
            outer = list(Program.from_bytes(bytes(spend.solution)).as_iter())
            inner = inner_solution(spend)
            auth = list(inner[4].as_iter())
            if auth[2].atom != b"":
                raise ValueError("The reviewed wallet signature slot is occupied")
            auth[2] = Program.to(compact)
            inner[4] = Program.to(auth)
            outer[2] = Program.to(inner)
            spend = make_spend(spend.coin, Program.from_bytes(bytes(spend.puzzle_reveal)), Program.to(outer))
        spends.append(spend)
    return SpendBundle(spends, G2Element.from_bytes(bytes.fromhex(returned.aggregate[2:])))


def _binding(snapshot):
    return dict(network=snapshot["network"], generationId=snapshot["generationId"],
                vaultLauncherId=snapshot["vault"]["vaultLauncherId"], vaultCoinId=snapshot["vault"]["currentCoinId"],
                owner=snapshot["owner"], authType=snapshot["authType"])


def same_swap_owner_observation(previous, current):
    """Each snapshot is independently authenticated. Only its check time may advance."""
    if "checkedAt" not in previous and "checkedAt" not in current:
        return previous == current
    before = previous.get("checkedAt")
    after = current.get("checkedAt")
    return (type(before) is int and type(after) is int and after >= before
            and current == {**previous, "checkedAt": after})


def _assert_scope(review, snapshot, deed):
    if (review["deedLauncherId"] != deed or review["network"] != "testnet11" or
        any(review[k] != v for k, v in _binding(snapshot).items() if k != "vaultCoinId")):
        raise ValueError("This review requires its original owner, vault, generation and deed")


async def _build(runtime, snapshot, deed, operation, selection):
    if not 0 < int(selection.fee) <= int(selection.cap) < 2**64 or time() >= selection.expires:
        raise ValueError("Expired exchange quote or inconsistent buyer fee")
    provider = runtime.provider
    if provider.config.network != "testnet11" or not provider.config.primary_required or provider.primary is None:
        raise ValueError("Buyer wallet reviews require the Testnet primary")
    net = await provider.get_network_info_primary()
    if net.get("success") is not True or net.get("network_name") != "testnet11":
        raise ValueError("Wrong network")
    # The primary's transaction-block clock and height are needed for signature and time checks.
    quote = await provider.get_fee_estimate(cost=int(MAX_NATIVE_COST), target_times=[300], require_primary=True)
    height, _, _, peak_time = primary_admission_state(quote)
    if peak_time >= selection.expires:
        raise ValueError("The primary has reached the exchange deadline")
    mode = selection.payout_mode
    if mode is not None and (snapshot.get('allowTransferablePayout') is not True or snapshot['authType']!='chia_bls'):
        raise ValueError('This vault does not support the selected payout')
    receipt, candidate = await read_native_deposit(runtime, snapshot, bytes32.from_hexstr(deed),
        quote_expires_at=selection.expires, **({'payout_mode':mode} if mode is not None else {}))
    held = candidate.coin_spends[candidate.spend_roles.index("held_deed")].coin
    if (hx(held.name()) != snapshot["authorizedDeedCoin"] or selection.expires > snapshot["exchangeEnds"]
            or hx(receipt.operation_hash) != operation or selection.expires != receipt.quote_expires_at):
        raise ValueError("The current swap differs from the preview")
    identity = bytes32.from_hexstr(selection.fee_coin_id)
    record = read_confirmed_coin(await provider.get_coin_record_by_name_primary(selection.fee_coin_id), identity)
    if (record.spent_height or record.confirmed_height > height
            or await provider.primary.get_mempool_items_by_coin_name(selection.fee_coin_id)):
        raise ValueError("The selected buyer coin is unavailable")
    key = G1Element.from_bytes(bytes.fromhex(selection.fee_public_key[2:]))
    funding = prepare_buyer_fee_spend(receipt, candidate, payer_coin=record.coin, public_key=key,
                                      key_kind=selection.key_kind, fee_mojos=int(selection.fee))
    if snapshot["authType"] == "chia_bls":
        from chia.consensus.default_constants import DEFAULT_CONSTANTS
        from .faucet import AGG_SIG_ME_DATA
        from .protocol_admission import mempool_fee_floor

        unsigned = SpendBundle([*candidate.coin_spends, funding], G2Element())
        constants = DEFAULT_CONSTANTS.replace(AGG_SIG_ME_ADDITIONAL_DATA=AGG_SIG_ME_DATA["testnet11"])
        measured = get_conditions_from_spendbundle(unsigned, constants.MAX_BLOCK_COST_CLVM, constants, height)
        rate = await provider.get_fee_estimate(cost=int(measured.cost), target_times=[300], require_primary=True)
        height, used, capacity, peak_time = primary_admission_state(rate)
        estimates = rate.get("estimates")
        if (rate.get("target_times") != [300] or not isinstance(estimates, list) or len(estimates) != 1 or
                type(estimates[0]) is not int or estimates[0] < 0):
            raise ValueError("The current primary fee quote is unavailable")
        minimum = max(estimates[0], mempool_fee_floor(int(measured.cost), used, capacity))
        if int(selection.fee) < minimum:
            raise BuyerDepositFeeTooLow(minimum)
    change = int(record.coin.amount) - int(selection.fee) - candidate.required_backing_mojos
    if change < 0:
        raise ValueError("The payer coin cannot cover the fee and issuance backing")
    payload = dict(_binding(snapshot), **selection.model_dump(by_alias=True,exclude_none=True), operationHash=operation,
                   deedLauncherId=deed, feeCoinPuzzleHash=hx(record.coin.puzzle_hash),
                   feeCoinAmountMojos=str(record.coin.amount), changeMojos=str(change),
                   changePuzzleHash=hx(record.coin.puzzle_hash), backingMojos=str(candidate.required_backing_mojos),
                   payoutSolsMojos=str(receipt.deed_to_sols_quote.seller_sols_mojos),
                   evidence=_unsigned_protocol_evidence_json(candidate, "testnet11"), feeSpend=public_spend(funding))
    if mode is not None:
        payload.update(transferable_payout_fields(receipt,candidate))
    if snapshot["authType"] == "evm":
        vault = candidate.coin_spends[candidate.spend_roles.index("vault")]
        payload["vaultTypedData"] = _evm_typed_data(receipt, vault)
    registry = runtime.index.evidence.registry
    state = registry.state
    proof = SimpleNamespace(registry=state, registry_tip=registry.verified_tip(state.launcher_id, state.inner()))
    verification = dict(registry=proof, payer_coin=record.coin, public_key=key, key_kind=selection.key_kind,
                        fee_mojos=int(selection.fee), fee_cap_mojos=int(selection.cap), height=height, peak_time=peak_time)
    return payload, receipt, candidate, verification


def transferable_payout_fields(receipt,candidate):
    from solslot_puzzles.vault_token_swap_payout_v1 import MODE,payout_from_settlement
    asset,_=payout_from_settlement(receipt,candidate)
    return dict(payoutMode=MODE,payoutInnerPuzzleHash=hx(receipt.counterparty_puzzle_hash),payoutAssetId=hx(asset))


def _response(review, identity, execution):
    return dict(reviewHash=identity, stage="SEALED" if execution else "AWAITING_WALLET",
                transactionId=execution["spendBundleId"] if execution else None, review=review)


async def wallet_review(*, store, runtime, authorize, deed, operation, selection=None, returned=None):
    snapshot = authorize()
    fingerprint = snapshot["vaultSessionFingerprint"]
    if selection is not None:
        payload, _, _, _ = await _build(runtime, snapshot, deed, operation, selection)
        if not same_swap_owner_observation(snapshot, authorize()) or time() >= selection.expires:
            raise ValueError("Wallet session or quoted inputs changed during preparation")
        identity = store.save_buyer_wallet_review(operation, fingerprint, payload)
        return _response(payload, identity, store.execution(operation))
    if returned is None:
        retired = store.expired_unsealed_buyer_review(operation)
        if retired is not None:
            _assert_scope(retired, snapshot, deed)
            if not same_swap_owner_observation(snapshot, authorize()):
                raise ValueError("The current wallet changed while checking the saved swap")
            raise BuyerReviewExpiredUnsigned("The saved review expired without a retained signature")
    identity, saved = store.buyer_wallet_review(operation, fingerprint)
    _assert_scope(saved, snapshot, deed)
    execution = store.execution(operation)
    if returned is None:
        if execution is None and time() >= saved["expiresAt"]:
            raise ValueError("Wallet review expired")
        return _response(saved, identity, execution)
    if returned.review_hash != identity:
        raise ValueError("Wallet return identifies a different saved review")
    signed = _returned_bundle(saved, returned)
    if execution is not None:
        stored = SpendBundle.from_json_dict(execution["spendBundle"])
        if (execution.get("buyerFunding", {}).get("reviewHash") != identity or
                signed.aggregated_signature != stored.aggregated_signature or
                sorted(map(bytes, signed.coin_spends)) != sorted(map(bytes, stored.coin_spends))):
            raise ValueError("Wallet returned a different signed transaction")
        return _response(saved, identity, execution)
    selection = BuyerSelection.model_validate({f.alias: saved[f.alias] for f in BuyerSelection.model_fields.values() if f.alias in saved})
    payload, receipt, candidate, verification = await _build(runtime, snapshot, deed, operation, selection)
    if digest(payload) != identity:
        raise BuyerWalletReturnError("BUYER_SWAP_INPUTS_CHANGED",
            "The current swap differs from the one you signed. Check the saved review before choosing a new quote.")
    if not same_swap_owner_observation(snapshot, authorize()):
        raise BuyerWalletReturnError("BUYER_SWAP_VAULT_CHANGED",
            "Your vault or sign-in changed during verification. Reopen the saved review with the same wallet.")
    if time() >= selection.expires:
        raise BuyerWalletReturnError("BUYER_SWAP_RETURN_EXPIRED",
            "Your quote expired during verification. Check the saved review for its final status.")
    try:
        retain_signed_deposit(store, snapshot, receipt, candidate, signed, **verification,
                              expected_operation=operation, wallet_review_hash=identity)
    except ProtocolSubmissionError as exc:
        raise BuyerWalletReturnError("BUYER_SWAP_TRANSACTION_INVALID",
            "Chia validation failed for the signed swap. Open the saved review to check its status.") from exc
    return _response(saved, identity, store.execution(operation))
