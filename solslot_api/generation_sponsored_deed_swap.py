"""Company-funded deposit for a single enrolled EVM owner and exact generation deed."""
from dataclasses import replace
from time import time

from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia_rs import SpendBundle
from chia_rs.sized_bytes import bytes32
from pydantic import Field, StrictInt

from .generation_coin_evidence import read_confirmed_coin
from .generation_deed_swap_execution import retain_signed_deposit
from .generation_deed_swap_reader import read_native_deposit
from .generation_deed_swap_wallet import BuyerSelection, WalletReturn, _build, _response, _returned_bundle
from .generation_execution import Hash, Model
from .sols_swap_funding import digest, hx, require_live_fee, reserve_funding, validate_private_hold


class SponsorReviewRequest(Model):
    expires: StrictInt = Field(alias="expiresAt", gt=0, lt=2**63)


class SponsorReturn(Model):
    review_hash: Hash = Field(alias="reviewHash")
    signature: str = Field(alias="vaultOwnerAuthorization", pattern=r"^0x[0-9a-fA-F]{130}$")


class ExactCompanyInput:
    """Adapt the existing funding journal to the one input authorized by the company."""

    cost_upper_bound = 2_000_000_000

    def __init__(self, service, grant):
        self.service = service
        self.provider = service.provider
        self.faucet = service.faucet
        self.funding_guard = service.funding_guard
        self.grant = grant
        if self.faucet.address_hex != grant.puzzle or not service.policy.enabled:
            raise ValueError("The company signer is unavailable for this puzzle")
        self.policy = replace(service.policy,
                              maximum_mojos=min(grant.maximum_fee, service.policy.maximum_mojos),
                              maximum_backing_mojos=min(grant.maximum_backing, service.policy.maximum_backing_mojos))

    async def sign_saved_funding(self, operation, coin, conditions):
        # The production adapter owns public puzzle bytes and a saved-ID
        # transport. Only the private company process receives its signing key.
        return await self.service.sign_saved_fee("SWAP", operation, coin, conditions)


    async def _select_fee_coin(self, required, *, excluded_coin_ids, selection_purpose):
        identity = bytes32.from_hexstr(self.grant.coin)
        if (selection_purpose is not None or bytes(identity) in excluded_coin_ids
                or required > self.grant.coin_amount or self.grant.coin_amount > self.policy.maximum_funding_coin_mojos):
            raise ValueError("The reviewed company coin cannot fund this exchange")
        row = await self.provider.get_coin_record_by_name_primary(self.grant.coin)
        coin = read_confirmed_coin(row, identity).coin
        if coin.amount != self.grant.coin_amount or hx(coin.puzzle_hash) != self.grant.puzzle:
            raise ValueError("Company input differs from its authorization")
        await require_live_fee(self, coin)
        return coin


def owner_binding(snapshot, permit):
    grant = permit.sponsor
    if (grant is None or snapshot["authType"] != "evm" or snapshot["owner"].lower() != grant.owner
            or snapshot["network"] != "testnet11" or snapshot["generationId"] != permit.generation
            or snapshot["vault"]["identityVerified"] is not True
            or snapshot["vault"]["vaultLauncherId"] != permit.vault):
        raise ValueError("The company grant is for a different verified Testnet owner")
    return dict(network="testnet11", generationId=permit.generation, vaultLauncherId=permit.vault,
                vaultCoinId=snapshot["vault"]["currentCoinId"], owner=grant.owner, authType="evm",
                vaultSessionFingerprint=snapshot["vaultSessionFingerprint"],
                deedLauncherId=permit.deed, deedCoinId=permit.custody_coin,
                sponsorGrantHash=digest(grant.public()), exchangeEnds=permit.ends)


async def sponsor_policy(service, runtime, snapshot, permit, candidate):
    owner_binding(snapshot, permit)
    if service is None or not permit.allow_wallet or not permit.is_open(time()):
        raise ValueError("No active sponsor grant")
    permit.check_candidate(candidate)
    source = ExactCompanyInput(service, permit.sponsor)
    if source.provider is not runtime.provider or candidate.required_backing_mojos > source.policy.maximum_backing_mojos:
        raise ValueError("The current swap exceeds the sponsor scope")
    await source._select_fee_coin(candidate.required_backing_mojos + source.policy.minimum_mojos,
                                  excluded_coin_ids={bytes(s.coin.name()) for s in candidate.coin_spends},
                                  selection_purpose=None)
    return permit.sponsor.public()


async def sponsored_wallet_review(*, store, runtime, service, authorize, permit, operation, request=None, returned=None):
    snapshot = authorize()
    binding = owner_binding(snapshot, permit)
    session = binding["vaultSessionFingerprint"]
    if request is not None and store.execution(operation) is not None:
        request = None
    if request is None:
        identity, saved = store.buyer_wallet_review(operation, session)
        if (saved["fundingMode"] != "SOL_SLOT_SPONSORED" or saved["deedLauncherId"] != permit.deed
                or saved["deedCoinId"] != permit.custody_coin
                or saved["generationId"] != permit.generation or saved["vaultLauncherId"] != permit.vault
                or saved["owner"].lower() != permit.sponsor.owner):
            raise ValueError("The saved review is for another exchange")
        retained = store.execution(operation)
        if returned is None:
            return _response(saved, identity, retained)
        if returned.review_hash != identity:
            raise ValueError("The wallet returned another review")
        if retained is not None:
            old = SpendBundle.from_json_dict(retained["spendBundle"])
            reply = WalletReturn(reviewHash=identity, aggregatedSignature=hx(old.aggregated_signature),
                                 vaultOwnerAuthorization=returned.signature)
            if (retained.get("sponsorFunding", {}).get("reviewHash") != identity
                    or bytes(_returned_bundle(saved, reply)) != bytes(old)):
                raise ValueError("The returned signature differs from the recorded operation")
            return _response(saved, identity, retained)
        expires = saved["expiresAt"]
    else:
        expires = request.expires
    if service is None or not permit.allow_wallet or not permit.is_open(time()) or not time() < expires <= permit.ends:
        raise ValueError("The company grant or quote has expired")
    receipt, candidate = await read_native_deposit(runtime, snapshot, bytes32.from_hexstr(permit.deed), quote_expires_at=expires)
    if hx(receipt.operation_hash) != operation or receipt.quote_expires_at != expires:
        raise ValueError("The sponsor quote changed")
    await sponsor_policy(service, runtime, snapshot, permit, candidate)
    exact = ExactCompanyInput(service, permit.sponsor)
    pool = candidate.coin_spends[candidate.spend_roles.index("pool")]
    additions, _ = compute_additions_with_cost(pool, max_cost=11_000_000_000)
    pool_next, = (coin for coin in additions if coin.parent_coin_info == receipt.pool_coin_id and coin.amount == 1)
    store.record_prepared(operation_hash=operation, direction="DEED_TO_SOLS", vault_launcher_id=permit.vault,
                          deed_launcher_id=permit.deed, quote_expires_at=expires, pool_input_coin_id=hx(receipt.pool_coin_id),
                          expected_pool_output_coin_id=hx(pool_next.name()), destination_puzzle_hash=hx(receipt.counterparty_puzzle_hash))
    def current_binding():
        if not permit.is_open(time()):
            raise ValueError("Company grant expired")
        return owner_binding(authorize(), permit)
    public = await reserve_funding(exact, store, candidate, binding, operation, expires, current_binding)
    grant = permit.sponsor
    selection = BuyerSelection(feeCoinId=grant.coin, feePublicKey=hx(service.signing_public_key), publicKeyKind="synthetic",
                               feeMojos=public["feeMojos"], feeCapMojos=str(exact.policy.maximum_mojos), expiresAt=expires)
    payload, rebuilt, checked, verification = await _build(runtime, snapshot, permit.deed, operation, selection)
    if (candidate.candidate_hash != checked.candidate_hash or current_binding() != binding or
            payload["feeSpend"] != public["fundingCoinSpend"] or int(payload["backingMojos"]) > grant.maximum_backing):
        raise ValueError("The native exchange and sponsor reservation differ")
    payload.update(fundingMode="SOL_SLOT_SPONSORED", reservationHash=public["reservationHash"],
                   deedCoinId=permit.custody_coin, sponsorPolicy=grant.public())
    if request is not None:
        identity = store.save_buyer_wallet_review(operation, session, payload)
        return _response(payload, identity, store.execution(operation))
    if digest(payload) != identity or saved != payload:
        raise ValueError("The company review changed before signature return")
    private = validate_private_hold(store.funding(operation))
    reply = WalletReturn(reviewHash=identity, aggregatedSignature=hx(private.aggregated_signature),
                         vaultOwnerAuthorization=returned.signature)
    bundle = _returned_bundle(saved, reply)
    from .protocol_admission import admission_conditions
    if admission_conditions(bundle,verification["height"],"testnet11").cost > exact.cost_upper_bound:
        raise ValueError("The signed exchange exceeds the estimated cost ceiling")
    if current_binding() != binding or time() >= expires:
        raise ValueError("The owner or authorization changed")
    retain_signed_deposit(store, snapshot, rebuilt, checked, bundle, **verification, expected_operation=operation,
                          wallet_review_hash=identity, sponsor_reservation_hash=public["reservationHash"])
    return _response(saved, identity, store.execution(operation))
