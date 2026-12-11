"""One externally sponsored opening on the dedicated, release-pinned Mainnet desk."""
from hashlib import sha256
import json
from pathlib import Path

from chia.types.coin_spend import make_spend
from chia.util.bech32m import decode_puzzle_hash
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import puzzle_for_synthetic_public_key, solution_for_conditions
from chia_rs import SpendBundle
from chia_rs.sized_bytes import bytes32

from .config import get_settings

ORDINARY_LIMIT = 1_000_000_000
MAX_REVIEW_INTEGER = (1 << 53) - 1
GRANT_HASH = "187ab6914a6528ea73de748c8f802cdf897ddf07f6e3b37fa8e2f8fa64cfc2f3"
PUBLICATION_DIGEST = "0xfa6cd499bcd10c0de6f2de5f4cfbc5fd64eff06372b97bac2fb6120c8bc7915e"


def commitment(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def selected_grant():
    settings = get_settings()
    if (settings.network != "mainnet" or not settings.mainnet_valuation_holder_reviews_enabled
            or settings.generation_valuation_request_digest != PUBLICATION_DIGEST):
        raise ValueError("The sponsored opening is not selected on this desk")
    file = Path(settings.generation_preparation_path).with_name("valuation-review.json")
    try:
        document = json.loads(file.read_bytes())
        grant = document["sponsorship"]
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("The release has no sponsored opening grant") from exc
    if (commitment(grant) != GRANT_HASH or "0x" + commitment(document["request"]) != PUBLICATION_DIGEST
            or grant["generation"] != settings.deployment_generation_id
            or not ORDINARY_LIMIT < grant["feeMojos"] <= MAX_REVIEW_INTEGER):
        raise ValueError("The selected sponsorship differs from the reviewed release")
    return grant


def require_publication(request):
    grant = selected_grant()
    if (request.digest != PUBLICATION_DIGEST or request.request_key != "sunnymeade-open-fee:" + GRANT_HASH
            or request.fee_cap_mojos != grant["feeMojos"]):
        raise ValueError("The external sponsor approved a different publication")


def require_ballot(request):
    grant = selected_grant()
    if (request.kind != "OPEN_PROPOSAL" or request.proposal_id != grant["proposalId"]
            or request.generation_id != grant["generation"] or request.fee_cap_mojos != grant["feeMojos"]
            or request.expected_inputs.governance != grant["governanceCoin"]
            or [item.coin_id for item in request.selected] != [grant["holderCoin"]]):
        raise ValueError("The external sponsor approved a different holder opening")


def check_signing_window(request, now):
    if request["feeCapMojos"] > ORDINARY_LIMIT and now >= selected_grant()["expiresAt"]:
        raise ValueError("The external opening sponsorship expired")


def fee_spend(grant, source, synthetic_key):
    if commitment(grant) != GRANT_HASH:
        raise ValueError("Unexpected sponsor grant")
    owner = puzzle_for_synthetic_public_key(synthetic_key)
    change = decode_puzzle_hash(grant["changeAddress"])
    if (source.name() != bytes32.from_hexstr(grant["sourceCoin"]) or source.puzzle_hash != owner.get_tree_hash()
            or owner.get_tree_hash() != change or source.amount != grant["sourceAmountMojos"]
            or source.amount - grant["feeMojos"] != grant["changeMojos"]):
        raise ValueError("Incorrect sponsor coin, custody, fee or change")
    holder = bytes32.from_hexstr(grant["holderCoin"])
    transition = bytes32.from_hexstr(grant["holderTransition"])
    conditions = [[51, change, grant["changeMojos"]], [52, grant["feeMojos"]],
                  [61, sha256(holder + transition).digest()], [64, bytes32.from_hexstr(grant["governanceCoin"])],
                  [85, grant["expiresAt"]]]
    return make_spend(source, owner, solution_for_conditions(conditions))


def add_wallet_authorization(bundle, grant, wallet, *, source, public_key):
    """Accept one exact standard spend. Full native signature validation follows aggregation."""
    expected = fee_spend(grant, source, public_key)
    if list(wallet.coin_spends) != [expected] or source in bundle.removals():
        raise ValueError("Sage returned a different fee spend or duplicated an opening input")
    if sum(c.amount for c in bundle.removals()) != sum(c.amount for c in bundle.additions()):
        raise ValueError("The original protocol operation already uses a fee")
    removed = {c.name() for c in bundle.removals()}
    if not {bytes32.from_hexstr(grant[k]) for k in ("holderCoin", "governanceCoin")} <= removed:
        raise ValueError("The required governance and holder spends are absent")
    return SpendBundle.aggregate([bundle,wallet])
