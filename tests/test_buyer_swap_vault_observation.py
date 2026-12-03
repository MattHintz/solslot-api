from copy import deepcopy

import pytest

from solslot_api.generation_deed_swap_wallet import same_swap_owner_observation


@pytest.fixture
def observed():
    return {
        "checkedAt": 50,
        "network": "testnet11",
        "generationId": "generation",
        "registrationId": "registration",
        "owner": "owner",
        "ownerPublicKey": "owner-key",
        "authType": "chia_bls",
        "profileHash": "profile",
        "p2VaultPuzzleHash": "puzzle",
        "vaultSessionFingerprint": "session",
        "authorizedDeedCoin": "deed",
        "exchangeEnds": 100,
        "sponsorGrantHash": None,
        "vault": {"vaultLauncherId": "launcher", "currentCoinId": "coin", "identityVerified": True},
    }


@pytest.mark.parametrize("latest,accepted", [(50, True), (51, True), (49, False),
                                              (None, False), (True, False), (50.0, False), ("51", False)])
def test_only_a_valid_nondecreasing_check_time_is_accepted(observed, latest, accepted):
    assert same_swap_owner_observation(observed, {**observed, "checkedAt": latest}) is accepted


@pytest.mark.parametrize("field", [
    "network", "generationId", "registrationId", "owner", "ownerPublicKey", "authType",
    "profileHash", "p2VaultPuzzleHash", "vaultSessionFingerprint", "authorizedDeedCoin",
    "exchangeEnds", "sponsorGrantHash", "previouslyUnknownField",
])
def test_later_check_never_accepts_changed_binding(observed, field):
    assert not same_swap_owner_observation(observed, {**observed, "checkedAt": 51, field: "changed"})


@pytest.mark.parametrize("field", ["vaultLauncherId", "currentCoinId", "identityVerified"])
def test_newer_observation_must_have_the_same_verified_vault(observed, field):
    updated = deepcopy(observed)
    updated["checkedAt"] = 51
    updated["vault"][field] = False if field == "identityVerified" else "different"
    assert not same_swap_owner_observation(observed, updated)


def test_missing_or_one_sided_metadata_cannot_mask_a_change(observed):
    old_format = dict(observed)
    del old_format["checkedAt"]
    assert same_swap_owner_observation(old_format, dict(old_format))
    assert not same_swap_owner_observation(old_format, observed)
    assert not same_swap_owner_observation(observed, old_format)
    incomplete = {**observed, "checkedAt": 51}
    del incomplete["ownerPublicKey"]
    assert not same_swap_owner_observation(observed, incomplete)
