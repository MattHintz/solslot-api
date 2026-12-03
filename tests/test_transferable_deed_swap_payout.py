"""Explicit new payout choice; preserve the historical HTTP and review contracts."""
from dataclasses import replace
from types import SimpleNamespace as NS

import pytest
from pydantic import ValidationError

from solslot_api.generation_customer_portfolio_routes import DepositFeeKeys, _transferable_payout_available
from solslot_api.generation_deed_swap_scope import CompanySwapGrant
from solslot_api.generation_deed_swap_wallet import BuyerSelection
from solslot_puzzles.generation_pool import GenerationPool
from tests.test_generation_deed_swap_scope import client, digest, permit, prefix

MODE = 'transferable_v1'
KEY = '0x' + '88' * 48
SELECT = {'feeCoinId': digest('77'), 'feePublicKey': KEY, 'publicKeyKind': 'synthetic',
          'feeMojos': '2', 'feeCapMojos': '2', 'expiresAt': 198}
FEES = {'operationHash': digest('55'), 'publicKeyKind': 'synthetic', 'publicKeys': [KEY], 'expiresAt': 198}


@pytest.mark.parametrize('model,original', [(BuyerSelection, SELECT), (DepositFeeKeys, FEES)])
def test_default_wire_is_identical_and_explicit_mode_does_not_disappear(model, original):
    legacy = model.model_validate(original)
    assert legacy.model_dump(by_alias=True, exclude_none=True) == original
    selected = {**original, 'payoutMode': MODE}
    assert model.model_validate(selected).model_dump(by_alias=True, exclude_none=True) == selected
    for bad in ('vault', 'TRANSFERABLE', '', None, 0):
        with pytest.raises(ValidationError):
            model.model_validate({**original, 'payoutMode': bad})
    for name in ('payoutInnerPuzzleHash', 'payoutAssetId'):
        with pytest.raises(ValidationError):
            model.model_validate({**selected, name: digest('99')})


def test_new_query_requires_explicit_scope_before_time_and_only_on_preview():
    grants = replace(permit, allow_transferable_payout=True, allow_wallet=True)
    assert client(permit, 115).get(prefix+'preview').status_code == 200
    assert client(permit, 115).get(prefix+'preview?payoutMode='+MODE).status_code == 404
    http = client(grants, 115)
    assert http.get(prefix+'preview?payoutMode='+MODE).json() == {'route': 'native'}
    assert http.get(prefix+'preview?expiresAt=150&payoutMode='+MODE).status_code == 200
    for suffix in ('preview?payoutMode=x', 'preview?payoutMode='+MODE+'&payoutMode='+MODE,
                   'preview?payoutMode='+MODE+'&expiresAt=150', 'preview?expiresAt=0&payoutMode='+MODE,
                   'preview?payoutMode='+MODE+'&destination='+digest('99'),
                   'fee-coins?payoutMode='+MODE, 'operations/'+digest('55')+'?payoutMode='+MODE):
        assert http.get(prefix+suffix).status_code == 404
    assert client(grants, 200).get(prefix+'preview?payoutMode='+MODE).status_code == 404
    with pytest.raises(ValueError):
        replace(grants, sponsor=CompanySwapGrant('0x'+'01'*20,digest('02'),digest('03'),1,0,10))


class PoolForCapability(GenerationPool):
    def config(self):
        return NS(pool_puzzle_version=self.version)


@pytest.mark.parametrize('version,shown', [(6,False), (7,True), (8,False), (9,False)])
def test_customer_capability_names_only_supported_browser_proof(version,shown):
    pool = object.__new__(PoolForCapability)
    object.__setattr__(pool,'version',version)
    runtime = NS(index=NS(evidence=NS(economic_components={'pool':NS(state=pool)})))
    grant = replace(permit, allow_transferable_payout=True)
    assert _transferable_payout_available(runtime,{'authType':'chia_bls'},grant) is shown
    assert not _transferable_payout_available(runtime,{'authType':'evm'},grant)
    assert not _transferable_payout_available(runtime,{'authType':'chia_bls'},permit)
    assert not _transferable_payout_available(NS(),{'authType':'chia_bls'},grant)
