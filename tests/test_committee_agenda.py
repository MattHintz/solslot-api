"""Simulated escrow. These are generated test values, never a recipient address."""
from copy import deepcopy
from types import SimpleNamespace as Obj
import pytest
from chia.types.blockchain_format.program import Program
from solslot_api import committee_agenda as agenda
from solslot_api.generation_chain_evidence import public_bill
from solslot_api.generation_consents import ConsentRequest

def key(n):
    return '0x'+bytes([n]*32).hex()

def terms():
    program = Program.to([b'GRANT', agenda.identifier(key(1)),
        [[4, agenda.identifier(key(2)), [], 10000], [3, agenda.identifier(agenda.RESERVE), [], 960000]]])
    return program, public_bill(program)

def test_unreviewed_grant():
    _, bill = terms()
    assert not agenda.reviewed(bill)

@pytest.fixture
def example(monkeypatch):
    program, bill = terms()
    monkeypatch.setattr(agenda, 'GRANT', bill['billHash'])
    proposal = Program.to([b'HOLDER_PROPOSAL_V2', agenda.identifier(agenda.GENERATION),
        6, program, [agenda.identifier(key(3)), 30000, 1000000], 259200])
    row = dict(proposal=bill, proposalId='0x'+proposal.get_tree_hash().hex(), proposalNonce=6,
        votingSeconds=259200, eligibleSupply=30000, requiredVotes=15000, snapshotRoot=key(3))
    return row

def test_escrow_and_change(example):
    bill = example['proposal']
    assert agenda.reviewed(bill)
    assert agenda.scoped(example, agenda.GENERATION)
    for k, v in dict(proposalNonce=7, votingSeconds=60, eligibleSupply=40000, requiredVotes=10000,
                      snapshotRoot=key(6), proposalId=key(5)).items():
        assert not agenda.scoped({**example,k:v}, agenda.GENERATION)
    assert not agenda.scoped(example,key(1))
    for idx in (0,1):
        for k,v in dict(kind=1,ownerPuzzleHash=key(9),amount=9999,lockId=key(5),memo='x').items():
            other = deepcopy(bill)
            other['grant']['outputs'][idx][k]=v
            assert not agenda.reviewed(other)
    altered = deepcopy(bill)
    altered['grant']['reserveCoinId']=key(7)
    assert not agenda.reviewed(altered)

def test_publication_matches_terms(example):
    p = example['proposal']
    raw = dict(generationId=agenda.GENERATION, requestKey='example', kind='PUBLICATION_APPROVAL',
        coadministratorSlot=1, expectedInputs=dict(registry=key(4), governance=key(5), holdings=key(6)),
        feeCapMojos=0, proposalKind='GRANT', votingSeconds=259200, grant=p['grant'])
    body=ConsentRequest.model_validate(raw)
    row = dict(example, network='mainnet', generationId=agenda.GENERATION, request=body.document(),
        requestDigest=body.digest, billHash=p['billHash'], holdingsRoot=key(3), governanceNonce=6)
    assert agenda.selected(body,row)
    assert not agenda.selected(body,dict(row,governanceNonce=7))
    for k,v in dict(coadministratorSlot=2,feeCapMojos=1,generationId=key(1),votingSeconds=345600).items():
        with pytest.raises(ValueError):
            ConsentRequest.model_validate({**raw,k:v})

def test_changed_reserve_or_existing_destination(example):
    reserve = Obj(kind=3,owner_hash=agenda.identifier(agenda.RESERVE),amount=970000,lock_id=None)
    tree = Obj(holdings={agenda.identifier(key(1)):reserve})
    chain = Obj(network='mainnet',holdings=Obj(state=(tree, None)),
        governance=Obj(state=Obj(sgt=Obj(generation=agenda.identifier(agenda.GENERATION)))))
    assert agenda.current(chain,example['proposal'])
    reserve.amount=969999
    assert not agenda.current(chain,example['proposal'])
    reserve.amount=970000
    tree.holdings[agenda.identifier(key(8))]=Obj(owner_hash=agenda.identifier(key(2)))
    assert not agenda.current(chain,example['proposal'])
