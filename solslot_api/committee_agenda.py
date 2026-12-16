"""Typed reviews for the three existing wrapped assets and one escrow grant.

The approved route templates fix every field except the independently confirmed
statutes revision. A matching display or draft does not publish an action.
"""
from chia.types.blockchain_format.program import Program
from chia_rs.sized_bytes import bytes32

GENERATION = '0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63'
GRANT = '0xd71ead9c54878a1d65e56379e2999a7781c51ec44c53729934167b3d42160467'
RESERVE = '0x448f11f691ee5b1c97c3ae7ac87bcd8ab66222811de435d39bb829b826f3543f'
# Original bill commitments fix the component, key, entry, order and both roots.
TEMPLATES = (
    '0x82528e3feefdf43e7dbcbe427eca440b2e3f0db96095057a42c198fe50c644f8',
    '0xd469cc9aa77e7f5bca4959854fb56d006e032a0ab329776acbd75845a0a26aad',
    '0xd3b70f019b6cb87efd4dd69b8e690575346494db0d61c9e62a3f60aab7a2bb3b',
)


def identifier(text):
    raw = bytes32.from_hexstr(text)
    if not any(raw) or text != '0x' + raw.hex():
        raise ValueError('Noncanonical identifier')
    return raw


def grant_program(g):
    if set(g) != {'reserveCoinId', 'outputs'} or type(g['outputs']) is not list or len(g['outputs']) != 2:
        raise ValueError('Expected one escrow and reserve change')
    rows = []
    for r, kind, quantity in zip(g['outputs'], (4, 3), (10000, 960000), strict=True):
        if (set(r) != {'ownerPuzzleHash', 'amount', 'lockId', 'kind'} or r['lockId'] is not None
                or type(r['amount']) is not int or type(r['kind']) is not int
                or r['amount'] != quantity or r['kind'] != kind or (r['ownerPuzzleHash'] == RESERVE) != (kind == 3)):
            raise ValueError('Unexpected grant allocation')
        rows.append([kind, identifier(r['ownerPuzzleHash']), [], quantity])
    bill = Program.to([b'GRANT', identifier(g['reserveCoinId']), rows])
    if bill.get_tree_hash() != identifier(GRANT):
        raise ValueError('Grant differs from the reviewed reserve input or destination')
    return bill


def route_program(s):
    if set(s) != {'componentId','launcherId','revision','recordKind','key','record','previousRoot','nextRoot'}:
        raise ValueError('Unexpected statute fields')
    v, r = s['revision'], s['record']
    if (s['recordKind'] != 'ROUTE' or type(v) is not int or type(r) is not list or len(r) != 7
            or any(type(n) is not int for n in r[5:]) or not 1 <= v <= 5):
        raise ValueError('Unexpected route')
    def program(revision):
        return Program.to([b'STATUTES', identifier(s['componentId']), identifier(s['launcherId']),
            revision, b'ROUTE', identifier(s['key']), [*map(identifier, r[:5]), *r[5:]],
            identifier(s['previousRoot']), identifier(s['nextRoot'])])
    # Old receipts and the pair of valuation changes are the only reviewed sequences.
    if not any(v in (i, i + 2) and program(i).get_tree_hash() == identifier(pin)
               for i, pin in enumerate(TEMPLATES, 1)):
        raise ValueError('Unreviewed route revision, root or asset')
    return program(v)


def reviewed(bill):
    try:
        kind = bill['kind']
        field = {'STATUTES':'statutes', 'GRANT':'grant'}[kind]
        if set(bill) != {'kind','billHash',field}:
            return False
        program = (grant_program if kind == 'GRANT' else route_program)(bill[field])
        return program.get_tree_hash() == identifier(bill['billHash'])
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, OverflowError):
        return False


def targeted(bill):
    return (bill.get('kind') == 'GRANT' or
            (bill.get('kind') == 'STATUTES' and bill.get('statutes', {}).get('recordKind') == 'ROUTE'))


def current(chain, bill):
    """Only confirmed state can make a template actionable."""
    from solslot_puzzles.holdings import HoldingKind
    if not reviewed(bill) or chain.network != 'mainnet' or chain.governance.state.sgt.generation != identifier(GENERATION):
        return False
    if bill['kind'] == 'GRANT':
        tree, _ = chain.holdings.state
        g = bill['grant']
        reserve = tree.holdings.get(identifier(g['reserveCoinId']))
        return (reserve is not None and reserve.kind == HoldingKind.RESERVE and reserve.amount == 970000
                and not reserve.lock_id and reserve.owner_hash == identifier(RESERVE)
                and not any(x.owner_hash == identifier(g['outputs'][0]['ownerPuzzleHash']) for x in tree.holdings.values()))
    s = bill['statutes']
    history = chain.economic_components.get(identifier(s['componentId']))
    return (history is not None and history.state.revision == s['revision']
            and history.state.launcher_id == identifier(s['launcherId'])
            and history.state.routes_root == identifier(s['previousRoot']))


def scoped(row, generation):
    try:
        p, seconds, supply, nonce = (row['proposal'], row['votingSeconds'], row['eligibleSupply'], row['proposalNonce'])
        if (generation != GENERATION or not reviewed(p)
                or any(type(n) is not int for n in (nonce, seconds, supply, row['requiredVotes']))
                or seconds != 259200 or not 0 <= nonce < 2**53 or not 0 < supply <= 1000000
                or row['requiredVotes'] != (supply + 1)//2):
            return False
        bill = grant_program(p['grant']) if p['kind'] == 'GRANT' else route_program(p['statutes'])
        proposal = Program.to([b'HOLDER_PROPOSAL_V2', identifier(generation), nonce, bill,
                               [identifier(row['snapshotRoot']), supply, 1000000], seconds])
        return proposal.get_tree_hash() == identifier(row['proposalId'])
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return False


def requested(body):
    return (body.proposal_kind == 'GRANT' or (body.proposal_kind == 'STATUTES'
            and body.statutes is not None and body.statutes.record_kind == 'ROUTE'))


def publication(body):
    """UI installation must still pin the exact request digest and the new package."""
    from .generation_chain_evidence import public_bill
    if (body.generation_id != GENERATION or body.kind != 'PUBLICATION_APPROVAL'
            or body.coadministrator_slot != 1 or body.voting_seconds != 259200
            or body.fee_cap_mojos != 0 or not requested(body)):
        raise ValueError('Unselected committee terms')
    if body.proposal_kind == 'GRANT':
        if body.expected_inputs.components:
            raise ValueError('Unexpected grant inputs')
        return public_bill(grant_program(body.grant))
    request = body.statutes.model_dump(mode='json', by_alias=True)
    request.pop('currentRecords')
    if set(body.expected_inputs.components) != {request['componentId']}:
        raise ValueError('Missing route authority')
    return public_bill(route_program(request))


def selected(body, review):
    try:
        bill = publication(body)
        return (review.get('network') == 'mainnet' and review.get('generationId') == GENERATION
                and review.get('requestDigest') == body.digest and review['request'] == body.document()
                and review.get('billHash') == bill['billHash'] and review['proposal'] == bill
                and scoped(dict(review, snapshotRoot=review['holdingsRoot'],
                                proposalNonce=review['governanceNonce']), GENERATION))
    except (ValueError, TypeError, KeyError, AttributeError):
        return False


def checked_opening(body, chain, review, now):
    from .generation_consents import reviewed_statutes_bill
    if not selected(body, review) or not current(chain, review['proposal']):
        raise ValueError('Committee inputs changed')
    if body.proposal_kind == 'GRANT':
        return grant_program(body.grant)
    return reviewed_statutes_bill(body, chain, now=now)


async def check_reserve(body, chain, provider):
    from .generation_holding_evidence import verified_sgt_inputs
    from .generation_coin_evidence import read_confirmed_coin
    from solslot_puzzles.generation_allocations import grant_bill
    from solslot_puzzles.generation_sgt import SGTOutput
    from solslot_puzzles.holdings import HoldingKind
    expected = publication(body)
    if not current(chain, expected):
        raise ValueError('Reserve or destination changed')
    g = expected['grant']
    key = identifier(g['reserveCoinId'])
    bindings = chain.governance.state.sgt
    source, = await verified_sgt_inputs([key], bindings=bindings, tree=chain.holdings.state[0], provider=provider)
    outputs = tuple(SGTOutput(HoldingKind(o['kind']), identifier(o['ownerPuzzleHash']), o['amount'])
                    for o in g['outputs'])
    program = grant_bill(bindings, source, outputs)
    record = read_confirmed_coin(await provider.get_coin_record_by_name_primary(g['reserveCoinId']), key)
    if program != grant_program(g) or record.spent_height or record.coin != source.coin:
        raise ValueError('Grant funding changed')
    return program, (record,)
