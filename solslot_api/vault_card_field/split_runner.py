"""One private card split. No wallet selection or caller-selected endpoint."""
from hashlib import sha256
import sqlite3
from pathlib import Path

from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from ..faucet import AGG_SIG_ME_DATA
from .returned_card_split import ReturnedCardTreasurySplit


class SignedSplitRunner:
    """Call the installed private Faucet through its scoped authority, then persist and verify its result."""

    def __init__(self, authority):
        if type(authority) is not ReturnedCardTreasurySplit:
            raise ValueError('Only the exact returned-card change policy is supported')
        self.authority=authority
        self.path=Path(authority.journal)
        with sqlite3.connect(self.path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS card_split_artifact (coin TEXT PRIMARY KEY, policy TEXT NOT NULL, signed BLOB NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS card_split_confirmation (coin TEXT PRIMARY KEY, height INTEGER NOT NULL, header TEXT NOT NULL)')

    def _verify(self, raw):
        b=SpendBundle.from_bytes(raw)
        a=self.authority
        if len(b.coin_spends)!=1: raise ValueError('Unexpected input count')
        spend=b.coin_spends[0]
        if spend.coin!=a.coin or sha256(bytes(spend)).hexdigest()!=a.unsigned_sha256:
            raise ValueError('Persisted spend differs from the frozen proposal')
        d=conditions_dict_for_solution(spend.puzzle_reveal,spend.solution,100_000_000)
        pairs=list(pkm_pairs_for_conditions_dict(d,spend.coin,AGG_SIG_ME_DATA['testnet11']))
        if len(pairs)!=1 or not AugSchemeMPL.verify(pairs[0][0],pairs[0][1],b.aggregated_signature):
            raise ValueError('The enrolled owner has not signed this exact spend')
        amounts=tuple(a.child_amounts)+(int(a.coin.amount)-sum(a.child_amounts)-a._exact_fee,)
        expected={Coin(a.coin.name(),a.coin.puzzle_hash,n) for n in amounts}
        if len(expected)!=7 or set(b.additions())!=expected or len(b.additions())!=7:
            raise ValueError('The signed outputs differ from the seven approved company coins')
        return b

    @property
    def source(self):return '0x'+self.authority.coin.name().hex()

    def _retained(self):
        with sqlite3.connect(self.path) as db:
            row=db.execute('SELECT policy,signed FROM card_split_artifact WHERE coin=?',(self.source,)).fetchone()
        if row is None:return None
        if row[0]!=self.authority.grant_sha256:raise ValueError('This source has a different retained approval')
        return self._verify(row[1])

    def sign_and_retain(self, request):
        a=self.authority;conditions=a.prepare(request)
        old=self._retained()
        if old:return old
        spend=make_spend(a.coin,a.key.key.puzzle,Program.to([0,Program.to((1,conditions)),0]))
        if sha256(bytes(spend)).hexdigest()!=a.unsigned_sha256:raise ValueError('Different unsigned proposal')
        sig=a.sign(request)  # authority reobserves eligibility and journals the conditions before signing
        b=self._verify(bytes(SpendBundle([spend],G2Element.from_bytes(bytes.fromhex(sig)))))
        with sqlite3.connect(self.path,isolation_level=None) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT OR IGNORE INTO card_split_artifact VALUES(?,?,?)',(self.source,a.grant_sha256,bytes(b)))
            row=db.execute('SELECT policy,signed FROM card_split_artifact WHERE coin=?',(self.source,)).fetchone()
            if row!=(a.grant_sha256,bytes(b)):raise ValueError('Conflicting existing signed artifact')
            db.commit()
        return b

    def submit_once(self, request, transport):
        """Commit an intent before dispatch. After a crash, reconcile instead of sending again."""
        a=self.authority
        b=self._retained()
        if b is None:raise ValueError('Missing verified signed split')
        a.prepare(request)
        ident='0x'+b.name().hex()
        with sqlite3.connect(self.path,isolation_level=None) as db:
            db.execute('CREATE TABLE IF NOT EXISTS card_split_dispatch (coin TEXT PRIMARY KEY,bundle TEXT NOT NULL,status TEXT NOT NULL)')
            db.execute('BEGIN IMMEDIATE')
            old=db.execute('SELECT bundle,status FROM card_split_dispatch WHERE coin=?',(self.source,)).fetchone()
            if old:
                if old[0]!=ident:raise ValueError('Conflicting dispatch journal')
                db.commit()
                return {'state':'RECONCILE','bundleId':ident,'priorDispatch':old[1]}
            db.execute('INSERT INTO card_split_dispatch VALUES(?,?,?)',(self.source,ident,'INTENT'))
            db.commit()
        result=transport(b)
        if result!={'state':'ACCEPTED_FOR_SUBMISSION','bundleId':ident}:raise ValueError('Unknown dispatch result; reconcile exact inputs and outputs')
        with sqlite3.connect(self.path) as db:
            db.execute('UPDATE card_split_dispatch SET status=? WHERE coin=? AND bundle=?',('ACCEPTED',self.source,ident))
        return result

    def confirm(self, primary):
        """Verify the current canonical block and all field outputs independently on every call.

        Inject synchronous, read-only methods network(), tip(), record(id), canonical_hash(height).
        A historical confirmation cannot by itself admit the six outputs for checkout.
        """
        b=self._retained()
        if b is None:raise ValueError('No verified signed split exists')
        if primary.network()!='testnet11':raise ValueError('Expected Testnet11')
        start=primary.tip(); src=primary.record(self.source); a=self.authority
        if not src or Coin.from_json_dict(src['coin'])!=a.coin or src['spent'] is not True:
            raise ValueError('The exact split input has no current spent record')
        h=src['spent_block_index']
        if type(h) is not int or h<=0 or type(src['confirmed_block_index']) is not int or not 0<src['confirmed_block_index']<=h:raise ValueError('Invalid confirmed spend height')
        header=primary.canonical_hash(h)
        from .returned_card_split import identifier
        if not identifier(header):raise ValueError('No canonical block evidence')
        for c in b.additions():
            r=primary.record('0x'+c.name().hex())
            if not r or Coin.from_json_dict(r['coin'])!=c or r['confirmed_block_index']!=h:
                raise ValueError('Missing or mismatched split child at its parent spend height')
        if start!=primary.tip() or header!=primary.canonical_hash(h):
            raise ValueError('Chain changed during split confirmation')
        with sqlite3.connect(self.path) as db:
            previous=db.execute('SELECT height,header FROM card_split_confirmation WHERE coin=?',(self.source,)).fetchone()
            if previous is not None and previous!=(h,header):raise ValueError('Prior confirmation no longer matches the current block')
            db.execute('INSERT OR IGNORE INTO card_split_confirmation VALUES(?,?,?)',(self.source,h,header))
        return {'state':'CONFIRMED','height':h,'headerHash':header,'bundleId':'0x'+b.name().hex(),'outputCount':7}
