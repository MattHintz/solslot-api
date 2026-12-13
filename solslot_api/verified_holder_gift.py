"""Two-owner Mainnet gifts. Wallet replies are retained; only explicit submit broadcasts."""
import hashlib
import json

from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.wallet.trading.offer import Offer
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import AugSchemeMPL, G2Element, SpendBundle

from .sols_swap_funding import public_spend
from .vault_token_support import canonical, hx
from .verified_holder_gift_chain import ident


def signature(spends, domain, raw):
    sig = G2Element.from_bytes(bytes.fromhex(raw.removeprefix('0x')))
    pairs = [pair for spend in spends for pair in pkm_pairs_for_conditions_dict(
        conditions_dict_for_solution(spend.puzzle_reveal, spend.solution, 1_500_000_000), spend.coin, domain)]
    if not pairs or sig == G2Element() or not AugSchemeMPL.aggregate_verify([p for p, _ in pairs], [m for _, m in pairs], sig):
        raise ValueError('The wallet did not sign this exact Mainnet gift input.')
    return sig


class GiftDesk:
    def __init__(self, journal, chain):
        self.j, self.chain = journal, chain

    @staticmethod
    def role(quote, actor):
        for role in ('sender', 'recipient'):
            if (quote[role+'VaultId'], quote[role+'Owner']) == actor:
                return role
        raise PermissionError('This gift is private to its two exact owners.')

    def retained(self, row):
        q = json.loads(row['quote'])
        unsigned = SpendBundle.from_bytes(row['unsigned'])
        if (unsigned.aggregated_signature != G2Element() or len(unsigned.coin_spends) != 3
                or [hx(s.coin.name()) for s in unsigned.coin_spends] != [q['senderVaultCoinId'], q['recipientVaultCoinId'], q['deedCoinId']]):
            raise ValueError('The saved gift input bytes changed.')
        if row['signed']:
            signed = SpendBundle.from_bytes(row['signed'])
            if tuple(signed.coin_spends) != tuple(unsigned.coin_spends):
                raise ValueError('The signed gift differs from the reviewed input bytes.')
            signature(signed.coin_spends, self.chain.signature_domain, hx(bytes(signed.aggregated_signature)))
            if set(json.loads(row['outputs'])) != {hx(c.name()) for c in signed.additions()}:
                raise ValueError('The retained gift output receipt differs.')
        return unsigned

    async def create(self, actor, recipient, deed, key):
        previous = self.j.request(actor, key)
        if previous:
            q = json.loads(previous['quote'])
            if q['recipientVaultId'] != recipient or q['deedId'] != deed:
                raise ValueError('This request key belongs to another gift intent.')
            return await self.status(previous['id'], actor)
        at = await self.chain.quote_time()
        q, draft = await self.chain.prepare(ident(actor[0]), ident(recipient), ident(deed), at)
        if self.role(q, actor) != 'sender':
            raise PermissionError('Only the native sender owner may request this gift.')
        identity = self.j.create(actor, key, q, bytes(SpendBundle(list(draft.spends), G2Element())), int(self.chain.clock()))
        return await self.status(identity, actor, prepared=draft)

    async def current(self, row):
        q = json.loads(row['quote'])
        unsigned = self.retained(row)
        if int(self.chain.clock()) >= q['expiresAt']:
            raise ValueError('This two-owner wallet review expired. Start an explicit new request.')
        fresh, draft = await self.chain.prepare(q['senderVaultId'], q['recipientVaultId'], q['deedId'], q['timestamp'])
        if q != fresh or tuple(unsigned.coin_spends) != tuple(draft.spends):
            raise ValueError('The deed, vault, identity or owner changed. Review a new gift.')
        return draft

    def history(self, actor):
        result = []
        for row in self.j.history(actor):
            q = json.loads(row['quote'])
            state = row['state']
            if state == 'awaiting_signatures' and int(self.chain.clock()) >= q['expiresAt']:
                state = 'expired'
            result.append(dict(id=row['id'], state=state, role=self.role(q, actor), deedId=q['deedId'], confirmationHeight=row['height']))
        return result

    async def status(self, identity, actor, *, export=False, allow_signing=True, prepared=None):
        row = self.j.read(ident(identity))
        q = json.loads(row['quote'])
        role = self.role(q, actor)
        self.retained(row)
        verified = False
        if row['signed']:
            bundle = SpendBundle.from_bytes(row['signed'])
            state, height = await self.chain.observed(bundle, json.loads(row['outputs']))
            if state:
                verified = True
                self.j.observe(identity, state, height)
            elif row['state'] == 'confirmed':
                self.j.observe(identity, 'conflict')
            elif int(self.chain.clock()) >= q['expiresAt'] and row['state'] != 'expired':
                if await self.chain.expired_unspent(bundle, q['expiresAt']):
                    self.j.observe(identity, 'expired', expired_signed=row['signed'])
            row = self.j.read(identity)
        elif row['state'] == 'awaiting_signatures' and int(self.chain.clock()) >= q['expiresAt']:
            self.j.observe(identity, 'expired')
            row = self.j.read(identity)
        out = dict(id=identity, network='mainnet', generationId=self.j.generation, state=row['state'], summary=q,
            role=role, senderSigned=bool(row['sender_sig']), recipientSigned=bool(row['recipient_sig']),
            confirmationHeight=row['height'], submissionVerified=verified)
        if allow_signing and row['state'] == 'awaiting_signatures' and not row[role+'_sig']:
            draft = prepared if prepared is not None else await self.current(row)
            if tuple(draft.spends) != tuple(SpendBundle.from_bytes(row['unsigned']).coin_spends):
                raise ValueError('The prepared gift does not match its retained request.')
            out['wallet_request'] = dict(action='VERIFIED_DEED_GIFT', role=role, network='mainnet', review_id=identity,
                coin_spends=[public_spend(draft.spends[0 if role == 'sender' else 1])],
                all_spends=[public_spend(s) for s in draft.spends])
        if row['signed']:
            tx = WalletSpendBundle.from_bytes(row['signed'])
            out['spendBundleId'] = hx(tx.name())
            if export:
                # Retained signed bytes remain exportable during a pause; no new offer is made.
                encoded = Offer.from_spend_bundle(tx).to_bech32()
                decoded = Offer.from_bech32(encoded)
                if decoded.requested_payments or bytes(decoded.to_valid_spend()) != bytes(tx):
                    raise ValueError('The completed gift could not be exported exactly.')
                out.update(spendBundle=tx.to_json_dict(), signedOffer=encoded,
                    signedOfferTextSha256='0x'+hashlib.sha256(encoded.encode('ascii')).hexdigest())
        return out

    async def answer(self, identity, actor, raw):
        row = self.j.read(ident(identity))
        q = json.loads(row['quote'])
        role = self.role(q, actor)
        if row[role+'_sig']:
            if row[role+'_sig'] != raw.lower():
                raise ValueError('A different wallet reply is already retained.')
            return await self.status(identity, actor)
        if row['state'] != 'awaiting_signatures':
            raise ValueError('This wallet request is closed.')
        draft = await self.current(row)
        index = 0 if role == 'sender' else 1
        accepted = hx(bytes(signature([draft.spends[index]], self.chain.signature_domain, raw)))
        with self.j.db() as db:
            db.execute('BEGIN IMMEDIATE')
            saved = self.j.checked(db.execute('SELECT * FROM gifts WHERE id=?', (identity,)).fetchone())
            if saved[role+'_sig']:
                if saved[role+'_sig'] != accepted:
                    raise ValueError('A different wallet reply is already retained.')
            else:
                if saved['state'] != 'awaiting_signatures' or int(self.chain.clock()) >= q['expiresAt']:
                    raise ValueError('The wallet review expired or closed before this reply.')
                if role == 'recipient':
                    self.j.reserve(db, identity, (q['recipientVaultCoinId'],))
                db.execute('UPDATE gifts SET '+role+'_sig=? WHERE id=?', (accepted, identity))
                saved[role+'_sig'] = accepted
                if saved['sender_sig'] and saved['recipient_sig']:
                    approvals = [signature([draft.spends[i]], self.chain.signature_domain, saved[side+'_sig'])
                                 for i, side in enumerate(('sender', 'recipient'))]
                    operation, _ = draft.complete()
                    bundle = SpendBundle(list(operation.spends), AugSchemeMPL.aggregate(approvals))
                    signature(bundle.coin_spends, self.chain.signature_domain, hx(bytes(bundle.aggregated_signature)))
                    outputs = [hx(t.coin.name()) for t in operation.successors]
                    if (tuple(bundle.coin_spends) != tuple(SpendBundle.from_bytes(saved['unsigned']).coin_spends)
                            or outputs[2] != q['destinationDeedCoinId'] or set(outputs) != {hx(c.name()) for c in bundle.additions()}):
                        raise ValueError('The exact signed gift outputs changed.')
                    db.execute("UPDATE gifts SET state='ready_to_submit',signed=?,outputs=? WHERE id=?", (bytes(bundle), canonical(outputs), identity))
        return await self.status(identity, actor)

    def refuse(self, identity, actor):
        row = self.j.read(ident(identity))
        role = self.role(json.loads(row['quote']), actor)
        with self.j.db() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("UPDATE gifts SET state='declined' WHERE id=? AND state='awaiting_signatures' AND "+role+'_sig IS NULL', (identity,)).rowcount != 1:
                raise ValueError('This participant already signed or the gift is closed.')
            db.execute('DELETE FROM gift_inputs WHERE operation=?', (identity,))
        return dict(id=identity, network='mainnet', generationId=self.j.generation, state='declined')

    async def submit(self, identity, actor):
        result = await self.status(identity, actor, allow_signing=False)
        if result['state'] == 'confirmed' or result['submissionVerified']:
            return result
        if result['state'] not in ('ready_to_submit', 'submitted'):
            raise ValueError('Both owners must sign a current gift before explicit submission.')
        row = self.j.read(identity)
        self.retained(row)
        q = json.loads(row['quote'])
        if int(self.chain.clock()) >= q['expiresAt']:
            raise ValueError('The signed gift review expired; check its original receipt.')
        # Seal the attempt before external submission. Cancellation/ambiguous acknowledgement keeps all input holds.
        self.j.observe(identity, 'submitted')
        result = await self.chain.push(SpendBundle.from_bytes(row['signed']), q)
        if result.get('status') not in ('CONFIRMED', 'MEMPOOL'):
            raise ValueError('The node has not acknowledged the exact saved gift.')
        return await self.status(identity, actor, allow_signing=False)
