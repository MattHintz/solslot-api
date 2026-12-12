"""Owner-only contact settings, separate from registration, identity proofs and public feeds."""
from __future__ import annotations

from datetime import datetime, timezone
import hmac
import json
import re
import secrets
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from email_validator import EmailNotValidError, validate_email
from fastapi import HTTPException
import phonenumbers

EMPTY = dict(fullName='', displayName='', email='', phone='', emailUpdates=False, smsUpdates=False)
CHANNELS = {'emailUpdates': 'email', 'smsUpdates': 'phone'}
NOTICE = 'vault-updates-v1'


def invalid(field):
    # Never include parser messages or input in an error.
    raise HTTPException(422, field)


def text(value, field, limit):
    if (not isinstance(value, str) or len(value) > limit or
            any(unicodedata.category(ch)[0] == 'C' or ch in '\u2028\u2029' for ch in value)):
        invalid(field)
    return unicodedata.normalize('NFC', value.strip())


def normalize(data):
    if type(data) is not dict or data.keys() != EMPTY.keys():
        invalid('profile')
    name = text(data['fullName'], 'fullName', 100)
    label = text(data['displayName'], 'displayName', 32)
    if label:
        # Keep labels distinct from contact addresses, wallet IDs and staff bylines.
        folded = ''.join(ch for ch in unicodedata.normalize('NFKD', label).casefold() if ch.isalnum())
        if (not any(ch.isalpha() for ch in label) or sum(ch.isnumeric() for ch in label) > 4
                or any(unicodedata.category(ch)[0] not in 'LMN' and ch not in " -_’'" for ch in label)
                or any(word in folded for word in ('solslot','admin','moderator','support','official','verified'))
                or folded.startswith('vault')):
            invalid('displayName')
    email = text(data['email'], 'email', 254)
    if email:
        try:
            email = validate_email(email, check_deliverability=False, allow_smtputf8=False).ascii_email
        except EmailNotValidError:
            invalid('email')
    phone = text(data['phone'], 'phone', 32)
    if phone:
        if not re.fullmatch(r'\+[1-9][0-9 ()-]+', phone):
            invalid('phone')
        try:
            number = phonenumbers.parse(phone, None)
        except phonenumbers.NumberParseException:
            invalid('phone')
        if not phonenumbers.is_valid_number(number):
            invalid('phone')
        phone = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
    result = dict(fullName=name, displayName=label, email=email, phone=phone)
    for channel, field in CHANNELS.items():
        if type(data[channel]) is not bool or (data[channel] and not result[field]):
            invalid(field)
        result[channel] = data[channel]
    return result


class Profiles:
    """Only the session service supplies the account tuple. Never persist it or return it to the feed."""
    def __init__(self, store, key):
        if len(key) != 32 or key == store.aliases.key:
            raise ValueError('Supply an independent 32-byte profile key.')
        self.store = store
        self.lookup = hmac.digest(key, b'vault-profile/lookup/v1', 'sha256')
        self.cipher = AESGCM(hmac.digest(key, b'vault-profile/data/v1', 'sha256'))
        binding = hmac.digest(self.lookup, store.aliases.salt, 'sha256')
        with store.tx(True) as c:
            c.execute('CREATE TABLE IF NOT EXISTS profile_binding(id INTEGER PRIMARY KEY CHECK(id=1), check_tag BLOB NOT NULL)')
            c.execute('INSERT OR IGNORE INTO profile_binding VALUES(1,?)', (binding,))
            if not hmac.compare_digest(c.execute('SELECT check_tag FROM profile_binding').fetchone()[0], binding):
                raise ValueError('Profile key mismatch. Restore the configured key before reopening.')
            c.execute('''CREATE TABLE IF NOT EXISTS vault_profiles(
                account BLOB PRIMARY KEY, version INTEGER NOT NULL, contact BLOB NOT NULL, byline BLOB NOT NULL)''')

    def account_id(self, account):
        return hmac.digest(self.lookup, json.dumps(account).encode(), 'sha256')

    def seal(self, value, context):
        nonce = secrets.token_bytes(12)
        return nonce + self.cipher.encrypt(nonce, json.dumps(value).encode(), context)

    def open(self, blob, context):
        try:
            return json.loads(self.cipher.decrypt(blob[:12], blob[12:], context))
        except (InvalidTag, ValueError, TypeError):
            raise HTTPException(503, 'Profile unavailable.') from None

    @staticmethod
    def context(account, version):
        return account + version.to_bytes(8, 'big')

    def byline(self, c, account):
        # The posting path never decrypts names, addresses or preferences from the contact record.
        key = self.account_id(account)
        row = c.execute('SELECT version,byline FROM vault_profiles WHERE account=?', (key,)).fetchone()
        return self.open(row['byline'], self.context(key, row['version']) + b'label') if row else ''

    def access(self, account, body, token):
        read = body.get('action') == 'read'
        if not ((read and set(body) == {'action','expectedVault'}) or
                (body.get('action') == 'save' and set(body) == {'action','expectedVault','profile','publishName'})):
            invalid('profile')
        if body['expectedVault'] != account[1]:
            raise HTTPException(403, 'Check your signed-in vault.')
        key = self.account_id(account)
        with self.store.tx(not read) as c:
            row = c.execute('SELECT * FROM vault_profiles WHERE account=?', (key,)).fetchone()
            version = row['version'] if row else 0
            context = self.context(key, version)
            previous = self.open(row['contact'], context + b'contact') if row else dict(fields=EMPTY, preferences={})
            fields = previous['fields']
            if not read:
                # A write is valid only against this signed-in owner's last read.
                if not re.fullmatch('[0-9a-f]{64}', token) or not hmac.compare_digest(
                        token, self.store.digest('action','profile-v1',key.hex(),version)):
                    raise HTTPException(409, 'Reload your profile before saving.')
                fields = normalize(body['profile'])
                if type(body['publishName']) is not bool:
                    invalid('profile')
                if (fields['displayName'] and fields['displayName'] != previous['fields']['displayName']
                        and not body['publishName']):
                    invalid('displayName')
                preferences = previous['preferences']
                now = datetime.now(timezone.utc).isoformat(timespec='seconds')
                for channel, destination in CHANNELS.items():
                    if (channel not in preferences or fields[channel] != previous['fields'][channel]
                            or fields[destination] != previous['fields'][destination]):
                        # Never carry verification forward to a new destination or infer permission to send.
                        preferences[channel] = dict(requested=fields[channel], updated=now,
                                                    notice=NOTICE, verifiedAt=None)
                version += 1
                context = self.context(key, version)
                contact = self.seal(dict(fields=fields, preferences=preferences), context + b'contact')
                byline = self.seal(fields['displayName'], context + b'label')
                c.execute('''INSERT INTO vault_profiles VALUES(?,?,?,?) ON CONFLICT(account) DO UPDATE SET
                             version=excluded.version,contact=excluded.contact,byline=excluded.byline''',
                          (key, version, contact, byline))
            return dict(profile=fields, token=self.store.digest('action','profile-v1',key.hex(),version))
