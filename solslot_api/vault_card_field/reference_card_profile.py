"""Public Testnet funding identity for the single Eastmoreland card test.
This module cannot solicit or sign a wallet request.
"""

SCHEMA = 'solslot.on-demand-native-card-binding.v2'
TEMPLATE = '05a2c2c4e5118763c764b7cb86cfbf73494e6e1c174dcba424c1cd4a33f11e54'
SOURCE = '0xa038c41df78b44ba79f74779940986864241c23fe03541bbeb41f2a6bc8d8f10'
PUZZLE = '0xdf44de715dafd9a654e65773f3f7e5322fe0a81a2a02a5d3d8fdd957acab9927'
# This is the public signing key committed by the standard Chia puzzle.
SIGNING_KEY = 'b26a0567187e9183e9a160266ef13b180bbe6f2732f60801050502d70c90e62808e50403137a7cc2a87a1af59238be6c'
INBOX = '/run/solslot-field-card-r1/fees/reference-wallet.sqlite3'
ROLES = ('reservation', 'receipt_parent', 'receipt_fee', 'delivery_fee', 'return_0', 'return_1')
AMOUNTS = (343089409,343089410,343089411,343089412,343089413,343089414)

def coins():
    from chia_rs import Coin
    from chia_rs.sized_bytes import bytes32
    return {r: Coin(bytes32.from_hexstr(SOURCE), bytes32.from_hexstr(PUZZLE), n)
            for r,n in zip(ROLES, AMOUNTS, strict=True)}
