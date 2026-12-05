"""Public puzzle and authenticated client for the card's order-bound private fee service."""
from pathlib import Path
from types import SimpleNamespace

from chia.types.blockchain_format.program import Program
from chia_rs import AugSchemeMPL, G1Element, G2Element

from ..faucet import AGG_SIG_ME_DATA, Faucet, _puzzle_for_pk_threadsafe
from . import authorization as terms
from .private_fee_policy import request_signature


class FieldFeeWallet(Faucet):
    def __init__(self, network, public_key, address, client_key, *, roles=None, purchase=terms.PURCHASE,
                 release=terms.RELEASE, expected_puzzle=terms.TREASURY):
        if network != 'testnet11' or len(client_key) != 32 or not Path(address).is_absolute():
            raise ValueError('Expected the independent Testnet fee service')
        wallet_key = G1Element.from_bytes(public_key)
        puzzle = _puzzle_for_pk_threadsafe(wallet_key)
        self.key = SimpleNamespace(wallet_pk=wallet_key, puzzle=puzzle, puzzle_hash=puzzle.get_tree_hash())
        if self.address_hex != expected_puzzle:
            raise ValueError('Public fee key does not control the authorized treasury puzzle')
        self.network = network
        self.agg_sig_me_data = AGG_SIG_ME_DATA[network]
        self._exclusive_selection_purpose = None
        self._coin_reservation_sources = []
        self._generation_preparation_json = None
        self._generation_launch_store = None
        self._generation_mint_reviews = None
        self._generation_mint_parent_limit = None
        self.address = address
        self.client_key = client_key
        self.purchase, self.release = purchase, release
        self.role_by_id = {coin.name(): role for role, coin in (roles or terms.funding_coins()).items()}

    @classmethod
    def configured(cls, settings):
        if settings.vault_card_fee_seed_file or settings.vault_card_release_sha256 != terms.RELEASE:
            raise ValueError('Field worker requires its independent socket')
        key = terms.read_private(settings.vault_card_field_client_key_file, 32)
        return cls(settings.network, bytes.fromhex(settings.vault_card_field_fee_public_key.removeprefix('0x')),
                   settings.vault_card_field_fee_socket, key, expected_puzzle=terms.TREASURY)

    def _delegated_signature(self, coin, conditions):
        role = self.role_by_id.get(coin.name())
        if role is None or coin.puzzle_hash != self.address_puzzle_hash:
            raise ValueError('Coin outside the approved field order')
        fee = sum(row.at('rf').as_int() for row in conditions.as_iter() if row.first().as_int() == 52)
        request = {'release': self.release, 'purchase': self.purchase, 'role': role,
                   'fee': fee, 'conditionsHash': conditions.get_tree_hash().hex()}
        from .reference_card_profile import PUZZLE
        reply = (request_signature(self.address, self.client_key, request, wait=45)
                 if self.address_hex == PUZZLE else request_signature(self.address, self.client_key, request))
        if set(reply) != {'signature'}:
            raise ValueError('The private fee service declined this operation')
        sig = G2Element.from_bytes(bytes.fromhex(reply['signature']))
        message = bytes(Program.to((1, conditions)).get_tree_hash()) + bytes(coin.name()) + self.agg_sig_me_data
        if not AugSchemeMPL.verify(self.key.wallet_pk, message, sig):
            raise ValueError('Private service returned a different native commitment')
        return bytes(sig)
