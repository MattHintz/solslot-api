import inspect
from solslot_api.vault_card_field import bound_relay as r
def test_network_relay_has_no_wallet_and_no_generic_route():
 source=inspect.getsource(r.serve)
 assert "custody.principal(custody.RELAY_UNIT,'solslot-api')" in source and 'c.checked_peer(tls,pin)' in source
 assert "'single-split','native-fee'" in source and 'custody.GUEST_SOCK' in source and 'native.check(native.load_binding())!=fixed' in source
 assert all(x not in source for x in ('original_wallet(', 'protected_customer_faucet(', 'push_tx', 'get_access_token', 'peer.key', 'call_external'))
