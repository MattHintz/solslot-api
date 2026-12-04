"""Clock bounds for the separately reviewed private Testnet card window."""
# Stripe requires 30 minutes on a newly created Session. The reviewed intake
# leaves 150 additional seconds for the two precharge checks and request dispatch.
INDEPENDENT_EVENING_RELEASE = '0x79ccf8528ae6d2844149a1a0d6f1567c1d0134cc6fa012056e2f5d46d79ec17a'
# Only an explicitly enrolled isolated application may adopt its single root-protected, immutable order.
import os
if os.getenv('SOLSLOT_ONE_NATIVE_CARD')=='1':
    from .vault_card_field.on_demand_binding import SCOPE_FILE,protected_json,scope_reference
    INDEPENDENT_EVENING_RELEASE=scope_reference(protected_json(SCOPE_FILE))
CARD_INTAKE_MARGIN_SECONDS = 1950
V3_PAYMENT_WINDOW_SECONDS = 2 * 3600
V3_DELIVERY_GRACE_SECONDS = 4 * 3600
V3_RECOVERY_GRACE_SECONDS = 2 * 3600


def card_intake_deadline(native_expiry, payment_expiry=None):
    return (payment_expiry if payment_expiry is not None else native_expiry) - CARD_INTAKE_MARGIN_SECONDS
