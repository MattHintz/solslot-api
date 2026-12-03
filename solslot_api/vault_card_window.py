"""Clock bounds for the separately reviewed private Testnet card window."""
# Stripe requires 30 minutes on a newly created Session. The reviewed intake
# leaves 150 additional seconds for the two precharge checks and request dispatch.
INDEPENDENT_EVENING_RELEASE = '0x681fe6aa602111a36fac66b650cf7c20dbd7222ade56e917c7e9a8d5f99d776e'
CARD_INTAKE_MARGIN_SECONDS = 1950
V3_PAYMENT_WINDOW_SECONDS = 2 * 3600
V3_DELIVERY_GRACE_SECONDS = 4 * 3600
V3_RECOVERY_GRACE_SECONDS = 2 * 3600


def card_intake_deadline(native_expiry, payment_expiry=None):
    return (payment_expiry if payment_expiry is not None else native_expiry) - CARD_INTAKE_MARGIN_SECONDS
