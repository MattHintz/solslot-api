"""Clock bounds for the separately reviewed private Testnet card window."""
# Stripe requires 30 minutes on a newly created Session. The reviewed intake
# leaves 150 additional seconds for the two precharge checks and request dispatch.
INDEPENDENT_EVENING_RELEASE = '0x9a108446460a447bc84d62fd2c36d51ef2ddc6922a9dc62fa654d2c8a1b361c5'
CARD_INTAKE_MARGIN_SECONDS = 1950
V3_PAYMENT_WINDOW_SECONDS = 2 * 3600
V3_DELIVERY_GRACE_SECONDS = 4 * 3600
V3_RECOVERY_GRACE_SECONDS = 2 * 3600


def card_intake_deadline(native_expiry, payment_expiry=None):
    return (payment_expiry if payment_expiry is not None else native_expiry) - CARD_INTAKE_MARGIN_SECONDS
