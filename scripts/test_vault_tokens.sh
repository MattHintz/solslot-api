#!/bin/sh
# An isolated, unprivileged Testnet11 SpendSim. No RPC endpoint, live key, or posted payment.
set -eu
API=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PROTO=${SOLSLOT_PROTOCOL_CHECKOUT:?Set SOLSLOT_PROTOCOL_CHECKOUT to the matching protocol checkout with its integration fixtures}
[ -f "$PROTO/tests/test_vault_token_transfers_native.py" ]
export PYTHONPATH="$PROTO:$API:$PROTO/integration/customer_offers${PYTHONPATH:+:$PYTHONPATH}"
# Both repositories have a tests package. Resolve the genuine protocol fixtures first.
cd "$PROTO"
exec "${PYTHON:-python3}" -m pytest -q "$API/integration/vault_tokens" "$@"
