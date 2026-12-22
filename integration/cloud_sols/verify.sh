#!/usr/bin/env bash
# Build the website and the synthetic fixture separately. This runner does not
# download packages, reach provider endpoints, or access a persisted Chrome profile.
set -euo pipefail
cd "$(dirname "$0")/../.."
api=$PWD
protocol=$(realpath "${PROTOCOL_REPO:?use the matching protocol checkout}")
py=${PY:?absolute path to API Python}
cargo_dir=$(realpath "${CARGO_TARGET_DIR:?build the offline example first}")
test -x "$py"
test -x "$cargo_dir/debug/examples/fixture"
test -f "$protocol/solslot_puzzles/cni_cat_order.py"
cases=(
  integration/cloud_sols/tests
  tests/test_generation_sols*.py tests/test_mainnet_sols*.py
  tests/test_sunnymeade_browser.py tests/test_sunnymeade_sols.py
  tests/test_joint_sunnymeade.py tests/test_generation_customer_sols_balance.py
  tests/test_sols_delivery_receipt.py tests/test_vault_sols_balance_reader.py
)
options=()
case "${1:-api}" in
  api) ;;
  chrome)
    cases=(integration/cloud_sols/tests/chrome_flow.py)
    options=(--setenv CHROME_BIN "${CHROME_BIN:?absolute Chrome path}"
             --setenv SOLS_WEB_BUILD "$(realpath "${SOLS_WEB_BUILD:?compiled browser directory}")"
             --setenv NODE_PATH "$(realpath "${NODE_PATH:?node_modules with Playwright}")")
    ;;
  *) echo "Usage: bash integration/cloud_sols/verify.sh [api|chrome]" >&2; exit 2 ;;
esac
sandbox=(bwrap --unshare-net --die-with-parent --ro-bind / / --proc /proc --dev /dev
  --tmpfs /tmp --tmpfs /sys --clearenv --setenv HOME /tmp --setenv LANG C.UTF-8
  --setenv PATH "$(dirname "$(command -v node)"):/usr/bin:/bin"
  --setenv PYTHONDONTWRITEBYTECODE 1 --setenv PYTEST_DISABLE_PLUGIN_AUTOLOAD 1
  --setenv PYTHONPATH "$api:$protocol:$api/integration/cloud_sols/tests"
  --setenv CARGO_TARGET_DIR "$cargo_dir" --chdir "$api" "${options[@]}")
test "$("${sandbox[@]}" "$py" -B -s -c 'from importlib.metadata import version;print(version("chia-blockchain"))')" = 2.7.4
exec "${sandbox[@]}" "$py" -B -s -m pytest -p pytest_asyncio.plugin --asyncio-mode=auto \
  -p no:cacheprovider -q -s --tb=short "${cases[@]}"
