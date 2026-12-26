# Direct SOLS purchases from Chia Cloud Wallet

This is a private Mainnet release candidate. A customer chooses a Chia vault and a verified quote, approves a maker offer in Chia, then chooses whether to list it for matching. The receiving address must be the same vault’s primary address. Only a verified settlement receipt can establish delivery. A signed maker offer may be accepted before expiry, even after a disconnect or a failed listing.

Direct SOLS purchases do not require a native Solslot vault or Private ID. Native vault ownership, recovery, enrollment, governance, sponsor services and SmartDeed eligibility are unchanged. A hosted authorization grants no authority to submit a native vault spend. Never import a Testnet grant, spending limit or vault selection into Mainnet.

## Optional Mainnet vault control check

The standalone login worker serves a separate document at `/protocol-api/mainnet/customer/chia-cloud/session?view=owner`. Choose one ready vault with wallet.read. The server checks the primary address and public Mainnet singleton history, then displays a ten-minute, one-use challenge. The owner can sign that one message in [Chia Cloud Wallet](https://docs.chia.net/cloud-wallet/sign-message/) and return to check the result. Chia keeps the signed request. Solslot reads a single new SIGN_MESSAGE request after an explicit click and verifies the exact message against the vault’s current custody with the Chia SDK. Nested controllers are unsupported. The worker discards the grant and requests revocation on cancellation, completion or expiry.

A separate disabled offer test uses a distinct one-time operator marker and exactly wallet.read, offer.read and offer.create. The selected owner can request one unsplit one-mojo offer with no fee. The settlement announcement requires that mojo back at the same primary vault address. A larger coin may be locked. The nine-minute deadline starts at consent. Do not sign until the proposed spend passes review. Neither the worker nor the operator signs. Disarm immediately after submission, including an uncertain response. Never retry an ambiguous request. Verify any approval against the checked vault, funding input, challenge, change, return and expiry. Do not accept, publish or broadcast an offer. Remove Offer Create and Offer Read in Chia after the test. Keep Wallet Read. A successful check grants no login, VC, purchase, transfer or redemption authority.

The separate operator-assisted check is off by default. A privileged operator selects a fresh server-issued page reference using a root-owned marker. Refreshing the selected page discloses that Chia requires transfer.create, which also allows transfer initiation. Only an explicit hosted review can consume the selected browser’s one-use invitation and request exactly wallet.read and transfer.create. Ordinary login and the manual check retain wallet.read. Check only Original Vault. This worker has no transfer or submit route. One additional click requests an off-chain message. Only the wallet owner approves it in Chia. Disarm the marker immediately after submission. A lost response means stop and reconcile in Chia, including connected permissions. Never retry. A restart loses temporary state. The returned request ID, text, wallet and current custody must all match. No signature from this check authorizes any other purpose.

Run the release verifier as a sibling of the deployed cloud_sols directory. Build only the verify_owner binary using the locked manifest below. Never ship the synthetic fixture. The verifier takes input on stdin only. No offers, transfers or identity authorizations originate here. A successful diagnostic is informational and cannot be reused for enrollment, ownership transfer or payment.

## Payment profiles

The unmarked joint market requires the full reviewed set of Base USDC, Ethereum USDC and Ethereum USDT on Chia. The separate Base release must explicitly publish `paymentProfile=base-usdc-v1` and quote only the exact Base USDC asset. The Cloud Wallet worker relies on the order service for release selection and admission. It never chooses a profile from missing prices or wallet balances. Switching profiles invalidates pending quotes. Unsupported profiles remain closed. The order service and settlement admission changes for a Base release belong to the separate launch package.

## Validate the candidate

Use the matching protocol, API and website revisions in the release comparison. The API pins Chia 2.7.4. Keep the cargo target and browser build in private Linux storage outside the repository. Reuse installed web dependencies only after comparing lockfiles. The synthetic fixture has no real wallet keys or live coins. Keep the entire integration directory out of deployment artifacts.

From the website's slui directory, use the matching Node environment and a fresh Chrome test profile.

```bash
export NG_CLI_ANALYTICS=false NG_BUILD_MAX_WORKERS=3 CI=1
node_modules/.bin/ngc --noEmit -p tsconfig.app.json
node_modules/.bin/ng test --no-progress --watch=false --browsers=ChromeHeadless \
  --ts-config=tsconfig.cloud.json \
  --include=src/app/pages/customer-journey/sols-cloud.component.spec.ts \
  --include=src/app/pages/customer-journey/sols-order.component.spec.ts \
  --include=src/app/pages/customer-journey/sols-purchase-guide.component.spec.ts \
  --include=src/app/services/solslot-vault-api.service.spec.ts
node_modules/.bin/ng build --configuration production --output-path="$WEB_BUILD"
node scripts/check-security-release-freeze.mjs
```

From the API root, set PY to the absolute path of the API Python interpreter, PROTOCOL_REPO to the protocol checkout, CARGO_TARGET_DIR to the fixture target, CHROME_BIN to Chrome and NODE_PATH to node_modules with Playwright. The runner uses Linux bubblewrap, OpenSSL, Node and a loopback-only network namespace. Inputs must be visible outside /tmp. The restricted environment runs synthetic sessions and an ephemeral local TLS server with an isolated Chrome profile. It cannot reach Chia or the production host.

```bash
export SOLS_WEB_BUILD="$WEB_BUILD/browser"
cargo build --locked --offline --manifest-path integration/cloud_sols/fixture/Cargo.toml --example fixture
cargo build --locked --offline --manifest-path integration/cloud_sols/fixture/Cargo.toml --release --bin verify_owner
bash integration/cloud_sols/verify.sh api
bash integration/cloud_sols/verify.sh chrome
```

The optional network checks read public information. The schema check uses graphql-core and requests. The market check probes the live public surface and feeds its snapshot to a private ASGI instance. Exit 2 indicates unmet market conditions. A zero exit does not establish hosted consent, release authority or settlement.

```bash
export PYTHONPATH="$PWD:$PROTOCOL_REPO"
"$PY" -B integration/cloud_sols/schema.py
"$PY" -B integration/cloud_sols/mainnet_check.py --require-market
```

## Runtime and rollback

Run the ASGI factory `solslot_api.cloud_sols.app:application` as an isolated service. It registers no routes unless SOLSLOT_CNI_SOLS_GENERATION matches the reviewed generation. Use one worker per isolated origin because PKCE state, access grants and pending requests live in process memory. Never attach signing credentials, a submitter, a shared token store or the production order ledger to this service. A restart ends local sessions. Check existing Chia offers before starting another authorization.

The customer gateway must retain the whole /protocol-api/mainnet/customer/chia-cloud prefix and pass the original host and verified HTTPS scheme. Limit the gateway to the declared methods and paths. Disable callback query, cookie, header and request body logging. Prevent caching and automatic retries. Limit request sizes and rates. Keep the separately bound /sols/batches routes on their existing matcher. Allow only wallet.read, offer.read and offer.create. The Cloud Wallet API and public Coinset data are external dependencies.

Before activation, verify the registered client, consent and approval timing using an authorized hosted rehearsal. Confirm inventory, eligible on-chain routes, market input freshness, operator readiness, receipt reconciliation, a restorable ledger backup, independent review and release approval. This candidate introduces no schema migration. Do not use a production purchase as a smoke test.

To close the route, block new authorizations and offer requests, retain disconnect and receipt access and reconcile all pending orders. Restore the previous site and gateway. Keep a compatible reader until all affected listings have been reconciled. An existing signature, listed offer or confirmed fill cannot be reversed by rolling back software.
