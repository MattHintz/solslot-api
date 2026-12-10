# Mainnet owner-signed token accounts

This service restores the existing token account flow on the confirmed Mainnet generation. It uses the original owner session, native custody evidence, exact wallet-signed spend bundles and durable transfer journal. It has no funding, registration, passport issuer, administrator or treasury key.

## Dependencies and custody

Use the protocol implementation from [PR #57](https://github.com/MattHintz/solslot-protocol/pull/57), commit `becbbe9915a645a703ca428bcf3e0419fc632669`, or a reviewed descendant of PR #56 containing `supported_vault_modules`, the Mainnet `token_receive_inner` and `build_vault_token_send(..., network='mainnet')`. Preserve the deployed Mainnet vault puzzle. The additive token receiver is a separate puzzle with the Mainnet signature domain.

The catalogue always derives SOLS from the confirmed pool. Additional CATs are selected by exact tail IDs in the configured allowlist; symbols do not select coins. SGT belongs to the governance ledger and is not enabled as a freely transferable CAT. Pool-bound SOLS remains subject to its existing swap rules and appears as restricted balance.

The current receiver supports Chia BLS vault owners with the reviewed single-member custody module. An EVM owner can read its account but receives no token deposit address or send capability. Never direct fungible deposits to a vault launcher, singleton coin ID or SmartDeed custody address. Use only the account's freshly verified `receiveAddress` for that asset and network.

## Process configuration

Run an isolated process under the existing service manager:

```sh
uvicorn solslot_api.mainnet_customer_token_service:create_app --factory --host 127.0.0.1 --port "$TOKEN_PORT"
```

The following names are settings suffixes with `SOLSLOT_` prepended. Select the same confirmed generation and protected owner session as the Mainnet registration process.

| Settings | Value |
| --- | --- |
| `NETWORK`, `RUNTIME_ENVIRONMENT`, `MAINNET_CUSTOMER_TOKENS_ONLY`, `GENERATION_CUSTOMER_ENABLED` | `mainnet`, `production`, `true`, `true` |
| `VAULT_TOKEN_SENDS_ENABLED` | Explicitly enable only for the reviewed token release. `false` preserves authenticated balances, transfer history and exact portable receipts while withholding receive addresses and all transfer POSTs. |
| `VAULT_TOKEN_CATS` | JSON object of exact `0x` CAT tail IDs to symbols. Use `{}` when no additional CAT is admitted. SOLS is derived independently; XCH, TXCH, SOLS and SGT names cannot be assigned to another asset. |
| `DEPLOYMENT_GENERATION_ID`, `GENERATION_PREPARATION_PATH/HASH`, `GENERATION_CHAIN_ANCHOR_PATH/HASH` | Reuse the confirmed Mainnet generation and its reviewed preparation and native anchor. |
| `GENERATION_CUSTOMER_DB_PATH`, `GENERATION_OPERATIONS_DB_PATH`, `VAULT_REGISTRY_PATH` | Existing Mainnet registration and owner journals. All must exist; effective paths are generation-namespaced. |
| `GENERATION_INDEX_DB_PATH`, `VAULT_TOKEN_DB_PATH` | Separate absolute paths for this process's native evidence projection and private token journal. They cannot alias each other or a registration journal. Preserve them across restarts. |
| `VAULT_SESSION_JWT_SECRET`, `VAULT_SESSION_COOKIE_PATH`, `VAULT_SESSION_COOKIE_SECURE`, `GENERATION_CUSTOMER_PUBLIC_ORIGIN` | Existing protected Mainnet session secret, `/protocol-api/mainnet/customer`, `true`, `https://solslot.com`. |
| `CHIA_PRIMARY_REQUIRED`, `CHIA_PRIMARY_URL`, `CHIA_PRIMARY_CA_CERT_PATH`, `CHIA_PRIMARY_CLIENT_CERT_PATH`, `CHIA_PRIMARY_CLIENT_KEY_PATH` | `true` and the enrolled, certificate-authenticated, synchronized Mainnet node. Both source reads and final submission use this primary; the process verifies the Genesis checkpoint and Mainnet signing domain. |

Keep the registration-only, identity-only, founder-only, admin-only, alpha writes, identity issuance, purchase, generation execution, generation launch, minting and generic fee-funding flags off. The profile rejects conflicting authority. No service-side fee wallet is needed: the owner's explicitly reviewed native inputs pay the exact quoted fee.

The token journal records its network and generation before accepting transfers. An existing Testnet or unbound journal cannot be relabeled for Mainnet. Do not copy a Testnet transfer database into this service.

## Public routing

Proxy only the exact `/protocol-api/mainnet/customer/vaults/<0x launcher>/tokens` family to this service, preserving `/customer/vaults/...` downstream, the original Host, HTTPS origin and cookies. Keep the existing registration, identity and portfolio routes on their own services. The token service exposes no general-purpose RPC, admin, registration or issuer endpoints.

| Downstream path | Methods |
| --- | --- |
| `/customer/vaults/{launcher}/tokens` | GET |
| `/customer/vaults/{launcher}/tokens/transfers` | GET, POST |
| `/customer/vaults/{launcher}/tokens/transfers/{transfer}` | GET |
| `/customer/vaults/{launcher}/tokens/transfers/{transfer}/signatures` | POST |
| `/customer/vaults/{launcher}/tokens/transfers/{transfer}/submit` | POST |
| `/customer/vaults/{launcher}/tokens/transfers/{transfer}/portable` | GET |

Both identifiers are exact lowercase `0x` plus 64 hex digits. Avoid a broad customer catch-all that would reroute identity, holdings or registration. The browser first obtains its Mainnet XSRF cookies through the existing registration profile GET; token POSTs must echo the issued XSRF token and exact same origin.

The service applies one 105-second deadline to the whole request, including cold owner reconstruction (bounded at 40 seconds) and the token handler (bounded at 60 seconds). Configure the exact Mainnet token browser requests for 110 seconds and the matching proxy for 120 seconds. Keep those limits aligned; a shorter proxy or transport deadline can abandon a valid cold read. A deadline returns unavailable, preserves already retained signed material, and never automatically retries a mutation.

## Release readback and recovery

Read the catalogue with a normally signed-in Mainnet owner. Verify `network`, `generationId`, the requested launcher, current vault coin and checked height. A successful response is private and no-store. Missing custody, incomplete native reads or a wrong node domain must produce unavailable/error responses, never a fabricated zero balance or a deposit address.

Before enabling production sends, verify the coordinated browser release against the same protocol and API sources. The browser must derive the Mainnet receiver, verify every output/fee and sign using the Mainnet domain. A Testnet address or signature must fail. There is no token signing approval implied by deployment.

A signed transfer is retained before any submission. A timeout never causes a replacement transaction to be built. The owner's next check observes the exact bundle and all confirmed inputs/outputs; repeated submit uses only the retained bytes. Pending and ambiguous receipts keep their input reservations. A confirmed receipt is checked again against the current chain before being displayed. Turn off `VAULT_TOKEN_SENDS_ENABLED` to pause new activity while retaining read access to these records.

The regression suite exercises Mainnet-domain XCH and CAT deposits through authenticated HTTP, explicit wallet signing, rejection of Testnet signatures, exact fees/change, private journal reopening, deadline recovery without repeated submission and confirmed custody successors. All funding, wallets and chain data in those tests are synthetic.
