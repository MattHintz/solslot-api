# Mainnet verified SmartDeed gifts

This isolated service prepares a zero-price SmartDeed gift between two distinct, currently identity-verified Chia BLS vault owners. Both owners approve their exact native vault input. The completed transaction spends those two vault coins and the sender's SmartDeed together, advances the vaults without changing their owners or identity roots, and delivers the deed to the recipient's SmartDeed custody puzzle.

The service has no registration signer, identity issuer, fee wallet, treasury key, marketplace, or paid-sale authority. EVM owners are not enabled for this first gift release. Ordinary XCH/CAT transfers remain in the separate token service. A card- or bank-associated deed is excluded even when its purchase is marked refunded, expired, or otherwise closed.

## Reviewed dependency

Use the Mainnet gift helpers and native proof from [protocol PR #57](https://github.com/MattHintz/solslot-protocol/pull/57), exact source `becbbe9915a645a703ca428bcf3e0419fc632669`, or a reviewed descendant. The service calls `verified_deed_transfer_spends(..., network='mainnet')` and `verified_deed_transfer(..., network='mainnet')` with the existing deployed Mainnet vault module. It never selects the separate paid-resale module.

## Isolated process

```sh
uvicorn solslot_api.mainnet_customer_gift_service:create_app --factory --host 127.0.0.1 --port "$GIFT_PORT"
```

All settings names below have the `SOLSLOT_` prefix. Select the same confirmed generation and protected owner session as the Mainnet registration service.

| Settings | Required value or purpose |
| --- | --- |
| `NETWORK`, `RUNTIME_ENVIRONMENT`, `MAINNET_CUSTOMER_GIFTS_ONLY`, `GENERATION_CUSTOMER_ENABLED` | `mainnet`, `production`, `true`, `true` |
| `VERIFIED_HOLDER_GIFTS_ENABLED` | Explicitly enable new gift mutations for this reviewed process. With `false`, authenticated history, status, and retained signed exports remain readable. |
| `DEPLOYMENT_GENERATION_ID`, `GENERATION_PREPARATION_PATH/HASH`, `GENERATION_CHAIN_ANCHOR_PATH/HASH` | Exact confirmed Mainnet generation, preparation and native chain anchor. |
| `GENERATION_CUSTOMER_DB_PATH`, `GENERATION_OPERATIONS_DB_PATH`, `VAULT_REGISTRY_PATH` | Existing, generation-bound Mainnet registration and owner records. |
| `GENERATION_INDEX_DB_PATH`, `VERIFIED_HOLDER_GIFT_DB_PATH` | Separate absolute paths for this process's native index and private durable gift journal. Provision their parent directories and retain both across restarts. |
| `PAYMENT_PURCHASE_DB_PATH`, `VERIFIED_HOLDER_GIFT_PURCHASE_JOURNALS` | The current purchase journal and a JSON list of every active or independently retained purchase/recovery journal. The list must include the current journal, contain 1–16 distinct existing absolute paths, and have no aliases to the service's other stores. |
| `VAULT_SESSION_JWT_SECRET`, `VAULT_SESSION_COOKIE_PATH`, `VAULT_SESSION_COOKIE_SECURE`, `GENERATION_CUSTOMER_PUBLIC_ORIGIN` | Existing protected Mainnet owner-session secret, `/protocol-api/mainnet/customer`, `true`, `https://solslot.com`. |
| `CHIA_PRIMARY_REQUIRED`, `CHIA_PRIMARY_URL`, `CHIA_PRIMARY_CA_CERT_PATH`, `CHIA_PRIMARY_CLIENT_CERT_PATH`, `CHIA_PRIMARY_CLIENT_KEY_PATH` | `true` and the enrolled certificate-authenticated synchronized Mainnet node. Reads, admission and submission all use this exact primary. |

Keep registration-only, identity-only, token-only, founder-only, admin-only, alpha-write, identity-issuance, primary-purchase, generation-execution, generation-launch, minting, generic fee-funding and token-send authority off in this process. The gift profile rejects these combinations, and the generic API refuses the dedicated gift profile.

Startup reconstructs the generation using native evidence, verifies the node's Mainnet identity and signing domain, and opens existing registration records. The gift journal records its exact network and generation before accepting a request. A Testnet or unbound database cannot be relabeled as Mainnet gift history.

### Purchase and recovery evidence

The operator must establish complete purchase/recovery journal coverage for the selected generation. Every configured journal must already contain the `deployment_generation_binding` for that Mainnet generation and the retained `vault_card_orders` schema. The service opens these files read-only and does not create, migrate, or manufacture empty purchase evidence.

Missing files, duplicate files or hard links, foreign generation/network markers, malformed retained deed coordinates, unreadable SQLite state, or bounded-query interruption make new gifts unavailable. Any retained order naming a deed excludes that deed from this native-only flow, regardless of its payment/recovery status. The checks run again immediately before broadcast. Database scans have bounded query time and run outside the request event loop.

## Public route and browser contract

Proxy only `/protocol-api/mainnet/customer/vaults/<launcher>/deed-gifts` and its exact descendants below, preserving `/customer/vaults/...` downstream, the original Host, origin and owner/XSRF cookies. Both launcher and operation IDs are lowercase `0x` plus 64 hexadecimal digits. Do not reroute registration, holdings, identity, token or administrator traffic to this process.

| Downstream suffix under `/customer/vaults/{launcher}/deed-gifts` | Method | Body |
| --- | --- | --- |
| Base path | GET | History and current availability |
| Base path | POST | `{recipientVaultId, deedId, requestKey}` |
| `/{operation}` | GET | Original review and current receipt |
| `/{operation}/export` | GET | Exact retained completed gift, when both signatures exist |
| `/{operation}/signatures` | POST | `{aggregateSignature}` with one 96-byte BLS aggregate encoded as `0x` hex |
| `/{operation}/decline` | POST | `{}`; only a participant who has not signed may decline an unsigned gift |
| `/{operation}/submit` | POST | `{}`; explicit submission of the retained completed bundle |

The browser first obtains its Mainnet XSRF cookies through the existing registration profile GET. Every gift mutation requires the exact same origin, issued XSRF cookies/header, and the current owner cookie. A bearer header alone does not authorize Mainnet gift routes.

Generate a `requestKey` once for each explicit create intent, persist it before sending the POST, and reuse it for recovery. Keys contain 12–96 ASCII letters, digits, `_` or `-`. Reusing a key with a different recipient or deed is rejected. Reusing the original key returns the original operation, including after expiry; a new review requires a new explicit key.

Status preserves the Testnet gift shape: `id`, `state`, `summary`, `role`, `senderSigned`, `recipientSigned`, `confirmationHeight`, and an optional `wallet_request`. It also returns top-level `network` and `generationId`. A wallet request contains only that owner's vault spend in `coin_spends`, and the full three-spend review in `all_spends`. The browser must independently bind all of these bytes to the signed-in owner's Mainnet session before requesting a signature.

## Time limits, fees, and recovery

The native gift has an exact **120-second signing window** from the reviewed transaction-block timestamp. The service supports only the zero-fee native gift. If current primary admission requires a nonzero network fee, submission is rejected; the service cannot add a fee coin or sponsor a replacement transaction.

One **105-second** ASGI deadline covers cold owner reconstruction and the operation. Each gift handler also has a 60-second bound. Configure only the Mainnet gift browser route for **110 seconds** and its proxy for **120 seconds**. No browser, proxy, middleware, or handler may automatically retry a mutation.

Creation reserves the sender's vault and deed inputs. The recipient's vault is reserved only after that recipient signs. Native scope and custody are rechecked before each new wallet approval. Individual replies are verified using the Mainnet signature domain. Repeating the same signature returns the retained result; a different reply is rejected. Both signatures and the completed bundle are committed before an explicit submit can reach the node.

Submission first observes the exact retained transaction. A recorded submit attempt and its input reservations survive cancellation, process restart, or an acknowledgement lost after acceptance. Read requests can discover mempool or confirmed status but cannot broadcast. Explicit repeat submission uses only the original bytes and does not push again when the primary already observes them.

Unsigned requests may expire without a chain spend. A fully signed request releases its input reservations only when the primary proves expiry with every input still unspent and absent from pending spends at a consistent native tip. A stale unsigned reader cannot release a bundle that another worker has since sealed. Missing or conflicting evidence does not release those reservations. Confirmed receipts require all exact inputs and outputs in the same block; a previously confirmed receipt whose proof disappears is reported as a conflict.

## Validation scope

Native HTTP regressions execute the original Mainnet vault/deed programs and real identity-bridge ancestry in a private SpendSim, with synthetic enrolled records and issuance projection. They cover wrong-network signatures, two-owner consent, purchase/recovery exclusions, restart, lost acknowledgements, retained exports during pause, expiry/input release, exact submission and confirmed output readback. A separate test starts the actual isolated service over a complete native generation index and restores an existing owner-registration cookie without funding or issuer authority.

These source tests do not activate a production process or establish production journal coverage. Release readback must verify the coordinated browser, exact proxy routes, generation/purchase pins, native node and private service journal before enabling gifts.
