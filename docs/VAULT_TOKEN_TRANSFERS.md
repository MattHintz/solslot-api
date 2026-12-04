# Vault payments on Chia Testnet11

The same vault can hold ordinary transferable coins and coins governed by a SmartDeed swap. Its total SOLS balance includes both. The amount available to send counts only confirmed coins at the transferable address that have no pending spend or saved input reservation. Existing SOLS held under the pool’s swap rules remain visible as restricted. This candidate does not convert them or change their custody.

### Receive a token

An authenticated request to `GET /customer/vaults/{launcher}/tokens` returns supported assets, a checked block height and hash, the current vault coin, and a receive address when the feature is enabled and the holder’s vault can spend the deposited assets. The caller must use their own enrolled vault session. A native single-member BLS vault can receive ordinary tokens without submitting a fresh ID check. Identity verification still applies to every SmartDeed transfer. The original generation, the V2 vault and the paid-resale vault each have a separately checked native program. The confirmed pool must pin the same program as the enrolled wallet. The account reader follows the vault's launcher, parent and current singleton, and withholds a deposit address on an unsupported combination. A receive address remains stable through that vault's authorized singleton transitions. These read capabilities cannot create a new vault or convert an existing one.

The `txch1` address encodes the vault’s **inner** puzzle hash. A payer chooses the token in their wallet and pastes this address. For a CAT, the wallet wraps the address in the CAT program for that asset ID. The API also returns the asset-specific outer puzzle hash so a client can check both hashes. Sending native TXCH to a CAT’s outer puzzle hash does not create that CAT. The sender should never paste a singleton coin ID, a SmartDeed launcher, or a legacy swap-custody hash as a payment address.

`assets[].balanceMojos`, `spendableMojos`, `restrictedMojos` and `pendingMojos` are decimal strings. `recentDeposits` contains up to 32 confirmed output records, including receipts discovered independently of the Solslot website. Each record has `coinId`, `assetId`, `amountMojos`, `confirmedHeight` and `kind`. Known change from a confirmed local transfer is marked `change`. Other outputs may also be the wallet’s change when it was created outside the site. Discovery checks at most 512 current coins per asset and considers a window of 4,608 blocks for spent historical outputs. `historyLimited` signals an incomplete history. Large or inconsistent current inventories cannot silently become a zero balance.

### Review, sign and follow a payment

Every endpoint below lives under `/customer/vaults/{launcher}/tokens`. The service accepts the current generation and the current vault owner only. The web gateway ordinarily adds its own deployment prefix.

| Request | Result |
| --- | --- |
| `POST /transfers` | Send `assetId`, `toAddress`, `amountMojos`, `feeMojos` and a client-generated `requestId`. The service selects actual eligible inputs and saves the complete unsigned transaction. Reusing the same key and terms returns the saved payment. A different destination or amount with the same key is rejected. |
| `GET /transfers/{id}` | Retrieve the saved review. The server reconciles signed payments against the primary node and every expected input spend and output coin. Reading never broadcasts. |
| `POST /transfers/{id}/signatures` | Send one `aggregatedSignature` as 96 bytes of 0x-prefixed hex. The service validates the saved exact spend and network conditions, then stores that signature. |
| `GET /transfers/{id}/portable` | Export the checked unsigned review or the complete signed Chia spend bundle. Signed bytes can be checked and submitted through an independent Chia node before their deadline. A completed payment bundle is different from a trade offer that another person must take. |
| `POST /transfers/{id}/submit` | Send an empty object to submit the already signed bytes. A confirmed network observation and an uncertain response have different states. |
| `GET /transfers` | Read up to 32 recent saved transfers for this owner, vault and deployment. Open a receipt to recheck its current network status. |

The review lists the source and destination addresses, fee, recipient coin, wallet change, current vault coin, canonical input rows, all expected output IDs, checked block height and expiry. Its wallet method is `chia_signCoinSpends` with `partialSign: false`. Before opening a wallet, an independent client should decode the exact Chia spends and compare every input, asset, output, fee, change, vault key and timestamp with the approved review. `transferId` is the SHA-256 of the complete unsigned bundle bytes. `operationHash` is the native authorization digest. The final signed bundle has its own `spendBundleId`.

Amounts in the exported HTTP JSON are specified as **decimal strings**, including the amounts inside coins. Convert with exact uint64 integers at a native RPC boundary that requires numeric JSON. Never round these through a JavaScript Number. The wallet review is valid for 120 seconds from the accepted node timestamp. Signatures are retained across restarts. If a push response is lost, `submission_pending` means the exact signed bytes may have reached the node. Opening its receipt or resubmitting those same bytes is safe. `submitted` requires a matching network observation. `confirmed` requires all expected outputs at one block and the original input spends. A prior confirmation that cannot be reverified after a reorganization is reported as unavailable.

### Deployment boundaries

These routes begin closed. No live transaction, key, wallet pairing, public mint or fee sponsor is needed to run the supplied integration tests. A rollout must include the matching protocol package with the fungible payment program, the two primary-node history/mempool operations, an authenticated current Testnet11 runtime, owner-only routes and a private persistent transfer journal included in backup and restore. The actual site and node do not change when the local candidate is built.

* `SOLSLOT_VAULT_TOKEN_SENDS_ENABLED` defaults to false. New signatures and broadcasts also require the existing alpha-write controls. With sending disabled, holdings and saved receipts remain readable but every receive address is withheld, including for native BLS vaults.
* Native TXCH and the SOLS TAIL from the confirmed pool rules are recognized. `SOLSLOT_VAULT_TOKEN_CATS` maps additionally approved 0x-prefixed 32-byte CAT asset IDs to display symbols. An unrecognized asset or reserved SGT ID cannot be admitted simply by changing its ticker. The default additional map is empty.
* A vault controlled by an EVM owner can authenticate, but its existing on-chain authority does not support this form of fungible payment. The API withholds both the deposit address and the send action. It does not ask an operator to impersonate a wallet. Fresh SmartDeed receipts and actual wallet compatibility are separate features.

Run the tests with `SOLSLOT_PROTOCOL_CHECKOUT` pointing to the matching protocol source and `PYTHON` pointing to an interpreter with both projects' test requirements. Run `api/scripts/test_vault_tokens.sh` from this workspace, or `scripts/test_vault_tokens.sh` from the API checkout. It starts an isolated simulator with Testnet11 consensus settings and synthetic holders. It does not contact the live site.
