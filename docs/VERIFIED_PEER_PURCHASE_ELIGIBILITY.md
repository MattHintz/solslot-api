# Purchase eligibility for SmartDeed gifts and resale

The private Testnet services for gifts and paid resale share the same eligibility check. Each requires a verified holder, an eligible Chia vault and current deed custody. A paid sale additionally requires the native sale-capable vault program and the buyer’s signed TXCH payment. Both features are closed by default.

## Which deeds qualify

A SmartDeed that appears in any configured card or bank purchase journal is excluded from these peer flows. This includes paid, delivered, refunded, expired and disputed orders. A payment receipt, successful bank debit or confirmed Chia delivery does not grant permission to resell that deed. This version has no final fiat release record or operator override.

Both services use the existing `verified_holder_gift_purchase_journals` setting, including the primary `payment_purchase_db_path` and every separate recovery journal for the active deployment. The list must match the actual service inventory. Each file is opened read-only. The services check its Testnet generation, the expected table and the deed launcher IDs. Missing, unreadable, inconsistent or malformed data closes new transfers and sales. Do not substitute a new empty database for a missing recovery journal.

## How a paid sale handles a change

New listings, publication and purchase reviews, signed returns that would create a new sale, and executable sale exports require current eligibility. The service filters its public book and checks individual public links. It rechecks the journals immediately before broadcasting a signed purchase, after the node’s fee and admission checks. A retry checks whether the exact transaction is already confirmed or in the mempool before deciding whether it needs another broadcast. New sale permissions do not grant access to anyone’s keys.

A protected deed returns `deed_in_fiat_recovery`. Unavailable records return `purchase_records_unavailable`. Neither response reveals an order reference or a bank customer. The account can still see its own saved receipt and recover a previously observed confirmation. The seller can revoke an existing open offer with the original vault in a signed on-chain cancellation, even with unavailable purchase records. The normal Testnet write and launch gates still apply to a new cancellation broadcast. An already signed cancellation file can be downloaded and submitted independently. It contains no reusable seller consent or executable sale offers. Cancellation takes effect when Chia confirms it.

## When a signed purchase was never confirmed

While a signed purchase could still settle, keep the original receipt. The desk does not prepare a second spend against it. If the buyer's shorter signing deadline has elapsed while the seller's offer is still valid, the seller may request cancellation only after the primary Testnet node establishes all of the following:

- The network is synced. The same tip, height and transaction-block time bracket the input checks.
- The signed transaction itself enforces the reviewed absolute deadline, and the primary chain has reached that time.
- The exact purchase is absent from the mempool and every original input is present, confirmed and unspent.

If any fact is uncertain the desk keeps the receipt and does not authorize a replacement. If both deadlines have passed under the same checks, the desk can close this attempt as expired without submitting anything. It preserves the original signed purchase and its review. The receipt records the block height at which the inputs were observed unspent. This is a historical observation and remains identifiable separately from a later confirmed cancellation. A confirmed cancellation uses the seller's original vault coin, invalidates the seller's earlier consent, and leaves the deed in that seller's vault.

## What an offline offer can prove

On-chain programs enforce the offered payment, vault permissions and transfer of the specific deed. They cannot consult Stripe or company recovery databases. The journal reads and the Chia spend are separate systems. Another service can record a change after the final read. A matched offer already downloaded can be submitted by anyone who holds the exact bytes while its inputs and conditions remain valid. A standalone saved seller authorization can also be used within its signed conditions. A later journal entry stops this website from issuing or relaying a new sale; it cannot revoke a file already released. An already submitted sale and a cancellation can compete for the same coin and only one can confirm. A read status does not settle that race.

Where external enforcement is required, a fiat-origin deed must remain in appropriate restricted custody until the separate release policy is satisfied, or its on-chain transfer conditions must verify an authorized release. There is no such universal release claim here. These local tests use synthetic Chia transactions and disposable payment records. They move no user assets.
