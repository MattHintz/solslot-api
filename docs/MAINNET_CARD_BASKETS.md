# Mainnet card basket validation

The purchase record binds the buyer’s vault, each selected SmartDeed launcher, its original coin, and the expected reserved successor. The startup guard keeps production orders closed. A founder enrollment or a Stripe payment observation provides no authority to start delivery.

## Quantity and cost

For an ordinary mainnet card order, use the existing protocol batch format even for one deed. Each selected original must match the production network, collection, edition, payees and validator roster. Legacy Testnet orders, bank orders and the separately registered Testnet sender retain their original two-deed scope. There are no new routes or credentials.

The protocol can describe up to 100 deeds per batch. A particular transaction may support far fewer. Before presenting a charge, reconstruct the actual selected reservation and a trial delivery using a placeholder payment reference. Both must execute against the pinned protocol at the verified height within Chia’s standard single-transaction budget. These trial spends are unsigned and exclude fee funding. The signed, fee-bearing transaction is checked again during preparation and when restored for retry. Node admission, fee pricing, time locks and later confirmation remain separate checks.

The tests use the compiled V2 inventory puzzles, synthetic keys and a sample $750 per-deed price. They cover quantities 1 through 11 and the larger cases 19, 20 and 21. With those specific inputs, 20 fit before fee funding and 21 exceeded the individual budget. The result is not a customer order limit. Other launches, fee spends, current node rules and the bytes of the actual basket can change the boundary. The compiled V1 fixture fails reservation and is excluded.

The tests also include launcher IDs on either side of the high bit. The pinned protocol already translates the public batch’s byte ordering into the receipt puzzle’s signed-integer ordering. The original purchase commitment remains unchanged.

## Stripe and recovery

Stripe receives one line item per deed. The total and the batch commitment are identical on Checkout and its PaymentIntent. When launcher IDs would exceed Stripe’s metadata value limit, the compact form retains the count and the existing commitment to every deed. Existing two-deed records retain their original metadata. Unknown payments, wrong environments and mismatched commitments continue to fail.

Each deed has its own reserved return fee input. The purchase must also fund a receipt mojo for each deed, plus the receipt and delivery fees. Stripe refunds keep the original order, amount and idempotency key. The return path must inspect every deed before completing. A delivered receipt links each selected launcher to a separate confirmed output in the buyer’s vault.

## Production prerequisites

This change provides no production write admission. The reviewed launch certificate still concerns Testnet. The mainnet founder profile excludes payment writes, and native reservation/recovery still requires the admitted Testnet deployment. To accept a production payment, the launch process must first establish its confirmed mainnet generation and V2 inventory, a signed post-genesis sale authorization, and the verified buyer vault. The delivery service additionally needs an authenticated live Stripe account and callback, matching validator quorum, working Key of Solomon submission, funded fee and return paths, a current synced node and recoverable order history. These offline tests do not establish those facts.
