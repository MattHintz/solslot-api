# Approved CATs for Testnet11 SOLS batch orders

The market accepts native TXCH independently. CAT acceptance defaults to closed. A CAT in a wallet’s token list or in a bridge catalog does not qualify it to buy SOLS.

## Local policy inputs

The coordinator reuses `SOLSLOT_PAYMENT_ORACLE_ALLOWED_CAT_ASSET_IDS` for exact price-authorized CAT IDs. A separate `SOLSLOT_GENERATION_SOLS_BATCH_CAT_POLICY` JSON object selects the subset reviewed for settlement in this generation. The object requires the network `testnet11`, the current 0x-prefixed lowercase generation ID, and an `assets` array of exact `assetId` and integer `decimals` pairs. The CAT IDs must appear in the existing oracle list. Use Chia CAT identifiers and units. An EVM contract, ticker, SOLS, SGT, or zero ID is invalid.

Each participating delivery validator supplies its own policy and oracle-asset list using the `SOLSLOT_VALIDATOR_` prefix. The coordinator cannot supply either policy in a customer request or validator signing claim. No asset ID, endpoint, credential, or deployment flag is installed by this change.

## Checks before a CAT is usable

- The policy must match the configured generation and the pool generation reconstructed from its Chia anchor.
- Exactly one active governed local route must bind the same asset and generation on both sides and use the configured decimals. Missing, ambiguous, cross-chain, stale-generation or wrong-unit routes cannot qualify.
- The existing price verifier must find a fresh matching testnet CAT/USD round under the deed’s immutable price roster and verify two independent signatures. Signing a price does not select an asset for settlement.
- Original buyer offers, input signatures and availability, eligible inventory, fee statutes, reserve deposit and buyer distribution are still reconstructed at settlement. Coordinator and validators apply the same policy independently, including for direct submissions of a saved claim. No market or funded operation is enabled by adding these configuration fields.

The settings are installed only after a deployment decision identifies the exact CAT, generation, route and price instrument. Removing a policy closes that CAT to new reconstructed settlements. Preserve and reconcile operations already signed or submitted.
