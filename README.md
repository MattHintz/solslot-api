# Solslot API

The Solslot API coordinates vault registration, identity credentials, protocol records and payment fulfillment. Chia confirms the on-chain results for the relevant network and deployment.

## Chia Mainnet

Solslot Mainnet Genesis confirmed on December 7, 2026 at [Chia block 9,680,247](https://xchplorer.com/blocks/height/9680247#tx-1). The [Mainnet deployment record](https://github.com/MattHintz/solslot-protocol/blob/main/docs/MAINNET.md) lists the confirmed pool and token coordinates, the customer journey, and the launch status. **Vault Connect**, property documents and current purchase availability are available through the [customer site](https://solslot.com/).

Genesis established the protocol identities and initial token state. Public vault enrollment, private identity verification, property issuance and delivery require separate production service checks. A payment provider receipt confirms a payment step. Delivery is confirmed by checking the exact deed output in the receiving Chia vault.

## Source and historical references

- [Protocol puzzles and tests](https://github.com/MattHintz/solslot-protocol)
- [Operator portal](https://github.com/MattHintz/solslot-portal)
- [Historical Testnet11 Genesis](GENESIS_README.md)
- [Historical Testnet11 administrator model](ADMIN_README.md)

The Python package details and pinned dependencies are in [pyproject.toml](pyproject.toml). Use a development environment and the appropriate pinned protocol source when working with this repository.
