# Historical Solslot V2 Testnet11 Genesis

This page records the RC27.36 Testnet11 exercise. Solslot Mainnet Genesis confirmed on December 7, 2026 at [Chia block 9,680,247](https://xchplorer.com/blocks/height/9680247#tx-1). The [Mainnet deployment record](https://github.com/MattHintz/solslot-protocol/blob/main/docs/MAINNET.md) provides the production chain coordinates, token IDs and customer journey.

## Archived Testnet11 release

| Item | Historical value |
| --- | --- |
| Network | Chia Testnet11 and Ethereum Sepolia |
| Release ID | `solslot-v2-alpha-rc27.36-20260824` |
| Release branch | `release/testnet-alpha-rc27.36-20260824` |
| Classification | Test only |
| Reviewed artifacts | `schemaVersion: 4`, `sourceManifestVersion: 4`, `protocolVersion: "solslot-v2-rc23"` |
| Recorded components | SGT, pool V3, SmartDeed V2, governance, protocol Statutes, property registry, and retired-coordinate denylist |

The exercise preserved one approved spend bundle. A fresh owner-plus-one signed approval applied to only that exact preserved bundle. The historical rule was to never build or submit a replacement after an ambiguous submission. Final confirmation used a synced local primary Chia node.

## Historical closeout checks

The isolated Testnet ceremony recorded `SOLSLOT_CEREMONY_MODE_ENABLED=true` and `SOLSLOT_ALPHA_WRITES_ENABLED=true`, with `SOLSLOT_MINTING_ENABLED=false`. The finalization checklist item was “Write `bootstrap_manifest_v2.json` last”.

The Testnet checklist required a fresh EVM vault and a fresh BLS vault. Each exercise included a zkPassport proof and Coinset confirmation. “Attempt replay” was a separate checklist item for the proof and transaction records. These were Testnet checks for that release.
