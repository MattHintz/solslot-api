# Mainnet collection valuation operator handoff

The private desk's receipt identifies a publication package and a separate holder package. The operator can review or export the exact fully authorized Chia transaction from the desk host using the same environment, pinned generation, configured valuation digest, explicitly enabled holder reviews and existing consent and holder journals. The command prints the bundle ID, native cost, observed peak and reviewed zero fee. Without an output path it produces only that receipt.

```bash
python -m solslot_api.mainnet_valuation_export open --publication "$PUBLICATION" --ballot "$HOLDER_PACKAGE"
python -m solslot_api.mainnet_valuation_export open --publication "$PUBLICATION" --ballot "$HOLDER_PACKAGE" --output "$PRIVATE_OUTPUT"
```

The optional output is a fully signed Chia SpendBundle at a new mode-0600 path. An authorized operator can review this file in their own submission workflow. Anyone who obtains these bytes can relay them within the approved time window. Keep them on the private host. The command only reads the network. A receipt with `submitted: false` records the handoff, and the private desk reports the confirmed stage after the transaction lands.

| Command | Required confirmed state | Result |
| --- | --- | --- |
| `open` with a holder package | Two current publication approvals and the chosen holders' independent signatures on eligible, unspent Mainnet coins | Opens the exact proposal and creates its clock coin |
| `anchor` with the publication only | The matching proposal is open on chain and its clock coin is confirmed and unspent | Uses the clock coin's native birth timestamp to anchor the voting window |
| `cast` with another holder package | Anchored vote active and eligible holder has signed the exact remaining coin | Adds its weight to this vote |
| `finalize` with the publication only | The anchored voting deadline has elapsed on chain | Records the vote result; the valuation desk reads the confirmed outcome |

Replace `open` with the required command and supply `--ballot` only for `open` and `cast`. Each step uses a new private output path. Re-running preflight checks the chain again. A changed or pending input, stale node, wrong network, expired signature, unelapsed time lock or positive current required fee prevents export. The command has no fee override. The node receives only the native cost and coin IDs for fee and mempool checks. A zero-cost quote in mojos cannot guarantee that a farmer will include a zero-fee bundle.

Finalization records approval or rejection on chain. Applying the approved collection statute and unlocking holdings are subsequent protocol operations.
