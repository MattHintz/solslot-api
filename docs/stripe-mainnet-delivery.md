# Running the Stripe SmartDeed delivery service

Use the existing hosted Stripe Checkout, order journal, independent validators and Key of Solomon (KOS). A paid receipt and delivery to the buyer are distinct events. The two deeds are delivered only when their expected successor coins confirm at the vault recorded in the original order.

## Before accepting real cards

Use the signed production genesis and issued collection as the source of network, roster and inventory. The generic worker at this revision still uses the Testnet write guard. The production reader here checks evidence and does not enroll a validator, issue a deed, start a worker or authorize spending. Do not loosen the staging gate to enable live payments. Connect the production checkout and sender to the production roster, sync the mainnet node, check the two current deed coins, and verify private sender and validator health before offering a Stripe session. Keep existing bank recovery separate.

Configure the live webhook destination and verify receipt of an authentic event in the intended account and environment. Use separate read-only credentials for each validator. Keep credential values outside source control. A reachable HTTPS endpoint alone cannot establish that it processes a notification.

## During operation

Run the existing delivery worker under the host service manager, enabled across reboots with automatic restart after failure and durable order and sender journals. Keep the original order and payment IDs on webhook retries. Use the immutable signed bundle to reconcile a previous send. The receipt step and the deed transfer have separate identifiers in KOS. Continue reconciliation of accepted payments when new sales pause. A buyer should never have to pay again to recover a paid order.

Monitor the last successful poll and the age of journaled paid deliveries separately. The operator command below makes a read-only query and emits aggregate counts. It exposes no buyer data. Set the alert age to the operating team's delivery target in seconds.

```sh
python scripts/check_stripe_rehearsal_ceiling.py delivery-backlog --delivery-db "$DELIVERY_DB" --generation "$GENERATION_ID" --alert-after-seconds "$ALERT_AGE_SECONDS"
```

Exit 0 means no journaled Stripe deed delivery exceeds that threshold or needs manual review. Exit 1 means an operator should reconcile a delivery. Exit 2 signals an unreadable or unbound journal or invalid inputs. An empty queue says nothing about worker liveness. Compare against webhook intake and independent Stripe payment observations to catch paid events that never reached the delivery journal. Monitor node sync, validator quorum, KOS health, webhook failures, credential expiry and restore freshness on the same host monitoring system.

If a delivery stalls, identify the original purchase and check both expected successor coins in the buyer’s specified vault before resubmission or refund. Resolve discrepancies against the Stripe record and the chain. Preserve both journals. On rollback stop accepting new payments and keep reconciliation running for every accepted payment.
