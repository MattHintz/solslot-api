# Chia network fees for vault transfers

These modules are inactive. They add no HTTP handlers, signer, customer token
authority, background job, migration or production configuration.

## Payment boundaries

Use integer thousandths of a token as the transfer input and millionths for
displaying exact settlement. Identify a route by chain, token contract and Chia
asset ID together. Check the live Warp settings against the configured route.
Reject a changed configuration before any irreversible user action.

| Cost | Deposit | Withdrawal |
| --- | --- | --- |
| EVM gas | Customer, including approval | Customer, including claim |
| Token deduction | Customer | Customer |
| Warp message toll | Customer in ETH | Customer in XCH |
| Wrapped asset backing | Customer supplies one mojo per credited unit | The burn consumes the asset units |
| Additional Chia network fee | Dedicated reserve | Same reserve |

One shared campaign covers at most 1,000 paid actions in both directions
combined. Sponsor at most 2,500,000,000 mojos per action and 2,500,000,000,000
mojos overall. These are ceilings. Pass the verified network fee estimate,
never a user-supplied maximum. A zero fee needs no sponsor reservation.
Never substitute registration or identity coins. Never deduct a shortfall
from customer funds or ask for another deposit to recover a pending claim.

## Integration contract

1. Independently verify the current vault owner and authorization, chain
   evidence, canonical event identity, approved contracts, finality, fees,
   inputs and route. Bind the receiver and the return path to that owner.
   Verify the ability to claim and reserve the budget **before** the customer
   commits on the source chain. A transfer that already started needs a
   durable recovery path even during an outage or after the campaign closes.
2. Provision one journal explicitly on a single durable host, pinned to a
   dedicated reserve and generation. Use private storage, one writer domain,
   and a protected, independently reconciled recovery history. Never reset a
   campaign on restart, key rotation, reorg or deployment. A restored database
   alone cannot prove absence of other submissions.
3. For verified input coins, build the unsigned fee contribution. Require the
   customer spend to announce its message and assert the exact response.
   Independently reconstruct the customer portion and verify all destinations,
   consent, amount, change, trusted fee estimate and expiry. Only then call
   register_plan. The aggregate checks do not authenticate the customer.
4. One successful registration moves the attempt to pending before signing.
   Have the separate signer verify the sealed bundle and all policy inputs.
   A retry reads the original attempt. After any ambiguity, reconcile the
   original signed bytes and canonical receipts. Never repeat signing, release
   a pending input on timeout or allocate a replacement from another budget.
5. Confirm only with independently verified settlement. Expire only unused
   holds. Preserve spent inputs, receipts and recovery records on rollback.
   Stop accepting new transfers if quorum, chain evidence, inventory,
   authorization, storage or reconciliation is unavailable.

Production still requires a validated receiver and recovery path, an admission
system for source events before they exist on-chain, a verified fee reader,
signer isolation, anti-abuse controls and a funded inventory. No tests in this
change access a live wallet or approve production use.
