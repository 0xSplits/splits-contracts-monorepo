# Known issues and design decisions

This file lists behavior of Splits' treasury contracts ([packages/smart-vaults](./packages/smart-vaults) and
[packages/smart-vault-modules](./packages/smart-vault-modules)) that we already know about. Some of it is by design, and
some of it is a limit we accept. Every finding in the [audit reports](./audits) is a known issue too, including the ones
marked acknowledged.

Nothing listed here is eligible for a reward under the [bug bounty](./SECURITY.md), and we may not reply to reports
about it.

If you can turn an item below into a loss or freeze of funds without the conditions the item describes, that is a new
finding. Report it, and say which item it builds on.

## Trust assumptions

- **A vault trusts its owner and its signers.** The owner can upgrade the vault and call `execute` directly. Signers who
  together meet the threshold can make any call from the vault, including calls that change its signers, modules and
  fallback handlers. A report is not a vulnerability if it needs the owner, or enough signers to meet the threshold, to
  act against the vault.
- **A vault trusts what it enables.** A module can make any call from the vault. A fallback handler is called by the
  vault, so it sees the vault as `msg.sender` and not the original caller, and it does not receive `msg.value`. A new
  implementation replaces all of the vault's code.
- **Signers must check what they sign.** A signature over a Merkle root approves every operation in the tree, on every
  vault and network the tree covers. The contract cannot show a signer what a tree contains. The software that asks for
  the signature has to.

## Smart vaults

- **The same key can hold more than one signer index.** Each index counts toward the threshold, so a key at two indices
  can supply two of the required signatures. The contract does not check whether two signers are the same key, or are
  controlled by the same person. See [MultiSigner](./packages/smart-vaults/docs/contracts.md#multisigner).
- **The last signer chooses the gas price and the paymaster.** When the threshold is above 1, the earlier signers
  approve the sender, nonce and call data, and upper limits for the priority fee, the gas limits and the paymaster
  address. They do not approve `maxFeePerGas`, whether a paymaster is used at all, or the paymaster data after its gas
  limits. See [Light User Operation](./packages/smart-vaults/README.md#light-user-operation) and finding 3.1.1 in the
  first audit.
- **Signed operations do not expire.** `validateUserOp` returns no time range, so a fully signed operation stays valid
  until its nonce is used. A signature names a signer index, not a version of the signer set, so an unused signature
  becomes valid again if the same signer is put back at the same index or the threshold is restored. Only the exact
  operation the signers approved can run.
- **`initialize` has no once-only guard.** It checks only that the caller is `FACTORY`, the address that deployed the
  implementation. `SmartVaultFactory` calls `initialize` when it creates a vault and cannot call it on a vault that
  already exists, so vaults on the canonical implementation are not affected. After an upgrade, the `FACTORY` of the new
  implementation could call `initialize` on the vault and replace its owner and signers. Only upgrade a vault to an
  implementation whose `FACTORY` is a contract that, like `SmartVaultFactory`, initializes only the vaults it creates.
- **Calls do not check return values.** `execute` and `executeBatch` revert when a call reverts. They do not decode the
  data a call returns, so a token that returns `false` instead of reverting counts as a successful call.

## Auto Earn modules

- **Anyone can call `enroll` and `deposit`.** Once a Treasury enables `AutoEarnEnrollerModule`, anyone can call `enroll`
  for the Treasury or for any vault the Treasury owns, including vaults created later. Once a vault has `AutoEarnModule`
  enabled, anyone can call `deposit` for it at any time. A deposit moves the vault's full balance of the asset into the
  earn vault, and the vault itself receives the shares.
- **Turning auto earn off takes two steps.** Disabling the enroller on the Treasury stops new enrollments, but it does
  not remove `AutoEarnModule` from vaults that already have it. While the enroller is still enabled, anyone can enroll a
  vault again after `AutoEarnModule` is disabled on it.
- **A deposit moves the full balance or nothing.** `deposit` reverts if the earn vault does not accept the full amount,
  for example when it is paused or at its cap. No funds move.
