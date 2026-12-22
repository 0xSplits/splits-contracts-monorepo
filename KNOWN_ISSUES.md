# Known issues and design decisions

Do not report anything on this list, or its direct result (for example, a vault paying more for gas because the last
signer raised `maxFeePerGas`). It is not eligible for a reward under the [bug bounty](./SECURITY.md), and we might not
reply.

This file lists behavior of Splits' treasury contracts that we already know about. Some of it is by design, and some of
it is a limitation we accept. The treasury contracts are the smart vaults in
[packages/smart-vaults](./packages/smart-vaults) (a vault is an onchain account) and their modules in
[packages/smart-vault-modules](./packages/smart-vault-modules). Every finding in the [audit reports](./audits) is
already known too, whether it was fixed or acknowledged. A fixed finding that can still be exploited in the deployed
code is not a known issue.

A report is still eligible if a listed behavior is only one step of an attack that takes or freezes funds through a flaw
that is not listed here, and the attack does not need the vault's owner, or enough of its signers to meet the threshold,
to act against the vault. Say in the report which item it is close to and how it differs.

## Trust assumptions

- **A vault trusts its owner and its signers.** The owner can upgrade the vault and call `execute` directly. Signers who
  together meet the threshold can make any call from the vault, including calls that change its signers, modules and
  fallback handlers. While a vault has an owner other than itself, its signers and modules cannot upgrade it or change
  its owner. A vault whose owner is `address(0)` is its own owner, so enough of its signers to meet the threshold, and
  its modules, hold the owner's powers too.
- **A vault trusts what it enables.** A module can make any call from the vault. A fallback handler is called by the
  vault, so it sees the vault as `msg.sender` and not the original caller, and it does not receive `msg.value`. A new
  implementation replaces all of the vault's code. This is about what a vault chooses to enable. A bug in one of the
  modules in [packages/smart-vault-modules](./packages/smart-vault-modules) that lets anyone else move or freeze a
  vault's funds is in scope, including on a vault whose owner is `address(0)`.
- **Signers must check what they sign.** A signature over a Merkle root approves every operation in the tree, on every
  vault and network the tree covers. The contract cannot show a signer what a tree contains. The software that asks for
  the signature has to.

## Smart vaults

- **The same key can hold more than one signer index.** Each index counts toward the threshold, so a key at two indices
  can supply two of the required signatures. The contract does not check whether two signers are the same key, or are
  controlled by the same person. See [MultiSigner](./packages/smart-vaults/docs/contracts.md#multisigner).
- **The last signer sets the final gas values and can remove the paymaster.** When more than one signature is required,
  the earlier signers approve the sender, nonce and call data, an upper limit for the priority fee and for each gas
  limit, and the one paymaster that may be used. They do not approve `maxFeePerGas`, whether that paymaster is used or
  the vault pays its own gas, or the paymaster data after its two gas limits. So the last signer can make the vault pay
  more for gas than the earlier signers expected. The last signer cannot use a different paymaster. See
  [Gas Validation](./packages/smart-vaults/docs/contracts.md#gas-validation) and finding 3.1.1 in the first audit.
- **Signed operations do not expire.** `validateUserOp` returns no time range, so a fully signed operation stays valid
  until its nonce is used. A signature is tied to the signer's key, not to an index or a version of the signer set. An
  unused signature becomes valid again if the same key is added back at any index, or if the threshold returns to a
  value the signatures meet. The sender, nonce and call data of a signed operation cannot change. Only the fields in the
  item above can, and `initCode`, which the sender address fixes.
- **The data that carries each signature is not signed.** Whoever submits an operation can change the signer index given
  for a signature, the order of the earlier signatures, and how each signature is encoded. The nonce stops an operation
  from running twice.
- **`initialize` can be called more than once.** It checks only that the caller is `FACTORY`, the address that deployed
  the implementation. `SmartVaultFactory` calls `initialize` when it creates a vault and cannot call it on a vault that
  already exists, so vaults on the implementation that `SmartVaultFactory` deploys are not affected. After an upgrade,
  the `FACTORY` of the new implementation could call `initialize` on the vault and overwrite its owner, threshold and
  signers. See [UUPS Upgradeability](./packages/smart-vaults/docs/contracts.md#uups-upgradeability) for which
  implementations are safe to upgrade to.
- **Calls do not check return values.** `execute` and `executeBatch` revert when a call reverts. They do not decode the
  data a call returns, so a token that returns `false` instead of reverting counts as a successful call. A call to an
  address with no code also succeeds.
- **Passkey signatures do not require user verification.**
- **A signer stored as an address can be a contract.** Such a signer signs through ERC-1271.
- **Networks differ.** Where the RIP-7212 precompile is missing, passkey signatures are checked by a Solidity library,
  which costs more gas. Gas costs, missing precompiles and a network's native token are not eligible unless funds are
  lost or frozen in a vault on that network.

## Auto Earn modules

In this section, a Treasury is a workspace's main smart vault, which owns the workspace's other smart vaults. The earn
vault is the ERC-4626 vault that `AutoEarnModule` deposits into.

- **Anyone can call `enroll` and `deposit`.** Once a Treasury enables `AutoEarnEnrollerModule`, anyone can call `enroll`
  for the Treasury or for any smart vault the Treasury owns, including ones created later. Once a smart vault has
  `AutoEarnModule` enabled, anyone can call `deposit` for it at any time. A deposit moves the smart vault's full balance
  of the asset into the earn vault, and the smart vault itself receives the shares.
- **Disabling the enroller does not remove `AutoEarnModule`.** Disabling the enroller on the Treasury stops new
  enrollments. Smart vaults that already have `AutoEarnModule` keep it until it is disabled on each of them. While the
  enroller is still enabled, anyone can enroll a smart vault again after `AutoEarnModule` is disabled on it.
- **A deposit moves the full balance or nothing.** If the earn vault's `deposit` call reverts, for example when it is
  paused or at its cap, the whole call reverts, including the approval. No funds move.
