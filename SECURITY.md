# Security

Splits pays rewards for critical and high severity bugs in its treasury contracts and in the Splits app, when the report
comes with a proof of concept that runs. Where to report a vulnerability depends on what it affects:

- **Treasury contracts and the Splits app:** Check the four points under [Before you report](#before-you-report), then
  follow [How to report](#how-to-report).
- **Protocol contracts (including Splits v2):** If funds could be stolen or frozen, report the issue privately to
  [SEAL 911 on Telegram](https://t.me/seal_911_bot). Do not disclose it publicly. Splits offers no protocol bounty.

The [audit reports](./audits) for the contracts in this repo are in the `audits` folder.

## Bug Bounty

### Before you report

Check these four points before you send a report:

1. **It is not a known issue.** Read [KNOWN_ISSUES.md](./KNOWN_ISSUES.md) and the [audit reports](./audits). They list
   the trust assumptions and design decisions of the treasury contracts. Nothing listed there is eligible for a reward.
2. **It has a proof of concept that runs and shows the damage.** For a contract, send a Foundry test that runs against
   the deployed code, on a fork of a network the contract is deployed on. The test must show an attacker taking funds
   from a vault, or leaving funds in a vault that its owner and signers can no longer move. The attacker must not be the
   vault's owner, and must not control enough signers to meet its threshold. For the app, send steps that we can repeat
   with accounts of our own. A model of our code written in another language is not a proof of concept.
3. **It is critical or high severity.** Medium, low and informational findings are not eligible for a reward.
4. **You are sending it once, in one email.** Put each vulnerability in one complete email. Do not split a report across
   emails, and do not send the same vulnerability again in different words.

You may use AI tools to find and write up a bug. Run the proof of concept yourself, and confirm that it does what the
report says, before you send it.

We read every report, and we reply to the ones that meet these four points. We might not reply to the others, or to
questions that this policy answers. We may stop reading reports from a sender who repeatedly ignores these points.

### Scope

The Splits Bug Bounty (the "Program") started on September 1, 2025. It covers:

- **Treasury contracts:** [packages/smart-vaults](./packages/smart-vaults) and
  [packages/smart-vault-modules](./packages/smart-vault-modules) in this repo, as deployed. Deployed addresses are in
  each package's `deployments` folder. The Program covers bugs that let an attacker take funds from a deployed vault, or
  leave funds in a vault that its owner and signers can no longer move.
- **The Splits app at [app.splits.org](https://app.splits.org) and its API:** critical and high severity bugs, such as
  taking over another user's account, moving funds without the approvals an account requires, or reading another user's
  private data.

We use [Immunefi's severity scale](https://immunefi.com/immunefi-vulnerability-severity-classification-system-v2-3/) as
a guide. This policy, not that scale, decides what the Program covers, and we decide the severity of each report.

The Program does NOT cover the following:

- As of December 2026, the Splits protocol contracts, including Splits v2 in [packages/splits-v2](./packages/splits-v2).
  See the [protocol reporting instructions](https://github.com/0xSplits/protocol#security).
- Anything listed in [KNOWN_ISSUES.md](./KNOWN_ISSUES.md) or in the [audit reports](./audits).
- Bugs that need a vault's owner, or enough signers to meet its threshold, to act against the vault. Examples are
  approving a malicious upgrade, module, fallback handler or signer change, and signing an operation that the app
  displayed correctly.
- Code that is not deployed, such as unmerged pull requests and branches, unless we decide otherwise.
- Code located in the `test` or `script` directory of any package.
- External code in `node_modules`, except for code that is explicitly used by a deployed contract located in a
  `packages/*/src` directory.
- Contract deployments on test networks, such as Sepolia.
- Bugs in third-party contracts or platforms interacting with our contracts.
- Previously reported or discovered vulnerabilities in contracts built by third parties on our contracts.
- App reports that do not show real harm to an account that is not yours. Examples are missing security headers,
  clickjacking, missing rate limits, open redirects, account enumeration, version disclosure, CORS settings, email
  settings (SPF, DKIM, DMARC), self-XSS, session and password rules, keys or IDs that are meant to be public, and the
  output of automated scanners.
- Staging and preview sites, services run by third parties, and data that is public by design, such as onchain data and
  account addresses.

Vulnerabilities contingent upon the occurrence of any of the following also are outside the scope of this Program:

- Network failure
- Bugs requiring unreasonable amounts of compute (i.e. brute-forced hash collisions)
- DDoS attacks
- Spamming
- Phishing
- Social engineering attacks
- Private key leaks
- Automated tools (Github Actions, etc.)
- Compromise or misuse of third party systems or services

### Testing

- Test contract bugs on a local fork. Do not run an exploit on a live network.
- Test the app only with accounts and workspaces you created yourself. To show a bug that crosses accounts, use a second
  account of your own.
- Do not access other users' data, run automated scanners against our sites, test staging or preview sites, or send
  requests that email or message other people.

### Rewards

The Splits team decides the severity of each report and the amount of each reward. The largest reward is $50,000, for a
critical bug. There is no reward table and no minimum reward.

- Rewards are paid in USDC on Base or Optimism, to an address you give us.
- You do not need to send identity documents to be paid. We may ask you to confirm that you meet the rules under
  [Eligibility](#eligibility).
- You can take part from any country, unless the sanctions rule under [Eligibility](#eligibility) applies to you.

### How to report

Send reports about the treasury contracts and the Splits app only to [security@splits.org](mailto:security@splits.org).
Use the [vulnerability report template](./VULNERABILITY_REPORT_TEMPLATE.md), and keep the report short. We need the
affected contract or page, the impact in one sentence, and a proof of concept that we can run.

The vulnerability must not be disclosed publicly or to any other person, entity or email address before Splits has been
notified, has fixed the issue, and has granted permission for public disclosure. Report the vulnerability as soon as you
have a working proof of concept.

If your report leads to a fix and you kept it confidential until then, we may credit you publicly, if you want.

### Eligibility

To qualify for a reward under this Program, you must adhere to the following criteria:

- Identify a previously unreported, non-public vulnerability that is within the scope of this Program.
- The vulnerability must be distinct from the issues covered in the previous audits and in
  [KNOWN_ISSUES.md](./KNOWN_ISSUES.md).
- Be the first to report the unique vulnerability to [security@splits.org](mailto:security@splits.org) in accordance
  with the reporting requirements specified above. If more than one person reports the same vulnerability, only the
  first report that meets this policy is eligible. If such reports arrive close together, we may share one reward
  between them.
- Provide sufficient information to enable our engineers to reproduce and fix the vulnerability.
- Not engage in any unlawful conduct when disclosing the bug, including through threats, demands, or any other coercive
  tactics.
- Avoid exploiting the vulnerability in any manner, such as making it public or profiting from it (aside from the reward
  offered under this Program).
- Make a genuine effort to prevent privacy violations, data destruction, and any interruption or degradation of our
  services.
- Submit only one vulnerability per submission, unless chaining vulnerabilities is necessary to demonstrate the impact
  of any of them.
- Do not submit a vulnerability that stems from an underlying issue for which a reward has already been paid under this
  Program.
- You must not be a current or former employee, vendor, or contractor, or an employee of any of our vendors or
  contractors.
- You must not be subject to US sanctions or reside in a US-embargoed country.
- Be at least 18 years old, or if younger, submit the vulnerability with the consent of a parent or guardian.

### Other Terms

By submitting your report, you grant Splits Protocols, Inc. any and all rights, including intellectual property rights,
needed to validate, mitigate, and disclose the vulnerability. All reward decisions, including eligibility for and
amounts of the rewards and the manner in which such rewards will be paid, are made at our sole discretion.

The terms and conditions of this Program may be altered at any time.

### Acknowledgements

This security policy was inspired by and adapted from Sablier Labs.
