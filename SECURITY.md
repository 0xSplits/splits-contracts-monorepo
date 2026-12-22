# Security

Ensuring the security of the Splits Ecosystem is our utmost priority. We have invested a significant amount of time and
money into designing, testing, and auditing our contracts to maximize their safety and reliability. However, we
recognize security is an ongoing process. Where to report a vulnerability depends on what it affects:

- **Treasury contracts and the Splits app:** Read [Before you report](#before-you-report), then follow the
  [disclosure instructions](#disclosure) below.
- **Protocol contracts (including Splits v2):** If funds could be stolen or frozen, report the issue privately to
  [SEAL 911 on Telegram](https://t.me/seal_911_bot). Do not disclose it publicly. Splits offers no protocol bounty.

## Bug Bounty

### Overview

The Splits Bug Bounty (the "Program") rewards the responsible disclosure of
[critical and high severity bugs](https://immunefi.com/immunefi-vulnerability-severity-classification-system-v2-3/). It
has covered the [Splits contracts monorepo](https://github.com/0xSplits/splits-contracts-monorepo) since September
1, 2025.

The Program covers:

- Splits' treasury contracts in this repo: [packages/smart-vaults](./packages/smart-vaults) and
  [packages/smart-vault-modules](./packages/smart-vault-modules). Deployed addresses are in each package's `deployments`
  folder.
- The Splits app at [app.splits.org](https://app.splits.org) and its API.

As of December 2026, it does not cover the Splits protocol contracts, including Splits v2 in
[packages/splits-v2](./packages/splits-v2) (see [Scope](#scope)).

### Before you report

Check these four things before you send a report:

1. **It is not a known issue.** Read [KNOWN_ISSUES.md](./KNOWN_ISSUES.md) and the [audit reports](./audits). They list
   the trust assumptions and design decisions of the treasury contracts. Nothing listed there is eligible for a reward.
2. **It has a proof of concept that runs.** For a contract, send a Foundry test that runs against the code in this repo
   or against a fork of a network the contract is deployed on. For the app, send steps we can repeat with our own
   account. A model of our code written in another language is not a proof of concept.
3. **It is critical or high severity.** Medium, low and informational findings are not eligible for a reward.
4. **You are sending it once.** Send one report per vulnerability, and do not send the same vulnerability again in
   different words.

You may use AI tools to find and write up a bug. Run the proof of concept yourself, and confirm that it does what the
report says, before you send it.

We may not reply to a report that does not meet these four points, or to a question that this policy answers.

### Scope

The scope of the Program is limited to:

- **Treasury contracts:** bugs that could cause the loss or freeze of user funds held in a deployed contract.
- **The Splits app and its API:** bugs of the same severity, for example taking over another user's account, moving
  funds without the approvals an account requires, or reading another user's private data.

The Program does NOT cover the following:

- As of December 2026, the Splits protocol contracts, including Splits v2 in [packages/splits-v2](./packages/splits-v2).
  See the [protocol reporting instructions](https://github.com/0xSplits/protocol#security).
- Anything listed in [KNOWN_ISSUES.md](./KNOWN_ISSUES.md) or in the [audit reports](./audits).
- Bugs that need an account's own owner or signers to act against it. Examples are approving a malicious upgrade,
  module, fallback handler or signer change, and signing an operation without checking it.
- Code that is not deployed, such as open or closed pull requests and unmerged branches.
- Code located in the `test` or `script` directory of any package.
- External code in `node_modules`, except for code that is explicitly used by a deployed contract located in a
  `packages/*/src` directory.
- Contract deployments on test networks, such as Sepolia.
- Bugs in third-party contracts or platforms interacting with our contracts.
- Previously reported or discovered vulnerabilities in contracts built by third parties on our contracts.
- Bugs that have already been reported.
- App findings with no demonstrated impact. Examples are missing security headers, clickjacking, missing rate limits,
  open redirects, account enumeration, version disclosure, CORS settings without a working exploit, and the output of
  automated scanners.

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

We may choose to reward a report that falls outside this scope when it helps us protect users. That is rare, and it is
our decision alone.

### Testing

- Test contracts on a local fork, or on vaults you created yourself.
- Test the app only with accounts and workspaces you created yourself.
- Do not access other users' data, run automated scanners against our sites, or send requests that email or message
  other people.

### Rewards

Rewards will be allocated based on the severity of the bug disclosed and will be evaluated and rewarded at the
discretion of the Splits team. For critical bugs that lead to any loss of user funds, rewards of up to $50,000 will be
granted. There is no fixed reward table. Medium, low and informational findings are not eligible for a reward.

- Rewards are paid in USDC on Base or Optimism, to an address you give us.
- We do not ask for identity documents.
- There is no fee or deposit to submit a report.
- There are no country restrictions beyond the sanctions rule under [Eligibility](#eligibility).

### Disclosure

Report vulnerabilities in the treasury contracts and the Splits app only to
[security@splits.org](mailto:security@splits.org).

The vulnerability must not be disclosed publicly or to any other person, entity or email address before Splits has been
notified, has fixed the issue, and has granted permission for public disclosure. Report the vulnerability as soon as you
have a working proof of concept.

A detailed report of a vulnerability increases the likelihood of a reward and may increase the reward amount. Please
provide as much information about the vulnerability as possible, including:

- The conditions on which reproducing the bug is contingent.
- The steps needed to reproduce the bug and a proof of concept that runs.
- The potential implications of the vulnerability being abused.

Use the [vulnerability report template](./VULNERABILITY_REPORT_TEMPLATE.md). Anyone who reports a unique,
previously-unreported vulnerability that results in a change to the code or a configuration change and who keeps such
vulnerability confidential until it has been resolved by our engineers will be recognized publicly for their
contribution if they so choose.

### Eligibility

To qualify for a reward under this Program, you must adhere to the following criteria:

- Identify a previously unreported, non-public vulnerability that is within the scope of this Program.
- The vulnerability must be distinct from the issues covered in the previous audits and in
  [KNOWN_ISSUES.md](./KNOWN_ISSUES.md).
- Be the first to report the unique vulnerability to [security@splits.org](mailto:security@splits.org) in accordance
  with the disclosure requirements specified above. If multiple similar vulnerabilities are reported within a 24-hour
  timeframe, rewards will be split at the discretion of the Splits team.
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
