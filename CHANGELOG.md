# Changelog

Notable changes to the plugin. Versions follow [semantic versioning](https://semver.org/); until 1.0, minor versions may change behaviour.

## 0.2.0

### Added

- `crew verify-profile`: proves that a profile listed as read-only really is, by simulating what its role may do (changes, secret reads, shells, data reads). `crew doctor` shows the result and `crew doctor --verify-cloud` refreshes it. The guard refuses a persona's cloud command when the selected profile failed its last verification.
- A warning at session start, and in `crew doctor`, when cloud credentials or a profile outside the read-only list are exported in the shell that started the session.
- A `dependencies` quality gate. It lists every new or changed package, Terraform module, GitHub Action and container base image on the branch; fails on unpinned versions, a manifest changed without its lockfile, and known high or critical vulnerabilities (with trivy installed); and flags anything the approved plan does not mention.
- The read-only IAM role module now lets the role simulate its own permissions, so verification works out of the box.

### Changed

- The minimum Python version is now 3.9, the oldest one the test suite actually runs on. CI covers 3.9, 3.10 and 3.14.
- `crew gates --only` runs only the selected gates instead of running everything and filtering the output.
- `crew doctor` gives up on the GitHub login check after 10 seconds and says so, instead of hanging on a slow network.

### Fixed

- Terraform values containing `//` or `#` inside quotes (any git or https URL) were cut off at that point, so git-sourced modules were misread.

## 0.1.0

First release.

### Personas

- `architect`, `engineer`, `reviewer` and `sentinel`, each with its own tool restrictions, preloaded standards and a fixed status line the coordinator acts on.

### Commands

- `/crew:deliver` for the full ticket-to-pull-request pipeline, and `/crew:design`, `/crew:implement`, `/crew:review`, `/crew:pr` for single phases.
- `/crew:safeguard` to scan and triage, `/crew:audit` for a read-only audit of a live environment.
- `/crew:status` and `/crew:init`.

### Guardrails

- One `PreToolUse` guard applying per-persona rules to shell commands, file writes, reads and external tool calls. It fails closed.
- Secrets blocked in files, commands, prompts and external tool calls; command output redacted; secret-bearing files protected.
- Cloud commands classified (read, plan, data, secret, access, change, destroy) for AWS, Kubernetes, Helm, Terraform, OpenTofu, Terragrunt, GCP, Azure, Pulumi and CDK; optional enforcement of read-only profiles and kube contexts.
- Git and GitHub protections: protected branches, force pushes, hook bypasses, merges and approvals.
- File ownership per persona, and two content-bound gates: design approval and review approval.

### Scanning

- Built-in rules for secrets, Terraform, Kubernetes, Docker and GitHub Actions; optional gitleaks, trivy and checkov; optional live AWS posture checks.
- Fingerprinted findings with a baseline that needs a reason and an expiry.
- Interval scanning through a session monitor, a commit hook, a scheduled CI workflow and a local scheduler.

### Runtime

- The `crew` CLI: ticket intake for Jira and GitHub, work-item state, quality gates, Terraform plan summaries, scans, audits, project setup and diagnostics. Python 3.8+, standard library only.
