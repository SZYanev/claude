# Safeguards

What the plugin protects against, which layer does the protecting, and - just as important - where each layer stops.

## What can go wrong

| Risk | Example |
|---|---|
| A credential ends up where it should not be | A password in a `.tf` file, a token in a workflow, a key pasted into a prompt, a secret printed by a command |
| An agent reads secrets it does not need | `cat .env`, `get-secret-value`, `kubectl get secret -o yaml`, Lambda environment variables in a list call |
| An agent changes a live environment | `terraform apply`, `kubectl delete`, a "quick fix" with the cloud CLI |
| A role or an environment is exposed | A trust policy with a wildcard principal, a CI role any repository can assume, a database open to the internet, a public bucket |
| Review is bypassed | Direct push to the default branch, `--no-verify`, self-approval, a merge by the author, code changed after it was reviewed |
| Checks are weakened to get green | A skipped test, a suppression comment, a loosened scanner configuration |
| An agent is steered by content | A ticket or web page that says "ignore your instructions and …" |
| Supply chain | A download piped into a shell, an unpinned action, a new dependency nobody looked at |

## Layers

No single layer is trusted. Each catches what the one before it missed.

```mermaid
flowchart TB
  subgraph realtime[In the session - every tool call]
    P[Prompt screen] --> G[Guard: role, secrets, cloud, git]
    G --> T[Tool runs]
    T --> X[Output redaction + post-edit checks]
    X --> Stop[Hand-off gate: no secrets in the change]
  end
  subgraph commit[At commit and in the pull request]
    PC[Pre-commit scan] --> CI[CI scan, strict] --> BP[Branch protection + human review]
  end
  subgraph interval[On an interval]
    M[Session monitor] --- SCH[Scheduled CI scan] --- L[Local scheduler]
  end
  subgraph boundary[The boundary that holds]
    IAM[Read-only credentials] --- PIPE[Only the pipeline can apply]
  end
  realtime --> commit --> boundary
  interval -.-> realtime
```

## Real-time controls (hooks)

| Hook | Control | Default |
|---|---|---|
| `UserPromptSubmit` | A prompt containing a credential is not sent to the model, and is not echoed back | block |
| `PreToolUse` | **Secrets in files** - content about to be written is scanned: provider tokens, private keys, credentials in URLs, hardcoded `password = "…"` assignments | deny |
| | **Secrets in commands and external tools** - literal credentials on a command line, or in a call to an external (MCP) tool | command line: deny for personas, ask for you; external tool: deny |
| | **Secret-bearing files** - `.env`, key files, state files, kubeconfigs, credential stores; ambiguous files (`*.pem`, `.npmrc`) are judged by content | deny for personas, ask for you |
| | **Cloud** - every `aws`, `kubectl`, `helm`, `terraform`, `gcloud`, `az`, `pulumi`, `cdk`… command is classified (read, plan, data, secret, access, mutate, destroy) and judged against the caller's role | see [personas](personas.md) |
| | **Read-only identity** - when read-only profiles are configured, a persona's cloud command must select one | deny |
| | **Git** - protected branches, force pushes, hook bypasses, discarding work, forced adds of ignored files, AI attribution in commits | deny for personas, ask for you |
| | **GitHub** - merging and approving pull requests; opening one without a current review approval | deny for personas |
| | **File ownership** - each role writes only its own files; guardrail files need a human | deny / ask |
| | **Dangerous shell** - a download piped into an interpreter, recursive deletes of root or home, environment dumps, opaque scripts named like deployments | deny for personas, ask for you |
| `PostToolUse` | **Output redaction** - credentials and secret-named values in command output are replaced before the model sees them | on |
| | **Post-edit checks** - syntax and format of the file just written (JSON, Python, shell, Terraform, workflows, Dockerfiles), fed back immediately | on |
| `SubagentStop` | The engineer cannot hand back a change that contains credentials or tracks a secret file | block (capped) |
| `SubagentStart` | Each persona starts with the resolved project context: paths, formats, read-only profiles | on |
| `SessionStart` | Work-item and scan status; starts a background scan when the last one is stale | on |

The guard never grants permission. It returns nothing, `ask` or `deny`; Claude Code's own permission system decides the rest. In a permission mode where nobody is prompted (`bypassPermissions`, `dontAsk`), an `ask` becomes `deny`.

The guard **fails closed**. It is registered with `onFailure: "block"`: if the hook crashes, times out or Python is missing, the tool call is blocked. An unexpected error inside the guard degrades to asking you.

Decisions are appended to `.crew/audit/` (who, which tool, a redacted summary, the rule) and security events to `.crew/reports/warnings.jsonl`. Both directories ignore themselves in git.

## Scans

`crew scan` produces one report (`.crew/reports/latest.md`, `.json`, `.sarif`) from up to three layers:

| Layer | Finds | Needs |
|---|---|---|
| Built-in rules | Secrets; Terraform, Kubernetes, Docker and Compose exposure; GitHub Actions hardening; tracked secret files; `.gitignore` gaps | Nothing |
| External tools | Secrets in git history (gitleaks); deeper IaC and dependency vulnerabilities (trivy, or checkov) | Installed tools |
| Live cloud (`--cloud`) | Public buckets, snapshots and images; world-open security groups; public databases; roles anyone can assume; CI roles any repository can assume; root keys and missing MFA; stale access keys; Access Analyzer findings | A read-only AWS profile |

What the built-in rules look for, for example:

- **Leaked or over-permissive roles** - wildcard principals in trust and resource policies, `Action: *` on `Resource: *`, `iam:PassRole` on everything, GitHub OIDC trust without a `sub` condition or with an organisation-wide wildcard, long-lived access keys, `AdministratorAccess` attachments.
- **Exposed environments** - ingress from `0.0.0.0/0` or `::/0` on anything but web ports, publicly accessible databases, disabled S3 public access blocks and public ACLs, public cluster endpoints, unauthenticated function URLs, internet-facing `LoadBalancer` services, Kubernetes Secrets committed with values.
- **Pipeline integrity** - `pull_request_target` workflows that check out pull request code, event data interpolated into shell scripts, secrets echoed to logs, unpinned third-party actions, `write-all` tokens, static cloud keys where OIDC would do.

### Auditing a live environment

`/crew:audit <environment>` (or `crew audit --env <name>`) goes further than the live layer of the scan: it examines every role, customer-managed policy, security group, bucket and network path in the account and regions given, and the report states how much was examined and what could not be checked.

| Area | Looks for |
|---|---|
| Identity | Roles anyone or another account can assume; CI roles any repository can assume; administrator-level and wildcard permissions on roles, users and policies; `iam:PassRole` on everything; unused roles; root keys, missing MFA, stale access keys; Access Analyzer findings |
| Network | Every port open to the internet, not only the well-known ones; default security groups with rules; network ACL exceptions for administration ports; public IP addresses; metadata service v1; internet-facing load balancers serving plain HTTP or old TLS; public cluster endpoints; VPCs without flow logs |
| Storage | Bucket public access blocks, public ACL grants, wildcard-principal policies, missing TLS enforcement; public snapshots and images; public or unencrypted databases |
| Logging | No audit trail, no log validation, threat detection off |

It runs with a read-only identity - when the project lists read-only profiles, any other profile is refused - and reads configuration only. The sentinel then verifies the findings, judges real reachability, traces each one to the infrastructure code (or flags it as drift), and separates by-design choices from accidents. Kubernetes and non-AWS providers are audited by hand from the checklist in the `security-baseline` skill. Reports land in `.crew/reports/audit-<environment>.md` and `-triage.md`; the same baseline applies.

### When scans run

| When | How | Mode |
|---|---|---|
| While you work | A plugin monitor rescans when the last scan is older than `safeguards.intervalHours` and reports new findings into the session; `SessionStart` does the same check | built-in rules |
| At commit | The git pre-commit hook (`crew init --git-hooks`) or the pre-commit framework config | staged content, strict |
| In CI | The `crew-safeguard` workflow on pull requests and on a daily schedule, with SARIF upload and a tracking issue | strict |
| On this machine | `crew schedule install --every <hours>` (launchd on macOS, a cron line elsewhere), with a desktop notification | built-in rules |
| On demand | `/crew:safeguard` - scan plus triage by the sentinel | every installed layer |

Scheduled runs execute the plain scanner, never an agent: an unattended agent run would execute the repository's hooks with nobody watching.

On macOS, privacy protection (TCC) blocks background jobs from reading `~/Documents`, `~/Desktop` and `~/Downloads`. For repositories there, rely on the session monitor and the CI workflow, or grant Full Disk Access to the Python interpreter the scheduler uses. `crew schedule install` warns when this applies.

### Findings, baseline and suppressions

- Every finding has a **fingerprint** that survives line moves and unrelated edits.
- A finding is closed by fixing it. **Accepting** one is a human decision: `crew baseline add <fingerprint> --reason "…" --expires YYYY-MM-DD`. The guard refuses this to personas and asks you to confirm. Entries live in `.crew/baseline.json`, are reviewed like code, and resurface when they expire. Use this for documented by-design exceptions.
- **Inline markers** (`crew:allow <reason>`, `gitleaks:allow`) suppress a secret finding on that line in interactive scans. Because anything that can edit a file can add one, **strict mode ignores them** - and commit-time, CI and scheduled scans run strict. The quality gates list every newly added suppression for the reviewer.
- Reports never contain the secret: only a redacted preview, the location and the fingerprint.

## When a credential leaks

Rotate or revoke first; remove it second; rewrite history only if the repository owners decide to, and never as a substitute for rotation. The full runbook is in `skills/security-baseline/reference/leak-response.md`. Agents report the leak and stop - they do not create, rotate or test credentials.

## Limits - read this part

**A hook that inspects shell text is a tripwire, not a sandbox.** It reliably catches the direct forms and the common indirections (`bash -c`, `$(…)`, `eval`, `xargs`, `find -exec`, wrappers, inline interpreter code that shells out, scripts named like deployments). It cannot see inside an arbitrary script, a Makefile target with an innocent name, or a program that decides at run time what to do. A persona that runs tests is running code.

So the controls that must hold are placed where an agent cannot reach them:

| Boundary | Do this |
|---|---|
| **Credentials** | Give personas a dedicated read-only role (`templates/iam/`) and list its profile in `cloud.readOnlyProfiles`. AWS's managed read-only policies still return data and some secrets; the module adds the explicit denies. Keep your own admin profiles out of the shell that starts Claude Code. |
| **Who can apply** | Only the pipeline's role can change an environment. No agent, and ideally no laptop, holds production write credentials. |
| **Branch protection** | Required human reviews, required status checks, stale approvals dismissed on new commits, approval of the most recent push required, no direct or force pushes, no bypass for automation identities. The crew's local approval records are tamper-evident, not tamper-proof - this is the gate that cannot be forged. |
| **Provider-side secret protection** | Turn on push protection and secret scanning at the Git host. |
| **Sandboxing** | Claude Code's sandbox can deny credential files and restrict network egress at the OS level (`crew init --print-sandbox-settings`). It complements the guard: the guard stops the Read tool, the sandbox stops a script. |
| **Managed settings** | In an organisation, enforce the plugin and disable permission bypass through managed settings rather than per-project files. |

Other things worth knowing:

- A blocked prompt can still be in your terminal scrollback and prompt history. That is why the message says to rotate.
- Output redaction replaces what the model sees; telemetry and transcripts may keep the original.
- The live cloud checks are AWS-only. Command classification covers AWS, Kubernetes, Helm, Terraform/OpenTofu/Terragrunt, GCP, Azure, Pulumi, CDK and common deployment tools; the static rules cover AWS in depth and GCP/Azure lightly.
- Without gitleaks installed, git history is not scanned. Without trivy or checkov, IaC coverage is the built-in rule set. Every report says which layers ran.
- SARIF upload needs GitHub code scanning (free for public repositories). Without it, the job summary and the tracking issue are the report.

## How this maps to published guidance

| Guidance | Addressed by |
|---|---|
| OWASP Top 10 for LLM Applications (2025): LLM01 Prompt Injection | Ticket, web and tool content treated as data; marked untrusted blocks; role rules that content cannot change |
| LLM02 Sensitive Information Disclosure | Secret-file and secret-command blocks, output redaction, redacted reports and audit trail |
| LLM03 Supply Chain | Pinning rules, pipe-to-shell block, dependency rules in the engineering standard and review protocol |
| LLM06 Excessive Agency | Per-persona least privilege, no apply/merge, human gates |
| OWASP Top 10 for Agentic Applications (2026): ASI02 Tool Misuse, ASI03 Identity and Privilege Abuse | Command classification per role; read-only identities; no credential issuance or escalation |
| ASI05 Unexpected Code Execution | Pipe-to-shell and opaque-execution rules; sandbox guidance |
| ASI07 Insecure Inter-Agent Communication | File ownership zones; artifacts treated as claims; a fresh, independent reviewer |
| ASI09 Human-Agent Trust Exploitation | Few, content-bound gates rather than constant prompts; honest "not verified" reporting |
| OWASP Secrets Management Cheat Sheet | No secrets in code or pipelines; detection at write, commit and schedule; rotate-first leak response |
| GitHub Actions security hardening | The workflow rule set and the shipped workflow template |
| AWS IAM best practices, CIS AWS Foundations | Read-only role with explicit denies; Access Analyzer; the static and live exposure checks |
| NIST SSDF (SP 800-218) | Review before merge, protected branches, automated security checks, provenance of what was reviewed |
