# 0004. A standard-library Python runtime behind one CLI

- Status: Accepted
- Date: 2026-11-26

## Context and problem statement

The hooks run on every matched tool call, on any machine where the plugin is installed. The scanner must give a baseline with no setup. Git hooks, CI and schedulers need to call the same logic outside a Claude Code session.

## Decision drivers

- Zero install steps; nothing to break on a fresh machine.
- Correct parsing of JSON payloads and shell text; real tests.
- One implementation for hooks, CLI, CI and schedulers.
- No supply chain of its own.

## Considered options

1. Bash and `jq` scripts.
2. Python with third-party packages.
3. Python, standard library only, Python 3.8+, one `crew` entry point.
4. A compiled binary.

## Decision outcome

Chosen option: 3. All logic lives in `lib/crew/` and is reached through `bin/crew` (`crew hook <event>`, `crew scan`, `crew gates`, …). No third-party imports. External tools - gitleaks, trivy, checkov, terraform, linters - are used when present and reported as skipped when absent; the built-in rules guarantee a floor.

### Consequences

- Good: installs with the plugin, works offline, nothing to pin or audit beyond the repository itself.
- Good: the same code path is exercised by unit tests, hooks, the pre-commit hook and CI.
- Bad: no YAML or HCL parser. Workflow and manifest rules are line-oriented and Terraform is read with a small block scanner - deliberately narrow rules rather than a general analyser. Depth is delegated to trivy or checkov when installed.
- Bad: Python start-up on every hook call. Imports are lazy per subcommand to keep it small.
- Neutral: a missing `python3` blocks tool calls, because the guard fails closed. `crew doctor` and the README state the requirement.

### Confirmation

The test suite runs on the oldest and newest interpreters available; `make check` fails on any third-party import.

## Pros and cons of the options

### Bash and jq

- Bad, because quoting, JSON handling and a shell parser written in shell are where guard bugs come from, and `jq` is not everywhere.

### Third-party packages

- Good, because real YAML and HCL parsers would deepen the rules.
- Bad, because every hook call would depend on an environment that has to be created and kept working on every machine.

### Compiled binary

- Good, because start-up is fast.
- Bad, because it needs a build and release pipeline per platform, and users would run a binary they cannot read.
