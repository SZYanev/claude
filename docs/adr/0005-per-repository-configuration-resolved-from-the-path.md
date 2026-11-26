# 0005. Configuration is per repository and resolved from the path being worked on

- Status: Accepted
- Date: 2026-11-26

## Context and problem statement

The plugin is installed once and used across unrelated projects: different trackers, conventions, cloud accounts and risk appetite. A single session may start in a folder that merely contains several cloned repositories and move between them. Rules from one project must never leak into another, and nothing about any project may be baked into the plugin.

## Decision drivers

- Switch projects without reconfiguring anything.
- A repository's rules travel with the repository and are reviewed like code.
- Safe behaviour in a repository that has never been set up.

## Considered options

1. Plugin-level user configuration (prompted at install).
2. One configuration per session, taken from the directory the session started in.
3. One `.crew/config.json` per repository, resolved from the file or directory each call touches.

## Decision outcome

Chosen option: 3. For every hook event and CLI call, the project is the nearest ancestor - of the file being written or read, otherwise of the working directory (following a leading `cd`) - that has `.crew/config.json` or is a git repository. That project's configuration, ownership zones, gates, work items and reports apply to that call. Conventions are detected at `crew init` (default branch, commit and branch formats) and stored in the repository. With no configuration file, strict defaults apply and local output is not written.

Plugin sources contain no project names, ticket prefixes, account identifiers or profile names; a repository rule and a test (`ProjectAgnosticTests`) keep it that way.

### Consequences

- Good: two repositories in one session get their own rules for the same command.
- Good: configuration is versioned, reviewed and shared with the team; credentials never live in it.
- Bad: a container folder has no configuration of its own. That is intended - a project is a repository.
- Bad: project resolution runs on every call. It is a short walk up the directory tree.
- Neutral: machine-level state is limited to a copy of the runtime and scheduler definitions, keyed by repository path.

### Confirmation

A test places two repositories with different configurations in one folder, sets the session directory to that folder, and asserts that file writes and shell commands in each are judged by that repository's configuration.
