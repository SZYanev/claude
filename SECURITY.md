# Security policy

## Reporting a problem

If you find a way to get a persona past the guard, a secret pattern the scanner misses, a false sense of safety in the documentation, or any other security problem in this plugin, please report it privately: use **Report a vulnerability** under the repository's Security tab (a private security advisory). Don't open a public issue for something that could be used against people running the plugin.

Include what you ran, which persona or session it was, what you expected and what happened. A command line that reproduces it is ideal. Never include a real credential in a report; a made-up value with the same shape is enough.

## What counts

- A command, tool call or file operation that a read-only persona can use to change code, git history or a live environment.
- A way for any persona to read or print secret values that the guard is documented to block.
- A way to forge or skip the design-approval or review-approval gate that the documentation does not already describe.
- Secrets appearing unredacted in reports, the audit trail or hook messages.
- Anything in the plugin's own code that runs with more reach than it needs.

## What is already known

The guard reads commands before they run. It is a tripwire for mistakes and role drift, not a sandbox, and the documentation says so: [docs/safeguards.md](docs/safeguards.md) lists what it cannot see (arbitrary scripts, programs that decide at run time what to do) and where the real boundaries are (credentials, branch protection, CI). Reports that restate those limits are still welcome if they come with a concrete, cheap way to close the gap.

## Supported versions

The latest release on `main`.
