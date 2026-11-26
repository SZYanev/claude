---
name: safeguard
description: Run the safeguard scan and triage it - hardcoded credentials, leaked or over-permissive roles, exposed environments, insecure pipelines, tracked secret files - and manage the schedule that runs it on an interval.
argument-hint: "[cloud] [strict] [schedule <hours>|unschedule] [accept <fingerprint>]"
disable-model-invocation: true
---

# Safeguard

Input: **$ARGUMENTS**

## Scan and triage (default)

1. **Dispatch the sentinel.** Agent tool, `subagent_type: crew:sentinel`. Tell it which layers to run:
   - nothing extra → repository scan with every installed tool;
   - `cloud` → also the live, read-only cloud posture checks (needs a read-only profile in `safeguards.liveCloudProfile` or the environment);
   - `strict` → ignore inline allow markers, as CI does.
2. **Read its report** under the reports directory and relay to the human, most urgent first:
   - **credentials to rotate** - type and location, never the value. Rotation comes before removal;
   - confirmed exposure and identity findings, each with its fix;
   - false positives the sentinel proposes to accept, with its reasoning;
   - coverage gaps: tools that are not installed, checks that were skipped.
3. **Fixes are work.** Offer to turn confirmed findings into a ticket or to run them through `/crew:deliver`. Do not patch them ad hoc, and never fix a live resource by hand.

## Accept a finding (`accept <fingerprint>`)

Accepting silences a finding in future scans. It is a human decision:

1. Show the finding (from `latest.json`) and the sentinel's assessment if there is one.
2. Ask for the reason and an expiry date. Refuse to proceed without both.
3. Run `crew baseline add <fingerprint> --reason "<reason>" --expires <YYYY-MM-DD>`. The guard asks the human to confirm.
4. `.crew/baseline.json` is committed and reviewed like any other change. Never accept a real credential - rotate it.

## Interval scanning (`schedule <hours>`, `unschedule`)

Three mechanisms cover different moments; say which are active (`crew doctor`):

| Mechanism | Runs | Set up with |
|---|---|---|
| Session monitor | While a Claude Code session is open in the project: rescans when the last scan is older than `safeguards.intervalHours` and reports new findings | Automatic with the plugin |
| Scheduled CI workflow | Daily and on every pull request, in strict mode, with a tracking issue | `crew init --ci` |
| Local scheduler | On this machine at a fixed interval, with a desktop notification | `crew schedule install --every <hours>` |

For `schedule`, explain that it installs a background job on this machine, ask for confirmation, then run `crew schedule install --every <hours>` and relay its output - including any warning about macOS privacy protection blocking background access to folders such as Documents. For `unschedule`, run `crew schedule uninstall`.

## Always

- Never print a secret value, in any form.
- A scan that could not run a layer says so. "Clean" means clean for the layers that ran.
