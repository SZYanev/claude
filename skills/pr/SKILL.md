---
name: pr
description: Open the pull request for a ticket once the independent review has approved the exact change - push the feature branch and create the PR with a full summary. Never merges.
argument-hint: "<ticket key>"
disable-model-invocation: true
---

# Open the pull request

Input: **$ARGUMENTS**

1. **Check the gate.** `crew gate-check review <KEY>`. If it does not pass, stop and say why (no verdict, verdict not `approve`, or the code changed after the review) and point to `/crew:review <KEY>`. Do not work around it.
2. **Summarise for the human** from the work item files: what changed and why, the reviewer's verdict and any optional findings left open, the Terraform plan summary, the branch name and the target branch.
3. **Ask before publishing.** Pushing a branch and opening a pull request are visible to others. Get an explicit yes.
4. **Dispatch.** Continue the engineer that implemented the ticket (SendMessage) or start one with the Agent tool, `subagent_type: crew:engineer`, in **pr** mode with the key and the work item directory. It writes `pr.md` from the template, pushes the feature branch, runs `gh pr create` with the title in the project's commit format, and saves `pr.json`.
5. **Verify.** `gh pr view <url> --json url,title,state,baseRefName,headRefName` and `crew status <KEY>`.
6. **Hand over.** Give the human the URL and what to look at first. Merging, approving and deploying are theirs. After deployment, `/crew:review <KEY> post-deploy` verifies the environment against the design.

Offer - and do only on a yes - a comment on the ticket linking the pull request.
