# When a credential leaks

A credential is leaked the moment it is written somewhere it should not be: a commit (pushed or not), a pipeline log, a ticket, a chat message, a prompt, a screenshot. Assume it has been copied. The order below is not negotiable.

## 1. Revoke or rotate - first

- Invalidate the credential at its source: delete the access key, revoke the token, rotate the password, roll the signing key, re-issue the webhook URL.
- If immediate revocation would cause an outage, issue the replacement, switch consumers, then revoke - in hours, not days. Say who is doing it and by when.
- This is a human action. An agent reports the leak and stops; it does not create, rotate or test credentials.

## 2. Establish what it could do

- What did the credential grant, in which accounts and environments?
- How long was it exposed, and where (private repository, public repository, pipeline logs, a shared channel)?
- Check the audit trail for use from unexpected principals, addresses or times during the exposure window (control-plane logs for the key or role, the provider's token audit log).
- If there is any sign of misuse, this is an incident: follow the organisation's incident process.

## 3. Remove it from where it is

- Replace the value in code and configuration with a reference to the secret manager.
- Remove it from tickets, comments and documents (edit history may keep it - that is why step 1 came first).
- Add the file pattern to `.gitignore`; untrack files that should never have been tracked (`git rm --cached`).

## 4. History - optional, and never a fix

- Rewriting git history (`git filter-repo`, BFG) reduces future accidental discovery. It does not un-leak anything: clones, forks, caches, pull request refs and CI logs keep the old content.
- It rewrites every commit after the leak and breaks everyone's clones. It is a decision for the repository owners, coordinated with the team.
- For a rotated credential, recording the commit in the scanner's ignore list with a note ("rotated on DATE") is usually the proportionate choice.

## 5. Stop it happening again

- Why did the secret exist in a form that could be committed? Fix the cause: federation instead of keys, a secret manager reference instead of a variable file, a template instead of a real `.env`.
- Confirm the guards are in place: the pre-commit scan, the scheduled scan, the provider's push protection.
- Add a detection rule if the scanner missed this shape.

## What to tell the human

Report without repeating the value:

- **What**: the type of credential (for example "a Slack incoming-webhook URL", "an AWS access key ID with its secret").
- **Where**: file and line, commit if known, and whether that commit has been pushed.
- **Since when**: the first commit that contains it (`git log --diff-filter=A -- <file>` shows when a file appeared; do not print the value).
- **Reach**: what you can tell about what it grants, from names and configuration only.
- **Next**: "rotate first", then the specific removal and prevention steps.

## Never

- Test whether a found credential still works.
- Paste it into a ticket, pull request, message or report "for reference".
- Treat base64, an encrypted-looking blob without a managed key, or a private repository as protection.
- Mark a real credential as a false positive or add it to the baseline to make a scan green.
