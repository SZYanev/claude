# Terraform state and plan inspection (read-only)

## Find the roots

A root module is a directory with a backend or provider configuration and usually per-environment variable files. Read the pipeline definitions to learn how each root is initialised (backend configuration, variable files, workspaces) - reproduce that, do not invent it.

```bash
grep -rl 'backend "' --include='*.tf' .
ls <root>/*.tfvars <root>/**/*.tfvars 2>/dev/null
```

## Initialise without changing anything

```bash
<read-only profile> && terraform -chdir=<root> init -input=false -backend-config=<file>
```

- Use the backend configuration the pipeline uses. `-reconfigure` is fine when switching backends; `-migrate-state` and `-force-copy` move state and are refused.
- For syntax-only work no backend is needed: `terraform init -backend=false && terraform validate`.

## Inspect state

```bash
terraform -chdir=<root> state list
terraform -chdir=<root> state show <address>          # sensitive attributes are masked
terraform -chdir=<root> providers
terraform -chdir=<root> output                         # sensitive outputs are masked
```

Refused, because they print secrets in clear text: `terraform state pull`, `terraform output -json`, `terraform output -raw`, and reading `*.tfstate` files directly.

## Plan as a drift detector

```bash
<read-only profile> && terraform -chdir=<root> plan -input=false -lock=false -var-file=<env>.tfvars -out=<scratch>/plan.tfplan
crew tfplan <scratch>/plan.tfplan --dir <root>
```

- `-lock=false` because a read-only identity cannot take the state lock. It also means someone else may be applying at the same moment - re-run if the result looks odd.
- `crew tfplan` lists what would be created, changed, replaced and destroyed **by address only**. It never prints attribute values, so secrets in the plan stay out of the conversation. It exits non-zero and prints a BLOCKERS section when a stateful resource would be destroyed or replaced.
- A plan on an unchanged branch that is not empty is drift: record the addresses in `discovery.md`. Someone changed the cloud by hand, or another branch was applied ahead of merge - the design must account for it.
- Delete plan files when done; they embed sensitive values.

## Reading a plan summary

| You see | It means |
|---|---|
| `replace` on a database, cache, bucket, volume, key or cluster | Data loss or downtime unless designed for. Always a blocker until a human approves it explicitly. |
| `destroy` you did not expect | The code no longer declares something that exists: a rename without a `moved` block, a removed module, or drift. |
| Changes in resources the ticket does not touch | Drift, a provider upgrade side effect, or the wrong variable file. |
| `update` on IAM, security groups, policies, public access settings | Exposure or privilege change: read the diff line by line. |
| Hundreds of changes | Wrong workspace, wrong variable file or wrong account. Stop and check identity. |

## Never

`apply`, `destroy`, `import`, `state rm`, `state mv`, `taint`, `untaint`, `force-unlock`, `refresh`. If state needs surgery, that is a human decision recorded in the plan.
