# Contributing to crew

This repository **is** the plugin. A change here changes how agents behave in every project that installs it, so the bar is the one the plugin sets for others. These rules apply to people and to AI assistants alike; Claude Code loads them through `.claude/CLAUDE.md`.

## What this is

A Claude Code plugin: four personas (`agents/`), workflow and knowledge skills (`skills/`), guard hooks (`hooks/hooks.json` → `bin/crew hook …`), an in-session monitor (`monitors/`), and a Python runtime (`lib/crew/`) behind the `crew` CLI. Read `docs/architecture.md` and the ADRs before changing structure.

## Rules

1. **Project-agnostic, always.** Nothing in `lib/`, `agents/`, `skills/`, `hooks/` or `templates/` may name a specific company, repository, ticket prefix, account, profile or hostname. Per-project facts live in that project's `.crew/config.json`; conventions are detected or configured, never assumed. The project is resolved from the path being worked on, not from where the session started.
2. **Standard library only, Python 3.8+.** The hooks run on every tool call on whatever interpreter a machine has. No third-party imports, no `match`, no `X | Y` annotations evaluated at run time. Test on the oldest Python available (`make test` runs every interpreter it finds).
3. **A guard change needs a test.** Every rule in `guard.py`, `classify.py`, `secrets.py`, `rules_*.py` has a test that shows what it blocks **and** what it leaves alone. False positives cost trust; add the harmless case next to the harmful one.
4. **The guard only adds friction.** It returns `ask` or `deny`, never `allow`. Defaults are the strict choice; an invalid or missing configuration value falls back to the strict default. Internal errors degrade to asking a human, and the hook is registered with `onFailure: "block"`.
5. **No secret-shaped literals in this repository** - not in tests, fixtures, docs or examples. Build them at run time (`tests/__init__.py` shows how). A real credential must never be committed here; the framework's own scanner runs on it.
6. **Findings and logs never carry a secret.** Anything written to a report, the audit trail, a hook message or stdout goes through redaction. Tests assert this.
7. **Personas and skills state behaviour, not hope.** If an instruction matters, back it with a hook or a CLI check where possible, and say in the docs which layer enforces it. Do not claim a control the code does not implement.
8. **Keep the personas' contracts stable.** The `STATUS:` lines, the work-item file names and their owners (`docs/workflow.md`) are an interface between agents. Change them in one commit across agents, skills, `workitem.py`, `guard.py` zones, templates and docs.
9. **Docs describe what is, in present tense.** When behaviour changes, the README and the relevant file under `docs/` change in the same commit. Architecture decisions that are expensive to reverse get an ADR in `docs/adr/`.
10. **Verify before claiming.** Claude Code's plugin, hook and settings formats move. Check the current documentation or probe it (`claude plugin validate .`, a headless run with `CREW_HOOK_DEBUG`) rather than writing from memory.

## Commands

```bash
make check                                  # everything below
make test                                   # python3 -m unittest discover -s tests -t .
claude plugin validate .                    # manifest and component discovery
python3 bin/crew classify --persona architect 'terraform apply'    # what would the guard decide?
python3 bin/crew scan --quick --no-write    # dogfood the scanner on this repository
claude --plugin-dir .                       # start a session with the plugin loaded from this checkout
```

To see which hook fired for which persona in a real session: `CREW_HOOK_DEBUG=/tmp/hooks.jsonl claude --plugin-dir . …` records the event name, `agent_type` and tool - never content.

## Where things live

| Change | Files |
|---|---|
| What a command is classified as | `lib/crew/classify.py` (+ `shellparse.py` for how commands are found) |
| Who may do what | `lib/crew/guard.py` - policy tables at the top, zones in `zone_of` |
| A secret pattern or sensitive file name | `lib/crew/secrets.py` |
| A Terraform / Kubernetes / Docker rule | `lib/crew/rules_iac.py` |
| A GitHub Actions rule | `lib/crew/rules_ci.py` |
| A live cloud check | `lib/crew/cloudcheck.py` (posture checks in every scan) and `lib/crew/audit.py` (the deep environment audit) - read-only calls only; tests assert it |
| A quality gate | `lib/crew/gates.py` (`deps.py` for the dependency gate) |
| Read-only profile verification | `lib/crew/profilecheck.py` |
| Work-item phases and gates | `lib/crew/workitem.py` |
| A persona's behaviour | `agents/<name>.md` and the skills it preloads |
| A workflow command | `skills/<name>/SKILL.md` (`disable-model-invocation: true`) |
| A document template | `templates/work/` |

## Conventions

- Commits: `type(scope): summary` - `feat`, `fix`, `docs`, `test`, `refactor`, `chore`. No AI attribution trailers.
- Branch first; never commit to `main` directly.
- Knowledge skills (preloaded into personas) must stay model-invocable and concise; depth goes into `reference/` files next to them. Workflow skills are user-invoked only.
- Version in `.claude-plugin/plugin.json` and `lib/crew/__init__.py` move together.
