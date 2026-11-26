## Delivery workflow (crew plugin)

This project uses the `crew` plugin: an architect, an engineer and a reviewer persona, with guard hooks and scheduled safeguard scans.

- Start work from a ticket: `/crew:deliver <TICKET>` (or one phase at a time: `/crew:design`, `/crew:implement`, `/crew:review`, `/crew:pr`).
- Work items live in `.crew/work/<TICKET>/`; `crew status <TICKET>` shows the phase and the next step.
- Two decisions belong to a human and cannot be delegated: approving a design (`crew approve`) and merging a pull request.
- Agents never apply infrastructure, never merge, never push to a protected branch, and never read secret values. Changes ship through a reviewed pull request and the pipeline.
- Cloud discovery uses the read-only profiles in `.crew/config.json`.
- Safeguard findings: `/crew:safeguard`. Accepting a finding is a human decision recorded in `.crew/baseline.json` with a reason and an expiry.
- Project conventions the personas must respect (documented exceptions, by-design choices, "do not fix" notes) belong in this file - they read it before designing or reviewing.
