"""crew - guardrails and workflow runtime for the crew Claude Code plugin.

Standard library only, Python 3.9+. Nothing here may import third-party
packages: the hooks run on every tool call on whatever interpreter the
consuming machine happens to have.
"""

__version__ = "0.2.0"

PERSONAS = ("architect", "engineer", "reviewer", "sentinel")
# Personas that may never change source code, git history or cloud resources.
READ_ONLY_PERSONAS = ("architect", "reviewer", "sentinel")
