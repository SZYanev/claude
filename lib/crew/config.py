"""Project configuration: `.crew/config.json` deep-merged over safe defaults.

Every default errs on the side of the stricter behaviour. A missing or broken
config file never disables a guard; it only means the defaults apply.
"""

from __future__ import annotations

import copy
import json
import os
from typing import Any, Dict, List, Optional, Tuple

CONFIG_RELPATH = ".crew/config.json"
BASELINE_RELPATH = ".crew/baseline.json"

DEFAULTS: Dict[str, Any] = {
    "tracker": {
        # auto | jira | github. `auto` decides from the shape of the ticket reference.
        "type": "auto",
        "jiraBaseUrl": "",
        "jiraAcceptanceField": "",
        "githubRepo": "",
    },
    "git": {
        "defaultBranch": "",
        "protectedBranches": ["main", "master", "develop", "production", "prod", "release/*"],
        "branchFormat": "{type}/{ticket}-{slug}",
        "commitFormat": "{type}({ticket}): {summary}",
        "aiAttribution": False,
        "draftPr": False,
    },
    "paths": {
        "workDir": ".crew/work",
        "adrDir": "docs/adr",
        "reportsDir": ".crew/reports",
    },
    "cloud": {
        "provider": "aws",
        # When non-empty, personas that may not mutate cloud resources must
        # select one of these profiles explicitly in every cloud command.
        "readOnlyProfiles": [],
        "readOnlyKubeContexts": [],
        # deny | ask - may the engineer persona run mutating cloud/IaC commands?
        "engineerMutations": "deny",
        # allow | ask | deny - mutating cloud/IaC commands outside the personas.
        "mainSession": "ask",
    },
    "environments": [],
    "qualityGates": {"skip": [], "extra": [], "terraformRoots": []},
    "review": {"maxRounds": 3},
    "safeguards": {
        # deny | ask | off - secrets written into files by any agent.
        "secrets": "deny",
        # deny | ask | off - the main session reading secret-bearing files.
        "sensitiveFiles": "ask",
        # block | warn | off - secrets pasted into a prompt.
        "prompt": "block",
        "intervalHours": 24,
        "failOn": "high",
        "exclude": [],
        "sensitiveFilePatterns": [],
        "sensitiveFileAllow": [],
        "liveCloudChecks": False,
        "liveCloudProfile": "",
        "liveCloudRegions": [],
        "audit": True,
    },
}

_ENUMS = {
    ("tracker", "type"): ("auto", "jira", "github"),
    ("cloud", "engineerMutations"): ("deny", "ask"),
    ("cloud", "mainSession"): ("allow", "ask", "deny"),
    ("safeguards", "secrets"): ("deny", "ask", "off"),
    ("safeguards", "sensitiveFiles"): ("deny", "ask", "off"),
    ("safeguards", "prompt"): ("block", "warn", "off"),
    ("safeguards", "failOn"): ("critical", "high", "medium", "low", "info"),
}


def _merge(base: Dict[str, Any], override: Dict[str, Any], path: Tuple[str, ...],
           problems: List[str]) -> Dict[str, Any]:
    for key, value in override.items():
        here = path + (key,)
        if key not in base:
            problems.append("unknown key: %s" % ".".join(here))
            continue
        expected = base[key]
        if isinstance(expected, dict):
            if not isinstance(value, dict):
                problems.append("%s must be an object" % ".".join(here))
                continue
            _merge(expected, value, here, problems)
            continue
        if isinstance(expected, bool):
            type_ok = isinstance(value, bool)
        elif isinstance(expected, (int, float)):
            type_ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        else:
            type_ok = isinstance(value, type(expected))
        if not type_ok:
            problems.append("%s has the wrong type (expected %s)" % (".".join(here), type(expected).__name__))
            continue
        allowed = _ENUMS.get(here)
        if allowed and value not in allowed:
            # An invalid enum keeps the (stricter) default rather than failing open.
            problems.append("%s must be one of %s" % (".".join(here), ", ".join(allowed)))
            continue
        base[key] = value
    return base


class Config(object):
    """Loaded configuration plus anything that was wrong with the file."""

    def __init__(self, data: Dict[str, Any], root: str, problems: List[str], exists: bool):
        self.data = data
        self.root = root
        self.problems = problems
        self.exists = exists

    def get(self, *keys: str, default: Any = None) -> Any:
        node: Any = self.data
        for key in keys:
            if not isinstance(node, dict) or key not in node:
                return default
            node = node[key]
        return node

    def path(self, name: str) -> str:
        """Posix-style path, relative to the project root, for a named location."""
        return str(self.get("paths", name, default=DEFAULTS["paths"][name])).strip("/")

    def abspath(self, name: str) -> str:
        return os.path.join(self.root, self.path(name))


def load(root: str, path: Optional[str] = None) -> Config:
    config_path = path or os.environ.get("CREW_CONFIG") or os.path.join(root, CONFIG_RELPATH)
    data = copy.deepcopy(DEFAULTS)
    problems: List[str] = []
    exists = os.path.isfile(config_path)
    if exists:
        try:
            with open(config_path, "r", encoding="utf-8") as handle:
                raw = json.load(handle)
            if not isinstance(raw, dict):
                problems.append("config root must be a JSON object")
            else:
                raw.pop("$schema", None)
                _merge(data, raw, (), problems)
        except (OSError, ValueError) as exc:
            problems.append("could not read %s: %s" % (CONFIG_RELPATH, exc))
    return Config(data, root, problems, exists)
