# crew plugin - development checks. `make check` is what CI runs.
PYTHONS := $(shell for p in python3 /usr/bin/python3 python3.8 python3.9 python3.12; do command -v $$p; done 2>/dev/null | sort -u)
JSON_FILES := .claude-plugin/plugin.json .claude-plugin/marketplace.json hooks/hooks.json monitors/monitors.json $(wildcard templates/project/*.json)

.PHONY: check test lint validate scan

check: test lint validate scan

test:
	@for py in $(PYTHONS); do \
		echo "== $$($$py --version) ($$py)"; \
		$$py -W error::ResourceWarning -m unittest discover -s tests -t . || exit 1; \
	done

lint:
	@if command -v shellcheck >/dev/null; then shellcheck templates/project/pre-commit-hook.sh && echo "shellcheck ok"; else echo "shellcheck not installed - skipped"; fi
	@for f in $(JSON_FILES); do python3 -m json.tool $$f >/dev/null || exit 1; done && echo "json ok"

validate:
	@if command -v claude >/dev/null; then claude plugin validate . | tail -3; else echo "claude CLI not installed - skipped"; fi

scan:
	@python3 bin/crew scan --strict --no-external --no-write --fail-on medium
