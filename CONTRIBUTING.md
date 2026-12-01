# Contributing

Thanks for helping improve rulebound.

## Development setup

rulebound has no runtime dependencies. From a clone:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v   # run the test suite
PYTHONPATH=src python3 -m rulebound --help                 # run the CLI from source
```

or install it in editable mode with `pip install -e .` and use `pytest`.

## Style

- Python 3.11+, standard library only for the core package.
- `ruff check .` must pass (configuration in `pyproject.toml`).
- Keep modules small and typed; add tests for every behaviour change, especially anything
  that affects a decision (scope matching, decision order, approvals, audit integrity).

## Pull request checklist

- [ ] Tests added or updated, and the full suite passes
- [ ] `ruff check .` passes
- [ ] Docs updated (`README.md`, `docs/policy.md`) if behaviour or the policy schema changed
- [ ] `CHANGELOG.md` entry under "Unreleased"

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
