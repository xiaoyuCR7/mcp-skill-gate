# Contributing to skill-eval-gate

Thank you for contributing to `skill-eval-gate`! Keep pull requests lean, well-tested, and dependency-light.

## Local Setup

```bash
git clone https://github.com/xiaoyuCR7/skill-eval-gate.git
cd skill-eval-gate
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Checks Before Submitting a PR

```bash
python3 -m py_compile src/skill_eval_gate/*.py tests/*.py
ruff check src tests
pytest -q
skill-eval-gate demo --no-color
```

## Design Principles

- **Zero heavy runtime dependencies**: Keep runtime deps limited to standard library + PyYAML.
- **Deterministic by default**: Tests and demos must run cleanly with zero API keys or network access.
- **Honest reporting**: Never stub or mock away failures or claim unverified checks passed.
- **English-first**: Keep all code, docstrings, documentation, and commit messages in English.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
