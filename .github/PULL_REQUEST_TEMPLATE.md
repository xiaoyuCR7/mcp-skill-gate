## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix / false-positive reduction
- [ ] New rule or feature
- [ ] Documentation / examples
- [ ] CI / packaging / maintenance

## Verification Checklist

- [ ] `python -m compileall -q src tests` passes
- [ ] `ruff check src tests` passes
- [ ] `pytest -q` passes (with regression tests added for bug fixes)
- [ ] `mcp-skill-gate demo --no-color` passes
- [ ] No heavy runtime dependencies added (stdlib + `PyYAML` only)
