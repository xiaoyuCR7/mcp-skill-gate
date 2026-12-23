# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately by opening a GitHub Security Advisory on
[xiaoyuCR7/skill-eval-gate](https://github.com/xiaoyuCR7/skill-eval-gate/security/advisories)
instead of filing a public issue.

Include:
- A clear description of the vulnerability and potential impact.
- Steps to reproduce or a minimal proof-of-concept fixture.
- Any suggested fix or mitigation.

The maintainer (`Evan A. Xiong`) will acknowledge reports as promptly as possible
and coordinate a fix before public disclosure.

## Scope Notes

- `skill-eval-gate` performs static AST/YAML/JSON inspection and offline cassette replay; it does **not** execute untrusted MCP server code.
- YAML files are loaded strictly with `yaml.safe_load`.
- HTML reports contain no JavaScript (`<script>`), no external CDNs, and escape all dynamic fields via `html.escape`.
