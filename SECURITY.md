# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately by opening a GitHub Security Advisory on
[xiaoyuCR7/mcp-skill-gate](https://github.com/xiaoyuCR7/mcp-skill-gate/security/advisories)
instead of filing a public issue.

Include:
- A clear description of the vulnerability and potential impact.
- Steps to reproduce or a minimal proof-of-concept fixture.
- Any suggested fix or mitigation.

The maintainer (`Evan A. Xiong`) will acknowledge reports as promptly as possible
and coordinate a fix before public disclosure.

## Scope Notes

- By default, `mcp-skill-gate` performs static AST/YAML/JSON/Go/Rust inspection and offline cassette replay without executing untrusted MCP server code.
- Live probing (`--probe-stdio` / `--probe-http`) is explicit opt-in and strictly read-only (`initialize`, `notifications/initialized`, paginated `tools/list`; `shell=False`; refuses server-initiated requests with `-32601`; blocks redirect downgrades, strips sensitive headers on cross-origin redirects, and reads header values solely from environment variables with error redaction).
- YAML files are loaded strictly with `yaml.safe_load`.
- HTML reports contain no JavaScript (`<script>`), no external CDNs, and escape all dynamic fields via `html.escape`.
