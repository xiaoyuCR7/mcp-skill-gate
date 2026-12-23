"""Output formatters for terminal, JSON, SARIF 2.1.0, JUnit XML, and static HTML."""

from __future__ import annotations

import html
import json
import xml.etree.ElementTree as ET
from typing import Any

from skill_eval_gate.models import Report, Severity

_RESET = "\033[0m"
_BOLD = "\033[1m"
_RED = "\033[31m"
_YELLOW = "\033[33m"
_BLUE = "\033[34m"
_GREEN = "\033[32m"
_DIM = "\033[2m"


def _paint(text: str, code: str, color: bool) -> str:
    return f"{code}{text}{_RESET}" if color else text


def format_terminal(report: Report, *, color: bool = True) -> str:
    """Render a clean ANSI terminal summary report."""
    lines: list[str] = []
    status_text = (
        _paint("FAIL", f"{_BOLD}{_RED}", color)
        if report.error_count > 0
        else _paint("PASS", f"{_BOLD}{_GREEN}", color)
    )
    lines.append(
        f"{_paint('skill-eval-gate', _BOLD, color)} Layer 0 Static Audit  [{status_text}]"
    )
    lines.append(f"Target: {report.target}")
    lines.append(
        f"Scanned: {len(report.skills)} skill(s), {len(report.tools)} tool(s) "
        f"in {report.duration_ms:.1f} ms"
    )
    lines.append(
        f"Summary: {_paint(f'{report.error_count} error(s)', _RED, color)}, "
        f"{_paint(f'{report.warning_count} warning(s)', _YELLOW, color)}, "
        f"{_paint(f'{report.info_count} info', _BLUE, color)}, "
        f"{len(report.collisions)} collision(s)"
    )

    if report.findings:
        lines.append("")
        lines.append(_paint("Findings:", _BOLD, color))
        ordered = sorted(
            report.findings,
            key=lambda f: (-f.severity.rank, f.path, f.line or 0, f.rule_id),
        )
        for finding in ordered:
            badge_color = {
                Severity.ERROR: _RED,
                Severity.WARNING: _YELLOW,
                Severity.INFO: _BLUE,
            }[finding.severity]
            badge = _paint(finding.severity.value.upper().ljust(7), badge_color, color)
            loc = f"{finding.path}:{finding.line}" if finding.line else finding.path
            lines.append(f"  {badge} {finding.rule_id}  {loc}")
            lines.append(f"          {finding.message}")
            if finding.suggestion:
                lines.append(_paint(f"          Fix: {finding.suggestion}", _DIM, color))

    if report.collisions:
        lines.append("")
        lines.append(_paint("Trigger Collisions:", _BOLD, color))
        for col in report.collisions:
            col_color = _RED if col.severity == Severity.ERROR else _YELLOW
            sev = _paint(col.severity.value.upper().ljust(7), col_color, color)
            lines.append(
                f"  {sev} [{col.kind}] {col.left_name} <-> {col.right_name} "
                f"(jaccard={col.jaccard:.2f}, cosine={col.tfidf_cosine:.2f})"
            )

    if not report.findings:
        lines.append("")
        lines.append(_paint("No static issues detected.", _GREEN, color))

    return "\n".join(lines)


def format_json(report: Report) -> str:
    """Serialize report as deterministic pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)


def format_sarif(report: Report) -> str:
    """Export findings as SARIF 2.1.0 JSON for GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    level_map = {
        Severity.ERROR: "error",
        Severity.WARNING: "warning",
        Severity.INFO: "note",
    }

    for finding in report.findings:
        if finding.rule_id not in rules_map:
            rules_map[finding.rule_id] = {
                "id": finding.rule_id,
                "shortDescription": {"text": finding.rule_id.replace("_", " ").title()},
                "defaultConfiguration": {"level": level_map[finding.severity]},
            }
        region = {"startLine": finding.line} if finding.line and finding.line >= 1 else {"startLine": 1}
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level_map[finding.severity],
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": region,
                        }
                    }
                ],
            }
        )

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skill-eval-gate",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/xiaoyuCR7/skill-eval-gate",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_junit(report: Report) -> str:
    """Export findings as JUnit XML for generic CI systems."""
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": "skill-eval-gate-layer0",
            "tests": str(max(1, len(report.findings))),
            "failures": str(report.error_count),
            "errors": "0",
            "time": f"{report.duration_ms / 1000.0:.4f}",
        },
    )
    if not report.findings:
        ET.SubElement(suite, "testcase", attrib={"classname": "layer0", "name": "static_audit"})
    else:
        for finding in report.findings:
            tc = ET.SubElement(
                suite,
                "testcase",
                attrib={
                    "classname": finding.category,
                    "name": f"{finding.rule_id}:{finding.path}",
                },
            )
            if finding.severity == Severity.ERROR:
                fail = ET.SubElement(
                    tc,
                    "failure",
                    attrib={"type": finding.rule_id, "message": finding.message},
                )
                fail.text = finding.suggestion or finding.message
    return ET.tostring(suite, encoding="unicode", xml_declaration=True)


def format_html(report: Report) -> str:
    """Render a zero-dependency single-file HTML report with inline SVG summary bars."""
    esc = html.escape
    status_label = "FAIL" if report.error_count > 0 else "PASS"
    status_cls = "fail" if report.error_count > 0 else "pass"
    max_bar = max(1, report.error_count, report.warning_count, report.info_count, len(report.collisions))

    def _bar_row(label: str, count: int, color_hex: str) -> str:
        width = int((count / max_bar) * 260)
        return (
            f'<div class="bar-row"><span>{esc(label)}</span>'
            f'<svg width="280" height="16" role="img" aria-label="{esc(label)}: {count}">'
            f'<rect x="0" y="2" width="260" height="12" rx="6" fill="#eef1f5" />'
            f'<rect x="0" y="2" width="{width}" height="12" rx="6" fill="{color_hex}" />'
            f"</svg><strong>{count}</strong></div>"
        )

    finding_rows = []
    for finding in sorted(report.findings, key=lambda f: (-f.severity.rank, f.path, f.rule_id)):
        loc = f"{finding.path}:{finding.line}" if finding.line else finding.path
        suggestion_html = (
            f'<div class="hint">{esc(finding.suggestion)}</div>' if finding.suggestion else ""
        )
        finding_rows.append(
            "<tr>"
            f'<td><span class="badge {esc(finding.severity.value)}">{esc(finding.severity.value.upper())}</span></td>'
            f"<td><code>{esc(finding.rule_id)}</code></td>"
            f"<td><code>{esc(loc)}</code></td>"
            f"<td>{esc(finding.message)}{suggestion_html}</td>"
            "</tr>"
        )

    collision_rows = []
    for col in report.collisions:
        collision_rows.append(
            "<tr>"
            f'<td><span class="badge {esc(col.severity.value)}">{esc(col.severity.value.upper())}</span></td>'
            f"<td>{esc(col.kind)}</td>"
            f"<td><code>{esc(col.left_name)}</code> &harr; <code>{esc(col.right_name)}</code></td>"
            f"<td>{col.jaccard:.2f}</td>"
            f"<td>{col.tfidf_cosine:.2f}</td>"
            f"<td>{esc(', '.join(col.shared_tokens))}</td>"
            "</tr>"
        )

    collisions_section = (
        "<h2>Trigger Collisions</h2>"
        "<table><thead><tr><th>Severity</th><th>Pair</th><th>Entities</th>"
        "<th>Jaccard</th><th>TF-IDF Cosine</th><th>Shared Tokens</th></tr></thead>"
        f"<tbody>{''.join(collision_rows)}</tbody></table>"
        if collision_rows
        else ""
    )

    findings_table = (
        "<h2>Findings</h2>"
        "<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details</th></tr></thead>"
        f"<tbody>{''.join(finding_rows)}</tbody></table>"
        if finding_rows
        else '<p class="clean">No static issues detected.</p>'
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>skill-eval-gate Layer 0 Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #f6f8fa; color: #1f2328; }}
  .container {{ max-width: 1080px; margin: 32px auto; padding: 0 20px; }}
  .card {{ background: #fff; border: 1px solid #d0d7de; border-radius: 10px; padding: 24px; margin-bottom: 20px; }}
  header {{ display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }}
  h1 {{ margin: 0; font-size: 24px; }}
  h2 {{ margin: 0 0 12px; font-size: 18px; }}
  .meta {{ color: #57606a; font-size: 14px; margin-top: 6px; }}
  .status {{ padding: 6px 14px; border-radius: 999px; font-weight: 700; font-size: 13px; color: #fff; }}
  .status.pass {{ background: #1a7f37; }}
  .status.fail {{ background: #cf222e; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-top: 16px; }}
  .kpi {{ background: #f6f8fa; border: 1px solid #d8dee4; border-radius: 8px; padding: 12px 14px; }}
  .kpi .label {{ font-size: 12px; color: #57606a; }}
  .kpi .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  .bar-row {{ display: flex; align-items: center; gap: 12px; margin: 8px 0; font-size: 13px; }}
  .bar-row span {{ width: 90px; color: #57606a; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid #d8dee4; vertical-align: top; }}
  th {{ color: #57606a; font-weight: 600; }}
  code {{ background: #eff1f3; padding: 2px 5px; border-radius: 4px; font-size: 12px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; }}
  .badge.error {{ background: #cf222e; }}
  .badge.warning {{ background: #9a6700; }}
  .badge.info {{ background: #0969da; }}
  .hint {{ color: #57606a; font-size: 12px; margin-top: 4px; }}
  .clean {{ color: #1a7f37; font-weight: 600; }}
  footer {{ color: #57606a; font-size: 12px; text-align: center; margin: 24px 0; }}
</style>
</head>
<body>
<div class="container">
  <div class="card">
    <header>
      <div>
        <h1>skill-eval-gate &mdash; Layer 0 Static Audit</h1>
        <div class="meta">Target: <code>{esc(report.target)}</code> &middot; Duration: {report.duration_ms:.1f} ms</div>
      </div>
      <span class="status {status_cls}">{status_label}</span>
    </header>
    <div class="grid">
      <div class="kpi"><div class="label">Skills Scanned</div><div class="val">{len(report.skills)}</div></div>
      <div class="kpi"><div class="label">MCP Tools Scanned</div><div class="val">{len(report.tools)}</div></div>
      <div class="kpi"><div class="label">Errors</div><div class="val">{report.error_count}</div></div>
      <div class="kpi"><div class="label">Warnings</div><div class="val">{report.warning_count}</div></div>
      <div class="kpi"><div class="label">Collisions</div><div class="val">{len(report.collisions)}</div></div>
    </div>
  </div>
  <div class="card">
    <h2>Severity Breakdown</h2>
    {_bar_row("Errors", report.error_count, "#cf222e")}
    {_bar_row("Warnings", report.warning_count, "#d29922")}
    {_bar_row("Info", report.info_count, "#0969da")}
    {_bar_row("Collisions", len(report.collisions), "#8250df")}
  </div>
  <div class="card">{collisions_section}</div>
  <div class="card">{findings_table}</div>
  <footer>Generated by skill-eval-gate v0.1.0 &middot; Evan A. Xiong</footer>
</div>
</body>
</html>
"""
