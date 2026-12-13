"""Report rendering (JSON, CSV, HTML, Markdown, plain text)."""

from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any

from tlswaf.errors import ReportError
from tlswaf.models import Report
from tlswaf.utils import atomic_write_text, ensure_parent_dir

SUPPORTED_FORMATS = ("json", "csv", "html", "md", "txt")


def render_report(report: Report, fmt: str) -> str:
    """Render a report to a string in the requested format."""
    fmt_norm = fmt.lower().strip()
    if fmt_norm not in SUPPORTED_FORMATS:
        raise ReportError(f"Unsupported report format: {fmt}")
    if not report.summary:
        report.compute_summary()

    if fmt_norm == "json":
        return _render_json(report)
    if fmt_norm == "csv":
        return _render_csv(report)
    if fmt_norm == "html":
        return _render_html(report)
    if fmt_norm == "md":
        return _render_markdown(report)
    if fmt_norm == "txt":
        return _render_text(report)
    raise ReportError(f"Unsupported report format: {fmt}")  # pragma: no cover


def write_report(report: Report, fmt: str, path: str | Path) -> Path:
    """Render and write a report to disk."""
    out_path = Path(path)
    content = render_report(report, fmt)
    try:
        atomic_write_text(out_path, content)
    except OSError as exc:
        raise ReportError(f"Could not write report to '{out_path}': {exc}") from exc
    return out_path


def default_report_path(output_dir: str | Path, prefix: str, fmt: str) -> Path:
    """Return the default report path for a format."""
    ext = "md" if fmt == "md" else fmt
    safe_prefix = "".join(c for c in prefix if c.isalnum() or c in "._-") or "tlswaf-report"
    return Path(output_dir) / f"{safe_prefix}.{ext}"


def write_reports(
    report: Report,
    *,
    formats: list[str],
    output_dir: str | Path,
    prefix: str = "tlswaf-report",
) -> list[Path]:
    """Write multiple report formats and return their paths."""
    out_dir = Path(output_dir)
    ensure_parent_dir(out_dir / "dummy")
    paths: list[Path] = []
    for fmt in formats:
        fmt_norm = (
            "md" if fmt.lower() == "markdown" else ("txt" if fmt.lower() == "text" else fmt.lower())
        )
        path = default_report_path(out_dir, prefix, fmt_norm)
        write_report(report, fmt_norm, path)
        paths.append(path)
    return paths


def _render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def _render_csv(report: Report) -> str:
    output = io.StringIO()
    fieldnames = [
        "finding_id",
        "title",
        "severity",
        "status",
        "category",
        "target",
        "description",
        "evidence",
        "remediation",
        "references",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    for f in report.findings:
        writer.writerow(
            {
                "finding_id": f.id,
                "title": f.title,
                "severity": f.severity.value,
                "status": f.status.value,
                "category": f.category,
                "target": f.target,
                "description": f.description,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "references": "; ".join(f.references),
            }
        )
    return output.getvalue()


def _render_markdown(report: Report) -> str:
    d = report.to_dict()
    meta = d["metadata"]
    summary = d["summary"]
    lines: list[str] = []
    lines.append("# TLS/WAF Configuration Audit Report")
    lines.append("")
    lines.append("## Assessment summary")
    lines.append("")
    lines.append(f"- **Tool:** {meta['tool']} {meta['version']}")
    lines.append(f"- **Target:** {d.get('target', '')}")
    lines.append(f"- **Overall status:** {summary.get('overall_status', 'unknown').upper()}")
    lines.append(f"- **Total findings:** {summary.get('total_findings', 0)}")
    lines.append(f"- **Started:** {meta.get('started_at', '')}")
    lines.append(f"- **Finished:** {meta.get('finished_at', '')}")
    lines.append(f"- **Duration (s):** {meta.get('duration_seconds', 0)}")
    lines.append(f"- **Dry run:** {meta.get('dry_run', False)}")
    lines.append("")

    lines.append("### Severity counts")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---:|")
    for sev, count in (summary.get("by_severity") or {}).items():
        lines.append(f"| {sev} | {count} |")
    lines.append("")

    tls = d.get("tls")
    if isinstance(tls, dict):
        lines.append("## TLS / certificate information")
        lines.append("")
        lines.append(f"- **Negotiated protocol:** {tls.get('negotiated_protocol', '')}")
        lines.append(f"- **Negotiated cipher:** {tls.get('negotiated_cipher', '')}")
        lines.append(f"- **Cipher bits:** {tls.get('negotiated_cipher_bits', '')}")
        cert = tls.get("certificate")
        if isinstance(cert, dict):
            lines.append(f"- **Subject:** {cert.get('subject', {})}")
            lines.append(f"- **Issuer:** {cert.get('issuer', {})}")
            lines.append(f"- **Not before:** {cert.get('not_before', '')}")
            lines.append(f"- **Not after:** {cert.get('not_after', '')}")
            lines.append(f"- **Days until expiry:** {cert.get('days_until_expiry', '')}")
            lines.append(f"- **Verified:** {cert.get('verified', '')}")
            lines.append(f"- **Hostname match:** {cert.get('hostname_match', '')}")
            lines.append(f"- **SHA-256 fingerprint:** {cert.get('sha256_fingerprint', '')}")
            if cert.get("verification_error"):
                lines.append(f"- **Verification error:** {cert.get('verification_error', '')}")
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not d.get("findings"):
        lines.append("No findings.")
        lines.append("")
    else:
        lines.append("| ID | Severity | Status | Category | Title | Target |")
        lines.append("|---|---|---|---|---|---|")
        for f in d["findings"]:
            lines.append(
                f"| {f['id']} | {f['severity']} | {f['status']} | {f['category']} | "
                f"{_md_escape(f['title'])} | {_md_escape(f.get('target', ''))} |"
            )
        lines.append("")

        for f in d["findings"]:
            lines.append(f"### {f['id']}: {f['title']}")
            lines.append("")
            lines.append(f"- **Severity:** {f['severity']}")
            lines.append(f"- **Status:** {f['status']}")
            lines.append(f"- **Category:** {f['category']}")
            lines.append(f"- **Target:** {f.get('target', '')}")
            lines.append(f"- **Description:** {f['description']}")
            if f.get("evidence"):
                lines.append(f"- **Evidence:** `{f['evidence']}`")
            if f.get("remediation"):
                lines.append(f"- **Remediation:** {f['remediation']}")
            if f.get("references"):
                lines.append(f"- **References:** {', '.join(f['references'])}")
            lines.append("")

    lines.append("## Limitations / false-positive notes")
    lines.append("")
    limitations = d.get("limitations") or []
    if not limitations:
        lines.append("- No additional limitations recorded.")
    else:
        for item in limitations:
            lines.append(f"- {item}")
    lines.append("")

    lines.append("## Scope")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps(d.get("scope", {}), indent=2, ensure_ascii=False))
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def _md_escape(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def _render_text(report: Report) -> str:
    d = report.to_dict()
    meta = d["metadata"]
    summary = d["summary"]
    out: list[str] = []
    out.append("TLS/WAF CONFIGURATION AUDIT REPORT")
    out.append("=" * 60)
    out.append(f"Tool: {meta['tool']} {meta['version']}")
    out.append(f"Target: {d.get('target', '')}")
    out.append(f"Overall status: {summary.get('overall_status', 'unknown').upper()}")
    out.append(f"Total findings: {summary.get('total_findings', 0)}")
    out.append(f"Started: {meta.get('started_at', '')}")
    out.append(f"Finished: {meta.get('finished_at', '')}")
    out.append(f"Duration (s): {meta.get('duration_seconds', 0)}")
    out.append("")
    out.append("Severity counts:")
    for sev, count in (summary.get("by_severity") or {}).items():
        out.append(f"  - {sev}: {count}")
    out.append("")

    tls = d.get("tls")
    if isinstance(tls, dict):
        out.append("TLS / certificate:")
        out.append(f"  Negotiated protocol: {tls.get('negotiated_protocol', '')}")
        out.append(f"  Negotiated cipher: {tls.get('negotiated_cipher', '')}")
        cert = tls.get("certificate")
        if isinstance(cert, dict):
            out.append(f"  Subject: {cert.get('subject', {})}")
            out.append(f"  Issuer: {cert.get('issuer', {})}")
            out.append(f"  Not after: {cert.get('not_after', '')}")
            out.append(f"  Days until expiry: {cert.get('days_until_expiry', '')}")
            out.append(f"  Verified: {cert.get('verified', '')}")
            out.append(f"  SHA-256: {cert.get('sha256_fingerprint', '')}")
        out.append("")

    out.append("Findings:")
    out.append("-" * 60)
    for f in d.get("findings", []):
        out.append(f"[{f['severity'].upper()}] [{f['status'].upper()}] {f['id']}: {f['title']}")
        out.append(f"  Category: {f['category']}")
        out.append(f"  Target: {f.get('target', '')}")
        out.append(f"  Description: {f['description']}")
        if f.get("evidence"):
            out.append(f"  Evidence: {f['evidence']}")
        if f.get("remediation"):
            out.append(f"  Remediation: {f['remediation']}")
        out.append("")

    out.append("Limitations / false-positive notes:")
    for item in d.get("limitations") or ["No additional limitations recorded."]:
        out.append(f"  - {item}")
    out.append("")
    return "\n".join(out)


def _render_html(report: Report) -> str:
    d = report.to_dict()
    meta = d["metadata"]
    summary = d["summary"]
    findings = d.get("findings", [])
    tls = d.get("tls")
    limitations = d.get("limitations") or ["No additional limitations recorded."]

    severity_counts = summary.get("by_severity") or {}
    status_counts = summary.get("by_status") or {}
    overall = str(summary.get("overall_status", "unknown")).upper()
    total = int(summary.get("total_findings", 0))

    def esc(value: Any) -> str:
        return html.escape(str(value) if value is not None else "")

    max_count = max([int(v) for v in severity_counts.values()] + [1])
    bars: list[str] = []
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = int(severity_counts.get(sev, 0))
        pct = int((count / max_count) * 100) if max_count else 0
        bars.append(
            f"""
            <div class="bar-row">
              <div class="bar-label">{esc(sev)}</div>
              <div class="bar-track"><div class="bar-fill sev-{esc(sev)}" style="width:{pct}%"></div></div>
              <div class="bar-count">{count}</div>
            </div>"""
        )

    rows: list[str] = []
    for f in findings:
        rows.append(
            f"""
        <tr data-severity="{esc(f.get("severity", ""))}" data-status="{esc(f.get("status", ""))}" data-category="{esc(f.get("category", ""))}">
          <td><span class="pill sev-{esc(f.get("severity", ""))}">{esc(f.get("severity", ""))}</span></td>
          <td><span class="pill status-{esc(f.get("status", ""))}">{esc(f.get("status", ""))}</span></td>
          <td>{esc(f.get("id", ""))}</td>
          <td>{esc(f.get("category", ""))}</td>
          <td class="title-cell">{esc(f.get("title", ""))}</td>
          <td>{esc(f.get("target", ""))}</td>
          <td class="details-cell">
            <details>
              <summary>Details</summary>
              <div class="detail-body">
                <p><strong>Description:</strong> {esc(f.get("description", ""))}</p>
                <p><strong>Evidence:</strong> <code>{esc(f.get("evidence", ""))}</code></p>
                <p><strong>Remediation:</strong> {esc(f.get("remediation", ""))}</p>
                <p><strong>References:</strong> {esc(", ".join(f.get("references") or []))}</p>
              </div>
            </details>
          </td>
        </tr>"""
        )

    cert_html = "<p>No certificate data captured.</p>"
    if isinstance(tls, dict):
        cert = tls.get("certificate")
        cert_block = ""
        if isinstance(cert, dict):
            cert_block = f"""
            <div class="kv-grid">
              <div><span class="k">Subject</span><span class="v">{esc(cert.get("subject", {}))}</span></div>
              <div><span class="k">Issuer</span><span class="v">{esc(cert.get("issuer", {}))}</span></div>
              <div><span class="k">Not before</span><span class="v">{esc(cert.get("not_before", ""))}</span></div>
              <div><span class="k">Not after</span><span class="v">{esc(cert.get("not_after", ""))}</span></div>
              <div><span class="k">Days until expiry</span><span class="v">{esc(cert.get("days_until_expiry", ""))}</span></div>
              <div><span class="k">Verified</span><span class="v">{esc(cert.get("verified", ""))}</span></div>
              <div><span class="k">Hostname match</span><span class="v">{esc(cert.get("hostname_match", ""))}</span></div>
              <div><span class="k">Signature algorithm</span><span class="v">{esc(cert.get("signature_algorithm", ""))}</span></div>
              <div><span class="k">Public key</span><span class="v">{esc(cert.get("public_key_type", ""))} {esc(cert.get("public_key_bits", ""))}</span></div>
              <div><span class="k">SHA-256 fingerprint</span><span class="v mono">{esc(cert.get("sha256_fingerprint", ""))}</span></div>
              <div><span class="k">Verification error</span><span class="v">{esc(cert.get("verification_error", ""))}</span></div>
            </div>"""
        cert_html = f"""
            <div class="kv-grid">
              <div><span class="k">Negotiated protocol</span><span class="v">{esc(tls.get("negotiated_protocol", ""))}</span></div>
              <div><span class="k">Negotiated cipher</span><span class="v">{esc(tls.get("negotiated_cipher", ""))}</span></div>
              <div><span class="k">Cipher bits</span><span class="v">{esc(tls.get("negotiated_cipher_bits", ""))}</span></div>
            </div>
            {cert_block}"""

    limitations_html = "".join(f"<li>{esc(item)}</li>" for item in limitations)
    rows_html = (
        "".join(rows) if rows else '<tr><td colspan="7" class="empty">No findings.</td></tr>'
    )
    overall_class = f"overall-{overall.lower()}"

    html_out = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TLS/WAF Audit Report - {esc(d.get("target", ""))}</title>
  <style>
    :root {{
      --bg: #f6f8fb; --surface: #ffffff; --surface2: #f0f4f8; --text: #17202a;
      --muted: #5f6b76; --border: #d8e1ea; --accent: #1f6feb; --good: #1a7f37;
      --warn: #9a6700; --bad: #cf222e; --crit: #82071e; --info: #0969da;
      --shadow: 0 1px 2px rgba(0,0,0,.05), 0 4px 12px rgba(0,0,0,.04);
    }}
    [data-theme="dark"] {{
      --bg: #0d1117; --surface: #161b22; --surface2: #1c2430; --text: #e6edf3;
      --muted: #9da7b3; --border: #30363d; --accent: #58a6ff; --good: #3fb950;
      --warn: #d29922; --bad: #f85149; --crit: #ff7b72; --info: #58a6ff;
      --shadow: none;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: var(--bg); color: var(--text); line-height: 1.45; }}
    .wrap {{ max-width: 1400px; margin: 0 auto; padding: 24px; }}
    header {{ display: flex; justify-content: space-between; gap: 16px; align-items: flex-start; margin-bottom: 20px; flex-wrap: wrap; }}
    h1 {{ margin: 0 0 6px 0; font-size: 28px; }}
    h2 {{ margin: 0 0 14px 0; font-size: 20px; }}
    .sub {{ color: var(--muted); margin: 0; }}
    .btn {{ background: var(--surface2); color: var(--text); border: 1px solid var(--border); padding: 8px 12px; border-radius: 8px; cursor: pointer; font: inherit; }}
    .btn:hover {{ border-color: var(--accent); }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 20px; }}
    .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; box-shadow: var(--shadow); }}
    .card .label {{ color: var(--muted); font-size: 13px; text-transform: uppercase; letter-spacing: .04em; }}
    .card .value {{ font-size: 28px; font-weight: 700; margin-top: 6px; }}
    .card .value.small {{ font-size: 16px; font-weight: 600; word-break: break-word; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 20px; }}
    @media (max-width: 960px) {{ .grid {{ grid-template-columns: 1fr; }} }}
    .panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px; box-shadow: var(--shadow); margin-bottom: 20px; }}
    .bar-row {{ display: grid; grid-template-columns: 80px 1fr 40px; gap: 10px; align-items: center; margin-bottom: 10px; }}
    .bar-label {{ font-size: 13px; color: var(--muted); text-transform: capitalize; }}
    .bar-track {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 999px; height: 12px; overflow: hidden; }}
    .bar-fill {{ height: 100%; min-width: 0; }}
    .bar-count {{ text-align: right; font-variant-numeric: tabular-nums; }}
    .sev-critical {{ background: var(--crit); }} .sev-high {{ background: var(--bad); }}
    .sev-medium {{ background: var(--warn); }} .sev-low {{ background: #6e7781; }}
    .sev-info {{ background: var(--info); }}
    .kv-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px 16px; margin-top: 10px; }}
    .k {{ display: block; font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; margin-bottom: 2px; }}
    .v {{ display: block; word-break: break-word; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }}
    .filters {{ display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; align-items: center; }}
    .filters input, .filters select {{ background: var(--surface2); color: var(--text); border: 1px solid var(--border); padding: 8px 10px; border-radius: 8px; font: inherit; }}
    .filters input {{ min-width: 220px; flex: 1; }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: top; text-align: left; }}
    th {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; background: var(--surface); }}
    .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; color: #fff; text-transform: lowercase; }}
    .pill.status-pass {{ background: var(--good); }} .pill.status-fail {{ background: var(--bad); }}
    .pill.status-warn {{ background: var(--warn); }} .pill.status-unknown {{ background: #6e7781; }}
    .title-cell {{ min-width: 220px; }} .details-cell {{ min-width: 280px; }}
    details summary {{ cursor: pointer; color: var(--accent); }}
    .detail-body p {{ margin: 6px 0; }}
    code {{ background: var(--surface2); padding: 1px 4px; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; word-break: break-word; }}
    .empty {{ color: var(--muted); text-align: center; padding: 22px; }}
    .meta {{ color: var(--muted); font-size: 13px; margin-top: 6px; }}
    ul {{ margin: 8px 0 0 18px; }}
    footer {{ color: var(--muted); font-size: 13px; margin-top: 18px; padding: 8px 4px; }}
    .overall-pass {{ color: var(--good); }} .overall-fail {{ color: var(--bad); }}
    .overall-warn {{ color: var(--warn); }} .overall-unknown {{ color: var(--muted); }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>TLS/WAF Configuration Audit Report</h1>
        <p class="sub">Defensive assessment report — {esc(meta.get("tool", "tlswaf"))} v{esc(meta.get("version", ""))}</p>
        <p class="meta">Target: <strong>{esc(d.get("target", ""))}</strong> &middot; Generated: {esc(meta.get("finished_at", ""))} &middot; Duration: {esc(meta.get("duration_seconds", 0))}s</p>
      </div>
      <div>
        <button class="btn" id="themeToggle" type="button">Toggle theme</button>
      </div>
    </header>

    <section class="cards">
      <div class="card"><div class="label">Overall status</div><div class="value {overall_class}">{esc(overall)}</div></div>
      <div class="card"><div class="label">Total findings</div><div class="value">{total}</div></div>
      <div class="card"><div class="label">Critical / High</div><div class="value">{int(severity_counts.get("critical", 0))} / {int(severity_counts.get("high", 0))}</div></div>
      <div class="card"><div class="label">Pass / Fail / Warn</div><div class="value small">{int(status_counts.get("pass", 0))} / {int(status_counts.get("fail", 0))} / {int(status_counts.get("warn", 0))}</div></div>
      <div class="card"><div class="label">Target</div><div class="value small">{esc(d.get("target", ""))}</div></div>
      <div class="card"><div class="label">Dry run</div><div class="value small">{esc(meta.get("dry_run", False))}</div></div>
    </section>

    <div class="grid">
      <section class="panel">
        <h2>Severity distribution</h2>
        {"".join(bars)}
      </section>
      <section class="panel">
        <h2>TLS / certificate</h2>
        {cert_html}
      </section>
    </div>

    <section class="panel">
      <h2>Findings</h2>
      <div class="filters">
        <input id="filterText" type="search" placeholder="Filter findings (id, title, category, target)..." aria-label="Filter findings">
        <select id="filterSeverity" aria-label="Filter by severity">
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <select id="filterStatus" aria-label="Filter by status">
          <option value="">All statuses</option>
          <option value="pass">Pass</option>
          <option value="fail">Fail</option>
          <option value="warn">Warn</option>
          <option value="unknown">Unknown</option>
        </select>
        <button class="btn" id="clearFilters" type="button">Clear</button>
      </div>
      <div class="table-wrap">
        <table id="findingsTable">
          <thead>
            <tr>
              <th>Severity</th><th>Status</th><th>ID</th><th>Category</th><th>Title</th><th>Target</th><th>Details</th>
            </tr>
          </thead>
          <tbody>
            {rows_html}
          </tbody>
        </table>
      </div>
      <p class="meta" id="filterCount"></p>
    </section>

    <section class="panel">
      <h2>Limitations / false-positive notes</h2>
      <ul>{limitations_html}</ul>
    </section>

    <footer>
      Generated by {esc(meta.get("tool", "tlswaf"))} v{esc(meta.get("version", ""))}. Defensive configuration audit only; no bypass/exploit payloads are executed.
    </footer>
  </div>
  <script>
    (function () {{
      const root = document.documentElement;
      const toggle = document.getElementById('themeToggle');
      const stored = localStorage.getItem('tlswaf-theme');
      if (stored) root.setAttribute('data-theme', stored);
      toggle.addEventListener('click', function () {{
        const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-theme', next);
        localStorage.setItem('tlswaf-theme', next);
      }});

      const text = document.getElementById('filterText');
      const sev = document.getElementById('filterSeverity');
      const status = document.getElementById('filterStatus');
      const clear = document.getElementById('clearFilters');
      const rows = Array.from(document.querySelectorAll('#findingsTable tbody tr[data-severity]'));
      const count = document.getElementById('filterCount');

      function apply() {{
        const q = (text.value || '').toLowerCase().trim();
        const s = (sev.value || '').toLowerCase();
        const st = (status.value || '').toLowerCase();
        let shown = 0;
        rows.forEach(function (row) {{
          const hay = row.textContent.toLowerCase();
          const ok = (!q || hay.indexOf(q) !== -1)
            && (!s || row.getAttribute('data-severity') === s)
            && (!st || row.getAttribute('data-status') === st);
          row.style.display = ok ? '' : 'none';
          if (ok) shown++;
        }});
        count.textContent = 'Showing ' + shown + ' of ' + rows.length + ' finding(s).';
      }}
      [text, sev, status].forEach(function (el) {{ el.addEventListener('input', apply); el.addEventListener('change', apply); }});
      clear.addEventListener('click', function () {{ text.value=''; sev.value=''; status.value=''; apply(); }});
      apply();
    }})();
  </script>
</body>
</html>
"""
    return html_out
