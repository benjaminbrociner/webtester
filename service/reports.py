"""
Report formats for a scan record: JSON, SARIF 2.1.0, standalone HTML, plain text,
plus a finding-level diff between two scans.
"""

from __future__ import annotations

import html
import json
import re

from scanners import OWASP_METADATA
from scanners.base import SEVERITIES

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def _is_http_url(value) -> bool:
    """True for absolute http(s) URLs: the only values rendered as links (no javascript:, data: …)."""
    return isinstance(value, str) and value.strip().lower().startswith(("http://", "https://"))


def _findings(scan: dict):
    """(category, result, finding) for every finding, in category order."""
    for cat in scan.get("categories") or sorted(scan.get("results") or {}):
        result = (scan.get("results") or {}).get(cat)
        for f in (result or {}).get("findings") or []:
            yield cat, result, f


# ── JSON ──────────────────────────────────────────────────────
def to_json(scan: dict) -> str:
    return json.dumps(scan, indent=2, ensure_ascii=False)


# ── SARIF ─────────────────────────────────────────────────────
def to_sarif(scan: dict) -> dict:
    rules: list[dict] = []
    rule_index: dict[tuple[str, str], int] = {}
    results: list[dict] = []
    for cat, result, f in _findings(scan):
        key = (cat, f["title"])
        if key not in rule_index:
            slug = re.sub(r"[^a-z0-9]+", "-", f["title"].lower()).strip("-")[:60] or "finding"
            rule_id = f"{cat}/{slug}"
            if any(r["id"] == rule_id for r in rules):
                rule_id += f"-{len(rules)}"
            rule_index[key] = len(rules)
            rules.append({
                "id": rule_id, "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f.get("explanation") or f["title"]},
                "help": {"text": f.get("remediation") or f.get("explanation") or f["title"]},
                "helpUri": result.get("reference") if _is_http_url(result.get("reference"))
                else "https://owasp.org/Top10/",
                "properties": {"tags": [t for t in (cat, f.get("cwe")) if t],
                               "security-severity": SECURITY_SEVERITY[f["severity"]]},
            })
        entry = {"ruleId": rules[rule_index[key]]["id"], "ruleIndex": rule_index[key],
                 "level": SARIF_LEVEL[f["severity"]], "message": {"text": f.get("detail") or f["title"]},
                 "properties": {"severity": f["severity"], "confidence": f.get("confidence"), "category": cat},
                 # every result needs a location for code-scanning dashboards → fall back to the target
                 "locations": [{"physicalLocation": {"artifactLocation": {
                     "uri": f.get("location") or scan.get("target") or "unknown"}}}]}
        results.append(entry)

    notifications = [{"level": "error", "message": {"text": f"{cat}: {r.get('message')}"}}
                     for cat, r in (scan.get("results") or {}).items() if r.get("error")]
    if scan.get("error"):
        notifications.append({"level": "error", "message": {"text": scan["error"]}})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "WebTester", "informationUri": "https://owasp.org/Top10/", "rules": rules}},
            "automationDetails": {"id": f"webtester/{scan.get('id')}"},
            "invocations": [{"executionSuccessful": scan.get("status") == "completed",
                             "toolExecutionNotifications": notifications}],
            "properties": {"target": scan.get("target"), "status": scan.get("status"),
                           "profile": (scan.get("options") or {}).get("profile")},
            "results": results,
        }],
    }


# ── plain text (CLI) ──────────────────────────────────────────
def to_text(scan: dict) -> str:
    s = scan.get("summary") or {}
    counts = s.get("counts") or {}
    lines = [f"WebTester scan {scan.get('id')} of {scan.get('target')} — {scan.get('status')}",
             f"Risk: {s.get('risk_level', 'INFO')}   "
             + "  ".join(f"{sev}: {counts.get(sev, 0)}" for sev in SEVERITIES)]
    if scan.get("error"):
        lines.append(f"Error: {scan['error']}")
    for cat in scan.get("categories") or []:
        r = (scan.get("results") or {}).get(cat)
        state = (scan.get("progress") or {}).get(cat, "")
        if r is None:
            lines.append(f"== {cat} {state}")
            continue
        lines.append(f"== {cat} {r.get('risk_level', 'INFO'):<8} {r.get('summary', '')}")
        for f in r.get("findings") or []:
            loc = f"  @ {f['location']}" if f.get("location") else ""
            lines.append(f"   [{f['severity'].upper():<8}] {f['title']}{loc}")
    return "\n".join(lines) + "\n"


# ── HTML ──────────────────────────────────────────────────────
_CSS = """
:root{--fg:#1d2330;--muted:#5b6475;--line:#d9dde5;--bg:#fff;--soft:#f5f6f9;
--critical:#8b0f1a;--high:#d1361f;--medium:#a35f00;--low:#2f6fb5;--info:#5b6475}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:960px;margin:0 auto;padding:32px 20px}h1{font-size:24px;margin:0 0 4px}
h2{font-size:18px;margin:32px 0 8px;padding-bottom:4px;border-bottom:2px solid var(--line)}
h3{font-size:15px;margin:0 0 6px}.muted{color:var(--muted)}a{color:var(--low)}
table{border-collapse:collapse;width:100%;margin:12px 0}th,td{text-align:left;padding:6px 8px;
border-bottom:1px solid var(--line);vertical-align:top}th{background:var(--soft);font-weight:600}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px;font-weight:600;
text-transform:uppercase}.sev.critical{background:var(--critical)}.sev.high{background:var(--high)}
.sev.medium{background:var(--medium)}.sev.low{background:var(--low)}.sev.info{background:var(--info)}
.sev.error{background:var(--critical);color:#fff}
.finding{border:1px solid var(--line);border-left:4px solid var(--info);border-radius:6px;padding:12px 14px;
margin:12px 0;break-inside:avoid;page-break-inside:avoid}.finding.critical{border-left-color:var(--critical)}
.finding.high{border-left-color:var(--high)}.finding.medium{border-left-color:var(--medium)}
.finding.low{border-left-color:var(--low)}.meta{font-size:12px;color:var(--muted);margin-bottom:6px}
.meta span{margin-right:14px}.label{font-weight:600}pre{background:var(--soft);border:1px solid var(--line);
border-radius:4px;padding:8px;white-space:pre-wrap;word-break:break-word;font-size:12px;margin:6px 0}
.error{color:var(--high)}footer{margin-top:40px;font-size:12px;color:var(--muted)}
td,.meta,h1,h2,h3,p{overflow-wrap:anywhere}
@media print{main{max-width:none;padding:0}body{font-size:11pt}a{color:inherit;text-decoration:none}
a[href^="http://"]::after,a[href^="https://"]::after{content:" (" attr(href) ")";font-size:10pt;
color:var(--muted);overflow-wrap:anywhere}
h2{break-after:avoid;page-break-after:avoid}.sev{-webkit-print-color-adjust:exact;print-color-adjust:exact}
@page{margin:16mm}}
"""


def to_html(scan: dict) -> str:
    e = lambda v: html.escape("" if v is None else str(v))  # noqa: E731
    s = scan.get("summary") or {}
    counts = s.get("counts") or {}
    opts = scan.get("options") or {}
    results = scan.get("results") or {}

    def sev(level: str) -> str:
        level = str(level or "INFO")
        cls = level.lower() if level.lower() in SEVERITIES else "info"
        return f'<span class="sev {cls}">{e(level)}</span>'

    def risk(level, failed: bool) -> str:
        """Same badge rule as the web UI: a failed scan/category shows ERROR, not its (empty) risk."""
        return '<span class="sev error">ERROR</span>' if failed else sev(level or "INFO")

    out = [f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WebTester report – {e(scan.get('target'))}</title><style>{_CSS}</style></head><body><main>
<h1>WebTester security report</h1>
<div class="muted">{e(scan.get('target'))} · scan {e(scan.get('id'))}</div>
<h2>Summary</h2><table>
<tr><th>Target</th><td>{e(scan.get('target'))}</td></tr>
<tr><th>Status</th><td>{e(scan.get('status'))}{f' — <span class="error">{e(scan["error"])}</span>' if scan.get('error') else ''}</td></tr>
<tr><th>Started / finished</th><td>{e(scan.get('created'))} / {e(scan.get('finished') or '—')} (UTC)</td></tr>
<tr><th>Profile</th><td>{e(opts.get('profile'))}{' · authenticated' if opts.get('authenticated') else ''} · max {e(opts.get('max_pages'))} pages{f" · {e(opts.get('rate_limit'))} req/s" if opts.get('rate_limit') else ''}</td></tr>
<tr><th>Overall risk</th><td>{risk(s.get('risk_level'), scan.get('status') == 'failed')}</td></tr>
<tr><th>Findings</th><td>{' '.join(f"{sev(x)} {counts.get(x, 0)}" for x in SEVERITIES)}</td></tr>
</table>
<table><tr><th>Category</th><th>Status</th><th>Risk</th><th>Findings</th><th>Summary</th></tr>"""]
    for cat in scan.get("categories") or []:
        r = results.get(cat) or {}
        title = r.get("title") or (OWASP_METADATA.get(cat) or {}).get("title", "")
        out.append(f"<tr><td>{e(cat)} {e(title)}</td><td>{e((scan.get('progress') or {}).get(cat))}</td>"
                   f"<td>{risk(r.get('risk_level'), True) if r.get('error') else sev(r['risk_level']) if r.get('risk_level') else '—'}</td>"
                   f"<td>{len(r.get('findings') or [])}</td><td>{e(r.get('message') if r.get('error') else r.get('summary', ''))}</td></tr>")
    out.append("</table>")

    for cat in scan.get("categories") or []:
        r = results.get(cat)
        if r is None:
            continue
        ref = r.get("reference")
        if _is_http_url(ref):
            ref_html = f'<a href="{e(ref.strip())}" rel="noopener noreferrer">OWASP reference</a>'
        else:  # never turn javascript:, data: … into a link
            ref_html = f"Reference: {e(ref)}" if ref else ""
        summary = "" if r.get("error") else e(r.get("summary"))  # the error message is shown below
        parts = [p for p in (summary, ref_html) if p]
        out.append(f"<h2>{e(cat)} — {e(r.get('title'))}</h2>"
                   + (f'<p class="muted">{" · ".join(parts)}</p>' if parts else ""))
        if r.get("error"):
            out.append(f'<p class="error">{e(r.get("message"))}</p>')
        elif not r.get("findings"):
            out.append("<p>No findings.</p>")
        for f in r.get("findings") or []:
            meta = [f"<span>{sev(f['severity'])}</span>",
                    f"<span><span class=\"label\">Confidence:</span> {e(f.get('confidence'))}</span>"]
            if f.get("cwe"):
                meta.append(f"<span><span class=\"label\">CWE:</span> {e(f['cwe'])}</span>")
            if f.get("location"):
                meta.append(f"<span><span class=\"label\">Location:</span> {e(f['location'])}</span>")
            block = [f'<div class="finding {e(f["severity"])}"><h3>{e(f["title"])}</h3>',
                     f'<div class="meta">{"".join(meta)}</div><p>{e(f.get("detail"))}</p>']
            if f.get("evidence"):
                block.append(f"<div class=\"label\">Evidence</div><pre>{e(f['evidence'])}</pre>")
            if f.get("remediation"):
                block.append(f"<p><span class=\"label\">Remediation:</span> {e(f['remediation'])}</p>")
            if f.get("explanation"):
                block.append(f"<p class=\"muted\"><span class=\"label\">Why it matters:</span> {e(f['explanation'])}</p>")
            out.append("".join(block) + "</div>")

    out.append("<footer>Generated by WebTester (black-box OWASP Top 10 2025 checks). A clean result means "
               "nothing was found with these checks, not that the site is secure.</footer></main></body></html>")
    return "\n".join(out)


# ── diff ──────────────────────────────────────────────────────
_INCOMPLETE_CHECK = ("Check timed out", "Check failed")


def _skipped(scan: dict, cat: str) -> set[str]:
    return set((((scan.get("results") or {}).get(cat) or {}).get("stats") or {}).get("skipped_checks") or [])


def _untested_reason(cat: str, old: dict, new: dict, profile_changed: bool) -> str | None:
    """Why an old finding in ``cat`` may not have been re-checked by ``new`` (None = it was re-checked)."""
    if profile_changed:
        return "the scans used different profiles"
    result = (new.get("results") or {}).get(cat)
    if result is None:
        state = (new.get("progress") or {}).get(cat)
        return f"category {state} in the new scan" if state else "category not part of the new scan"
    if result.get("error"):
        return "category failed in the new scan"
    if _skipped(new, cat) - _skipped(old, cat):  # checks the old scan ran but the new one skipped
        return "some checks were skipped in the new scan"
    if any(str(f.get("title", "")).startswith(_INCOMPLETE_CHECK) for f in result.get("findings") or []):
        return "some checks timed out or failed in the new scan"
    return None


def diff(old: dict, new: dict) -> dict:
    """Findings keyed by (category, title, location): new, fixed, unchanged and untested between two scans.

    An old finding missing from the new scan only counts as fixed if its check certainly ran again: same
    profile, category scanned without error, no newly skipped / timed-out / failed checks. Otherwise it is
    listed as untested, with a reason.
    """
    def index(scan):
        return {(c, f["title"], f.get("location")): {"category": c, "title": f["title"], "severity": f["severity"],
                                                      "location": f.get("location")}
                for c, _, f in _findings(scan)}

    before, after = index(old), index(new)
    profile_changed = (old.get("options") or {}).get("profile") != (new.get("options") or {}).get("profile")
    reasons = {c: _untested_reason(c, old, new, profile_changed) for c in {k[0] for k in before}}
    gone = [(k, v) for k, v in before.items() if k not in after]
    return {"new": [v for k, v in after.items() if k not in before],
            "fixed": [v for k, v in gone if reasons[k[0]] is None],
            "unchanged": [v for k, v in after.items() if k in before],
            "untested": [{**v, "reason": reasons[k[0]]} for k, v in gone if reasons[k[0]] is not None]}
