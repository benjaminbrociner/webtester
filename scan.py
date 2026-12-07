#!/usr/bin/env python3
"""
WebTester command line — run OWASP 2025 Top 10 checks from a CI pipeline.

    python3 scan.py https://staging.example.com -c all --profile safe --format sarif -o webtester.sarif
    python3 scan.py 127.0.0.1:8080 -c A02,A05 -H "Authorization: Bearer $TOKEN" --fail-on medium

Exit codes: 0 = no findings at/above --fail-on, 1 = findings at/above --fail-on,
2 = usage error, target not allowed/unreachable, or a category failed / scan interrupted.
Only scan systems you own or are authorised to test.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

if sys.version_info < (3, 11):
    sys.exit("WebTester needs Python 3.11 or newer.")

from scanners.base import PROFILES, SEVERITIES, SEVERITY_RANK, ScanOptions
from service import reports
from service.jobs import execute, new_scan
from service.storage import Storage

FORMATS = {"text": reports.to_text, "json": reports.to_json, "html": reports.to_html,
           "sarif": lambda s: json.dumps(reports.to_sarif(s), indent=2)}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="scan.py", description="WebTester OWASP 2025 Top 10 scanner (CLI).",
                                epilog="Exit codes: 0 OK, 1 findings at/above --fail-on, 2 error.")
    p.add_argument("target", help="URL, host, host:port or IP")
    p.add_argument("-c", "--categories", default="all", help="comma-separated ids (A01,A05) or 'all' (default)")
    p.add_argument("--profile", choices=PROFILES, default="safe", help="default: safe")
    p.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'",
                   help="extra request header, e.g. an Authorization header (repeatable)")
    p.add_argument("--cookie", default="", help="raw Cookie header value sent with every request")
    p.add_argument("--max-pages", type=int, help="crawl budget (default depends on profile)")
    p.add_argument("--rate", type=float, default=0.0, help="max requests per second (0 = unlimited)")
    p.add_argument("--no-osv", action="store_true", help="don't query osv.dev for library vulnerabilities")
    p.add_argument("--allow-private", action="store_true", default=None,
                   help="allow loopback / private / link-local targets, e.g. a local lab "
                        "(same as WEBTESTER_ALLOW_PRIVATE=1)")
    p.add_argument("--format", choices=FORMATS, default="text", help="report format (default: text)")
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE (text summary goes to stderr)")
    p.add_argument("--fail-on", choices=(*SEVERITIES[:-1], "none"), default="high",
                   help="exit 1 if a finding at or above this severity exists (default: high)")
    p.add_argument("--save", action="store_true", help="store the result in the history database")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        headers = {}
        for h in args.header:
            name, sep, value = h.partition(":")
            if not sep or not name.strip():
                raise ValueError(f"Header {h!r} is not in 'Name: value' form.")
            headers[name.strip()] = value.strip()
        options = ScanOptions(profile=args.profile, headers=headers, cookies=args.cookie.strip(),
                              max_pages=args.max_pages, rate_limit=args.rate, osv_lookup=not args.no_osv,
                              allow_private=args.allow_private)
        scan = new_scan(args.target, args.categories, options)
    except (ValueError, PermissionError) as exc:
        print(f"scan.py: error: {exc}", file=sys.stderr)
        return 2

    def progress(s: dict) -> None:
        cat = s["current"]
        if cat and s["progress"][cat] == "running":
            print(f"[{cat}] running…", file=sys.stderr, flush=True)

    asyncio.run(execute(scan, options, progress))

    report = FORMATS[args.format](scan)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(report if report.endswith("\n") else report + "\n")
        except OSError as exc:
            print(f"scan.py: error: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
        print(reports.to_text(scan), end="", file=sys.stderr)
    else:
        print(report, end="" if report.endswith("\n") else "\n")
    if args.save:
        Storage().save(scan)

    if scan["status"] != "completed" or "failed" in scan["progress"].values():
        return 2
    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    worst = [s for s, n in scan["summary"]["counts"].items() if n and SEVERITY_RANK[s] >= threshold]
    return 1 if worst else 0


if __name__ == "__main__":
    sys.exit(main())
