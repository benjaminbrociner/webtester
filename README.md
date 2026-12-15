# WebTester — OWASP Top 10 (2025) Web Scanner

[![tests](https://github.com/benjaminbrociner/webtester/actions/workflows/tests.yml/badge.svg)](https://github.com/benjaminbrociner/webtester/actions/workflows/tests.yml) ![license: MIT](https://img.shields.io/badge/license-MIT-green) ![python: 3.11+](https://img.shields.io/badge/python-3.11+-blue)

WebTester is a web scanner that checks a website you own, or are allowed to test, against the
[OWASP Top 10 (2025)](https://owasp.org/Top10/), the industry's list of the most common web-application security
risks. You can run it as a local web app or from the command line (for example in a CI pipeline).

It crawls the site, runs the checks for one category or all ten, and reports each finding with:

- **what was found**, including the exact URL and the request/response that shows it
- **how serious it is** (critical → info) and **how confident** the scanner is
- **why it matters**, the matching **CWE** ID, and **how to fix it**

Scans run in the background with live progress and can be cancelled while running. They are kept in a history so you can download reports
(HTML, JSON, SARIF) and compare two scans to see what was fixed and what is new.

> ⚠️ **Only scan systems you own or have written permission to test.** Scanning other sites can be illegal.

## Who it's for

- **Developers and site owners** who want to check their own site before release, or on every deploy.
- **Students and people learning web security** who want to see what each OWASP category looks like on a real site.
- **Security testers** who want a fast first pass before a deeper manual assessment.

## What it is — and what it isn't

**It is** a *black-box* scanner. It only sees what a visitor sees: HTTP responses, headers, cookies, page content
and how the server reacts to unusual input. It doesn't need source code or server access. If you give it a
session cookie or `Authorization` header, it can also scan the logged-in part of a site.

**It is not** a replacement for a penetration test or code review. Some risks, such as business-logic flaws or
whether the server keeps proper logs, can't be judged from outside. A clean result means "nothing found with
these checks", not "secure".

**It is built to avoid false alarms and harm:**

- Before reporting a file or page, it confirms the page really exists and that its content matches.
- Reflection tests use unique markers.
- It never sends PUT/DELETE/PATCH requests, never guesses passwords and never submits purchases.
- The default `safe` profile submits no forms: POST-form injection tests, the XXE test and the login-throttling
  test only run in the `full` profile.
- The crawler skips logout and delete links, including those listed in `sitemap.xml`, and stays on the target's
  site (its host, the `www.` variant, and its port).
- Your session cookie and headers are only sent to the exact target origin (same scheme, host and port). They are
  never sent over plain HTTP when the target is HTTPS, nor to the `www.` variant, another port or another host;
  the one exception is the upgrade of an `http://` target to `https://` on the same host.
- Loopback, private, link-local and cloud-metadata addresses (e.g. `127.0.0.1`, `10.0.0.0/8`, `169.254.169.254`)
  are refused unless you opt in with `WEBTESTER_ALLOW_PRIVATE=1` or `--allow-private`. The check uses the resolved
  IP address of every connection, redirects included, so a host name pointing at an internal address is refused too.
- Evidence never contains secret values seen on the target (cookie values, tokens, session IDs, password hashes):
  only their names.

## What each category checks

| ID | Category | What the scanner looks for |
|----|----------|----------------------------|
| A01 | Broken Access Control | Exposed sensitive files (`.env`, `.git`, database dumps), admin pages reachable without login, web-root path traversal, risky HTTP methods (read-only checks) |
| A02 | Security Misconfiguration | Missing security headers and weak cookie flags on every crawled page, version banners, directory listings, default and debug/diagnostic pages, GraphQL introspection, public API specs |
| A03 | Software Supply Chain Failures | Front-end libraries with known vulnerabilities (checked against [OSV.dev](https://osv.dev) plus a built-in list), exposed dependency/lock files, CMS version disclosure |
| A04 | Cryptographic Failures | HTTPS availability and redirect, HSTS, certificate problems (expired, self-signed, wrong host), old TLS versions, mixed content |
| A05 | Injection | SQL injection, reflected XSS, OS command injection, template injection, NoSQL/LDAP errors, header (CRLF) injection, XXE — on every parameter, form and API endpoint the crawler finds |
| A06 | Insecure Design | Sensitive data in URLs, APIs returning sensitive fields, prices/roles trusted from hidden form fields, forms without CSRF protection, tokens in browser storage |
| A07 | Authentication Failures | Login forms sent over HTTP or with GET, missing brute-force throttling, weak password rules, session IDs in URLs, weak JWTs, Basic auth over HTTP, and whether your supplied session works |
| A08 | Software or Data Integrity Failures | Third-party scripts without Subresource Integrity, unpinned CDN versions, serialized objects in cookies/fields, exposed CI/CD files |
| A09 | Security Logging and Alerting Failures | Only signals visible from outside: CSP/NEL violation reporting, `security.txt`, request-ID headers, whether obvious attack requests are blocked |
| A10 | Mishandling of Exceptional Conditions | Sends malformed input (bad JSON, wrong types, oversized or invalid encodings) to pages and API endpoints and looks for crashes, stack traces and debug error pages; also reports sites that answer missing pages with HTTP 2xx (soft 404) |

The crawler also reads `sitemap.xml`, OpenAPI/Swagger specifications and GraphQL endpoints, so API routes that no
page links to are tested too.

## Quick start (web app)

Requires **Python 3.11 or newer** and git.

```bash
git clone https://github.com/benjaminbrociner/webtester.git
cd webtester
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python3 WebInterface
```

The virtual environment keeps the dependencies out of your system Python (Debian and Ubuntu
refuse a plain `pip install` outside one). Activate it again in every new terminal before
running `WebInterface`, `scan.py` or the tests.

The web app is served by [Waitress](https://docs.pylonsproject.org/projects/waitress/) (`FLASK_DEBUG=1` uses
Flask's development server instead). Open <http://localhost:5000>, then:

1. Enter a target, for example `example.com` or `https://example.com/app`. Local lab targets such as
   `192.168.1.10:8080` need `WEBTESTER_ALLOW_PRIVATE=1` (see [Settings](#settings-environment-variables)).
2. Optionally open **Scan options**.
3. Confirm that you are authorised to test the target.
4. Click **Scan all categories**, or click a single category card.

Results show up as each category finishes. The **Scan history** section lists past scans; from there you can
open, export, delete or compare them.

### Scan options

| Option | Meaning |
|--------|---------|
| **Profile** | `passive`: only reads pages a visitor would see, with no test inputs. `safe` (default): the standard checks with test inputs in URL parameters and a few deliberately unparseable requests; no forms are submitted. `full`: also submits forms (POST-form injection, XXE, login throttling), crawls more pages and tests more inputs, so it is slower and can create data on the target. |
| **Max pages** | Crawl budget. Default 25 (100 in `full`), up to 500. |
| **Rate limit** | Maximum requests per second (0.1–1000), so you don't overload the site. `0` means no limit. |
| **Headers / Cookie** | Sent with every request to the exact target origin for logged-in scanning, e.g. `Authorization: Bearer …` or `sessionid=…`. They are never saved in the history. If the site redirects to `https://` or to `www.`, enter that final address as the target. |

### Reports

Every scan can be exported from the results panel, or from `GET /api/scans/<id>/report?format=…`:

- **HTML**: a readable report. Open it and use your browser's *Print → Save as PDF* for a PDF.
- **JSON**: the full scan record.
- **SARIF 2.1.0**: for GitHub code scanning and other security dashboards.

**Compare** lists findings that are *new*, *fixed* and *still present* between two scans, plus *not re-tested*
ones (for example when the newer scan used a different profile or a check was skipped), so a skipped check is
never mistaken for a fix.

### Settings (environment variables)

| Variable | Default | Meaning |
|----------|---------|---------|
| `WEBTESTER_HOST` | `127.0.0.1` | Interface to listen on. Anyone who can reach it can make your machine scan any host. |
| `WEBTESTER_PORT` | `5000` | Port for the web interface. |
| `WEBTESTER_DB` | `./webtester.db` | SQLite file holding the scan history. |
| `WEBTESTER_ALLOWED_TARGETS` | *(any public host)* | Comma-separated allowlist of hosts, `*.domain`, IPs or CIDRs (e.g. `example.com,*.example.com,10.0.0.0/8`). Applies to the web app, the CLI and every redirect the scanner follows. Private ranges additionally need `WEBTESTER_ALLOW_PRIVATE=1`. |
| `WEBTESTER_ALLOW_PRIVATE` | off | `1` allows loopback, private, link-local and other non-public addresses as targets (local labs, test VMs). Off by default so an exposed instance cannot be used to probe internal networks or cloud metadata endpoints. The CLI equivalent is `--allow-private`. |
| `WEBTESTER_ALLOWED_HOSTS` | *(none)* | Extra host names the web UI may be opened under (e.g. behind a reverse proxy). By default only `localhost`, `127.0.0.1` and `[::1]` are accepted, which blocks DNS-rebinding attacks from malicious websites. |
| `WEBTESTER_HISTORY_LIMIT` | `200` | Finished scans kept in the history; older ones are deleted automatically. |
| `FLASK_DEBUG` | off | `1` turns on the Flask debugger. Use only on localhost. |

## Command line and CI/CD

```bash
python3 scan.py https://staging.example.com                         # all categories, text summary
python3 scan.py 127.0.0.1:8080 -c A02,A05 --profile full --allow-private   # local lab target
python3 scan.py https://app.example.com -H "Authorization: Bearer $TOKEN" --cookie "sid=..."
python3 scan.py https://staging.example.com --format sarif -o webtester.sarif --fail-on high
```

| Exit code | Meaning |
|-----------|---------|
| `0` | Finished, nothing at or above `--fail-on` (default `high`; use `none` to never fail) |
| `1` | Findings at or above the `--fail-on` severity — use this to block a deploy |
| `2` | Error: unreachable target, target not allowed, bad arguments, or a category crashed |

Other flags: `--max-pages`, `--rate`, `--no-osv` (don't contact osv.dev), `--format text|json|html|sarif`,
`--allow-private` (allow loopback / private targets) and `--save` (store the result in the history database). Run `python3 scan.py --help` for all of them.

## Docker

```bash
docker build -t webtester .
docker run --rm -p 127.0.0.1:5000:5000 -v webtester-data:/data webtester
```

Publish the port to `127.0.0.1` only, as shown above, and/or set `-e WEBTESTER_ALLOWED_TARGETS=...`. The container
runs the web app with Waitress as a non-root user and keeps its history in the `/data` volume. Internal and
loopback targets are refused unless you add `-e WEBTESTER_ALLOW_PRIVATE=1` (inside the container, `localhost` is the
container itself). For the CLI: `docker run --rm webtester python scan.py https://staging.example.com`.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The suite starts two practice sites from `tests/targets.py` on free local ports (it sets
`WEBTESTER_ALLOW_PRIVATE=1` for itself, since they run on `127.0.0.1`):

- A **deliberately vulnerable** site. Every scanner must find its planted issues.
- A **hardened single-page app** that answers every URL with the same page. This is the false-positive trap: no
  scanner may report anything medium or worse there.

The suite also covers the base engine (crawler, profiles, rate limit, error handling), the tool's own safety
(credential scope, allowlist and non-public-address refusal on redirects, crawler scope, secret redaction,
no form submissions in `safe`, Host/Origin checks), the API, background jobs,
history, reports, compare and the CLI exit codes. GitHub Actions runs it on every push
(`.github/workflows/tests.yml`).

You can also start the practice sites by hand:

```bash
python3 tests/targets.py vuln 5101   # deliberately vulnerable
python3 tests/targets.py safe 5102   # hardened single-page app
WEBTESTER_ALLOW_PRIVATE=1 python3 scan.py 127.0.0.1:5101   # scan one of them
```

## Project layout

```
WebInterface              Flask app: web UI + JSON API
scan.py                   Command-line scanner (CI-friendly exit codes)
scanners/base.py          Shared engine: options, crawler, HTTP, not-found detection, findings, risk level
scanners/a01_… a10_…      One scanner per OWASP category
service/jobs.py           Background scan jobs (shared by the web app and the CLI)
service/storage.py        SQLite scan history (credentials are never stored)
service/reports.py        HTML / JSON / SARIF reports and scan comparison
service/policy.py         Target allowlist and non-public address guard
templates/, static/       Web interface
tests/                    Practice sites and the pytest suite
Dockerfile                Container image
```

## Known limitations

- A01 does not yet test URL parameters for path traversal, CORS settings, open redirects, or access between two
  user accounts.
- Logged-in scanning uses a session you supply; the scanner does not log in by itself.
- A09 can only report indirect signals; real logging and alerting happen on the server.
- Results are a starting point. Confirm important findings manually before acting on them.

## License

[MIT](LICENSE)
