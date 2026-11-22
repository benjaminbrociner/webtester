#!/usr/bin/env python3
"""
Local test targets for the scanners. NEVER expose these beyond localhost.

    python3 tests/targets.py vuln 5101   # deliberately vulnerable app (scanners should find a lot)
    python3 tests/targets.py safe 5102   # hardened SPA with a catch-all route (scanners should find ~nothing)
    python3 tests/targets.py edge 5103   # one page per regression case; tests scan a single page as the target

The "safe" target is the false-positive trap: every unknown path returns 200 with the
same index page, the page contains words like "root", "error", "system", "profile",
"querySelector", <pre> blocks and a login form, and it echoes the request path
HTML-escaped. A good scanner reports no medium+ findings against it.
"""
import html
import json
import re
import sys

from flask import Flask, Response, request

# ════════════════════════════════════════════════════════════
#  Vulnerable target
# ════════════════════════════════════════════════════════════
vuln = Flask("vuln")
USERS = [{"id": 1, "username": "alice", "email": "alice@example.com", "password_hash": "5f4dcc3b5aa765d61d8327deb882cf99", "role": "admin"},
         {"id": 2, "username": "bob", "email": "bob@example.com", "password_hash": "e99a18c428cb38d5f260853678922e03", "role": "user"}]


@vuln.after_request
def vuln_headers(resp):
    resp.headers["Server"] = "Apache/2.4.29 (Ubuntu)"
    resp.headers["X-Powered-By"] = "PHP/7.2.24"
    origin = request.headers.get("Origin")
    if origin:  # reflects any origin with credentials
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@vuln.route("/")
def v_index():
    resp = Response(f"""<!doctype html><html><head><title>Vuln Shop</title>
<meta name="generator" content="WordPress 4.7.1">
<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/lodash@latest/lodash.min.js"></script>
<script src="http://cdn.example.net/analytics.js"></script>
<link rel="stylesheet" href="https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css">
<script>localStorage.setItem('auth_token', 'eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWxpY2UifQ.');</script>
</head><body>
<h1>Vuln Shop</h1>
<a href="/item?id=1">Item 1</a> <a href="/search?q=test">Search</a> <a href="/profile?user_id=2">Profile</a>
<a href="/tools">Tools</a> <a href="/logout">Log out</a>
<form action="http://127.0.0.1:{request.host.split(':')[-1]}/login" method="get">
  <input name="username"><input name="password" type="password"><button>Login</button></form>
<form action="/cart/add" method="post"><input type="hidden" name="price" value="19.99">
  <input type="hidden" name="is_admin" value="0"><input name="qty"><button>Buy</button></form>
</body></html>""", mimetype="text/html")
    resp.set_cookie("PHPSESSID", "abc123")  # no Secure / HttpOnly / SameSite
    resp.set_cookie("prefs", "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==")  # Java serialized object
    return resp


@vuln.route("/search", methods=["GET", "POST"])
def v_search():
    q = request.values.get("q", "")
    if "'" in q:
        return Response("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version", 500)
    return f"<html><body><h2>Results for {q}</h2><p>No results.</p></body></html>"  # reflected XSS


@vuln.route("/item")
def v_item():
    raw = request.args.get("id", "1")
    if re.search(r"'\s*(or|OR)\s*'1'\s*=\s*'1", raw) or re.search(r"\bor\b\s+1\s*=\s*1", raw, re.I):
        rows = "".join(f"<li>Item {i}: widget {i}</li>" for i in range(1, 40))
        return f"<html><body><ul>{rows}</ul></body></html>"
    if re.search(r"and\s+'?1'?\s*=\s*'?2", raw, re.I):
        return "<html><body><ul></ul></body></html>"
    if "'" in raw:
        return Response("Warning: mysql_fetch_array() expects parameter 1 to be resource, SQLSTATE[42000]", 500)
    return "<html><body><ul><li>Item 1: widget 1</li></ul></body></html>"


@vuln.route("/ping")
def v_ping():
    host = request.args.get("host", "")
    out = f"PING {html.escape(host)} 56 data bytes"
    for expr in re.findall(r"\$\(\((\d+)\*(\d+)\)\)", host):
        out += f"\n{int(expr[0]) * int(expr[1])}"
    m = re.search(r"[;|&`$]\s*echo\s+([A-Za-z0-9_]+)", host)
    if m:
        out += f"\n{m.group(1)}"
    return Response(out, mimetype="text/plain")


@vuln.route("/hello")
def v_hello():
    name = request.args.get("name", "world")
    name = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", lambda m: str(int(m.group(1)) * int(m.group(2))), name)  # SSTI
    return f"<html><body>Hello {html.escape(name)}</body></html>"


@vuln.route("/download")
def v_download():
    f = request.args.get("file", "")
    if "etc/passwd" in f and ".." in f:
        return Response("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n", mimetype="text/plain")
    return Response("File not found", 404)


@vuln.route("/tools")
def v_tools():
    return """<html><body><h1>Tools</h1>
<a href="/ping?host=localhost">Ping a host</a> <a href="/hello?name=guest">Greeting</a>
<a href="/download?file=report.pdf">Download report</a></body></html>"""


@vuln.route("/logout")
def v_logout():
    return "<html><body>Logged out</body></html>"


@vuln.route("/openapi.json")
def v_openapi():
    return {"openapi": "3.0.0", "info": {"title": "Shop API", "version": "1"}, "servers": [{"url": "/api"}],
            "paths": {"/users": {"get": {"responses": {}}},
                      "/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}], "responses": {}}},
                      "/order": {"post": {"responses": {}}},
                      "/products": {"get": {"parameters": [{"name": "category", "in": "query"}], "responses": {}}}}}


@vuln.route("/api/products")
def v_products():
    cat = request.args.get("category", "")
    if "'" in cat:
        return Response("ERROR: unterminated quoted string at or near \"'\" LINE 1: SELECT * FROM products", 500)
    return {"products": [{"id": 1, "category": cat or "all"}]}


@vuln.route("/graphql", methods=["GET", "POST"])
def v_graphql():
    q = request.args.get("query") or (request.get_json(silent=True) or {}).get("query", "")
    if "__schema" in q:
        return {"data": {"__schema": {"queryType": {"name": "Query"}, "types": [{"name": "User"}]}}}
    return {"data": {"__typename": "Query"}}


@vuln.route("/redirect")
def v_redirect():
    return Response("", 302, {"Location": request.args.get("url", "/")})


@vuln.route("/set-lang")
def v_crlf():
    lang = request.args.get("lang", "en")
    resp = Response("ok")
    # Werkzeug refuses raw CRLF in headers, so simulate a vulnerable header split
    if "\r\n" in lang or "%0d%0a" in request.query_string.decode().lower():
        name, _, value = lang.split("\r\n", 1)[-1].partition(":")
        resp.headers[name.strip() or "X-Injected"] = value.strip() or "1"
    resp.headers["Content-Language"] = lang.split("\r\n")[0]
    return resp


@vuln.route("/.env")
def v_env():
    return Response("APP_ENV=production\nDB_HOST=10.0.0.5\nDB_PASSWORD=supersecret\nAWS_SECRET_ACCESS_KEY=abcd\n", mimetype="text/plain")


@vuln.route("/.git/config")
def v_git():
    return Response("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = git@github.com:acme/shop.git\n", mimetype="text/plain")


@vuln.route("/package.json")
def v_pkg():
    return {"name": "vuln-shop", "dependencies": {"express": "4.16.0", "lodash": "4.17.4"}}


@vuln.route("/.gitlab-ci.yml")
def v_ci():
    return Response("stages:\n  - deploy\ndeploy:\n  script:\n    - ./deploy.sh\n", mimetype="text/yaml")


@vuln.route("/admin")
@vuln.route("/admin/")
def v_admin():
    return "<html><body><h1>Admin Dashboard</h1><a href='/admin/users'>Manage users</a> <button>Delete user</button></body></html>"


@vuln.route("/uploads/")
def v_listing():
    return "<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><a href='a.txt'>a.txt</a></body></html>"


@vuln.route("/phpinfo.php")
def v_phpinfo():
    return "<html><body><h1>PHP Version 7.2.24</h1><table><tr><td>System</td><td>Linux</td></tr></table></body></html>"


@vuln.route("/api/users")
def v_api_users():
    return {"users": USERS}


@vuln.route("/api/users/<int:uid>")
def v_api_user(uid):
    return next((u for u in USERS if u["id"] == uid), {})


@vuln.route("/api/order", methods=["POST"])
def v_api_order():
    data = json.loads(request.get_data(as_text=True))  # malformed JSON → unhandled exception → 500 with trace
    return {"ok": True, "qty": int(data["qty"])}


@vuln.route("/error")
def v_error():
    return Response("""Traceback (most recent call last):
  File "/var/www/app/views.py", line 42, in handler
    result = db.query(sql)
psycopg2.errors.SyntaxError: syntax error at or near "'"
""", 500, mimetype="text/plain")


@vuln.errorhandler(500)
def v_500(e):
    import traceback
    return Response("<pre>" + html.escape(traceback.format_exc()) + "</pre>", 500, mimetype="text/html")


@vuln.route("/login", methods=["GET", "POST"])
def v_login():
    if request.method == "POST":
        u = request.form.get("username", "")
        if u not in ("alice", "bob"):
            return "<html><body>Unknown username</body></html>", 200  # user enumeration
        return "<html><body>Wrong password</body></html>", 200      # never locks, never throttles
    resp = Response("""<html><body><form method="post" action="/login">
<input name="username"><input name="password" type="password"><button>Sign in</button></form></body></html>""")
    return resp


@vuln.route("/profile")
def v_profile():
    return f"<html><body>Profile of user {html.escape(request.args.get('user_id', ''))} ;jsessionid=ABCDEF0123456789</body></html>"


@vuln.route("/debug")
def v_debug():
    return "<html><head><title>Werkzeug Debugger</title></head><body>__debugger__ console</body></html>"


@vuln.route("/admin/delete", methods=["DELETE", "PUT"])
def v_delete():
    return "deleted"


@vuln.route("/", methods=["TRACE", "PUT", "DELETE"])
def v_trace():
    body = f"{request.method} / HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in request.headers.items())
    return Response(body, mimetype="message/http")


# ════════════════════════════════════════════════════════════
#  Hardened SPA target (false-positive trap)
# ════════════════════════════════════════════════════════════
safe = Flask("safe")

SPA = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Safe App</title>
<script src="/assets/main.4f9c2a1b.js" defer></script>
<link rel="stylesheet" href="/assets/style.9a8b7c6d.css">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="icon" href="/favicon.ico">
<script src="https://cdn.jsdelivr.net/npm/react@18.3.1/umd/react.production.min.js"
  integrity="sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" crossorigin="anonymous"></script>
</head><body>
<div id="root"></div>
<noscript>This application requires JavaScript. The operating system and browser are supported.</noscript>
<main>
 <h1>Welcome to your account dashboard</h1>
 <p>Manage your profile, orders and settings. Total 3 items. Price 49.99. Version 2.1.0 of the docs.</p>
 <pre>const el = document.querySelector('#root'); // inline example, not an error</pre>
 <pre>Error handling guide: see the docs.</pre>
 <form method="post" action="/login"><input type="hidden" name="csrf_token" value="Zx9vQ2">
   <input name="email" type="email" autocomplete="username">
   <input name="password" type="password" minlength="12" autocomplete="current-password">
   <button>Sign in</button></form>
 <p>Contact: support@example.com · Linux and Windows clients available · Express shipping</p>
 <p>You requested: {path}</p>
</main>
<script nonce="r4nd0m">window.__CONFIG__ = {{"errorReporting": true, "timestamp": 0, "message": "hello"}};</script>
</body></html>"""

SEC_HEADERS = {
    "Server": "nginx",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'nonce-r4nd0m' https://cdn.jsdelivr.net; "
                               "object-src 'none'; frame-ancestors 'none'; report-to csp",
    "Reporting-Endpoints": 'csp="https://reports.example.com/csp"',
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "X-Request-ID": "6f1d2c3b-aaaa-bbbb-cccc-000000000000",
}


@safe.after_request
def safe_headers(resp):
    for k, v in SEC_HEADERS.items():
        resp.headers[k] = v
    return resp


@safe.route("/", defaults={"path": ""}, methods=["GET", "POST", "HEAD"])
@safe.route("/<path:path>", methods=["GET", "POST", "HEAD"])
def spa(path):
    if request.method == "POST" and path == "login":
        return Response("Invalid email or password.", 429 if request.form.get("password") else 400,
                        {"Retry-After": "30"})
    if request.method == "POST":
        return Response(json.dumps({"error": "Bad request"}), 400, mimetype="application/json")
    resp = Response(SPA.format(path=html.escape("/" + path + ("?" + request.query_string.decode() if request.query_string else ""))),
                    mimetype="text/html")
    resp.set_cookie("__Host-sid", "s3cr3tv4lu3", secure=True, httponly=True, samesite="Lax")
    return resp


# ════════════════════════════════════════════════════════════
#  Edge cases (regression tests for past false positives / negatives)
# ════════════════════════════════════════════════════════════
# Each page is scanned on its own as the target, so pages only link to what their case needs.
edge = Flask("edge")


def _page(body: str, status: int = 200, headers: dict | None = None) -> Response:
    return Response(f"<!doctype html><html><head><title>Edge</title></head><body>{body}</body></html>",
                    status, headers or {}, mimetype="text/html")


@edge.route("/wp-form")  # CMS anti-CSRF field names (WordPress, Symfony, Drupal) + one form without a token
def e_wp_form():
    resp = _page("""
<form method="post" action="/wp-admin/post.php"><input type="hidden" name="_wpnonce" value="a1b2c3d4"><input name="title"></form>
<form method="post" action="/symfony/save"><input type="hidden" name="form[_token]" value="Qm9n"><input name="form[name]"></form>
<form method="post" action="/drupal/node"><input type="hidden" name="form_token" value="dHJ1"><input name="body"></form>
<form method="post" action="/no-token"><input name="comment"></form>""")
    resp.set_cookie("wordpress_logged_in_5f3a", "alice")  # session cookie without SameSite
    return resp


@edge.route("/cf-cookie")  # only a non-session cookie lacks SameSite=Lax/Strict → no CSRF exposure
def e_cf_cookie():
    resp = _page('<form method="post" action="/comment"><input name="comment"></form>')
    resp.set_cookie("__cf_bm", "bm", secure=True, httponly=True, samesite="None")
    resp.set_cookie("sessionid", "s", httponly=True, samesite="Lax")
    return resp


@edge.route("/csrf-cookie")  # double-submit CSRF cookies must be JS-readable; sessionid is the real issue
def e_csrf_cookie():
    resp = _page("<p>cookies</p>")
    resp.set_cookie("csrftoken", "c", samesite="Lax")
    resp.set_cookie("XSRF-TOKEN", "x", samesite="Lax")
    resp.set_cookie("sessionid", "s", samesite="Lax")
    return resp


@edge.route("/api-meta")
def e_api_meta():
    return _page('<a href="/api/account">Account</a>')


@edge.route("/api/account")  # metadata about secrets and hashes of public content are not secrets
def e_api_account():
    return {"id": 1, "email": "a@example.com", "password_updated_at": "2024-01-01T00:00:00Z",
            "password_required": True, "avatar_hash": "9b74c9897bac770ffc029102a200c5de", "etag_hash": "abc123"}


@edge.route("/sri-vendors")  # vendor scripts that cannot use SRI vs. a versioned CDN library without it
def e_sri_vendors():
    return _page("""
<script async src="https://www.googletagmanager.com/gtag/js?id=G-TEST123"></script>
<script src="https://js.stripe.com/v3/"></script>
<script src="https://www.google.com/recaptcha/api.js"></script>
<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"></script>""")


GENERATOR = '<meta name="generator" content="Hugo 0.120.0">'


@edge.route("/gen")  # the same generator on every page is one finding
def e_gen():
    return _page(GENERATOR + '<a href="/gen/b">b</a> <a href="/gen/c">c</a>')


@edge.route("/gen/<name>")
def e_gen_sub(name):
    return _page(GENERATOR + f"<p>{html.escape(name)}</p>")


@edge.route("/json-trace")  # Express-style JSON error with the stack trace in a string (escaped newlines)
def e_json_trace():
    body = {"message": "boom", "stack": "Error: boom\n    at handler (/srv/app/server.js:10:5)\n"
                                        "    at Layer.handle [as handle_request] "
                                        "(/srv/app/node_modules/express/lib/router/layer.js:95:5)"}
    return Response(json.dumps(body), 500, mimetype="application/json")


@edge.route("/a10-api")
def e_a10_api():
    return _page('<a href="/api/items">Items</a>')


@edge.route("/api/items", methods=["GET", "POST"])  # Spring Boot-style JSON error with "trace"
def e_api_items():
    if request.method == "GET":
        return {"items": [1, 2]}
    try:
        json.loads(request.get_data(as_text=True))
        return {"ok": True}
    except ValueError:
        trace = ("org.springframework.http.converter.HttpMessageNotReadableException: JSON parse error\n"
                 "\tat org.springframework.http.converter.json.AbstractJackson2HttpMessageConverter.readJavaType"
                 "(AbstractJackson2HttpMessageConverter.java:391)\n"
                 "\tat org.springframework.web.servlet.DispatcherServlet.doDispatch(DispatcherServlet.java:1067)")
        return Response(json.dumps({"status": 500, "error": "Internal Server Error", "trace": trace,
                                    "path": "/api/items"}), 500, mimetype="application/json")


@edge.route("/a10-moved", methods=["GET", "POST"])  # like http→https: POSTs must go to the final URL
def e_a10_moved():
    return Response("", 301, {"Location": "/a10-final"})


@edge.route("/a10-final", methods=["GET", "POST"])
def e_a10_final():
    if request.method == "POST" and request.content_type == "application/json":
        try:
            json.loads(request.get_data(as_text=True))
        except ValueError:
            return Response('Traceback (most recent call last):\n  File "/srv/app/views.py", line 7, in create\n'
                            "json.decoder.JSONDecodeError: Expecting value\n", 500, mimetype="text/plain")
    return _page("<p>final</p>")


@edge.route("/csp-frame-only")  # a CSP that only controls framing does not restrict scripts
def e_csp_frame_only():
    return _page("<p>csp</p>", headers={"Content-Security-Policy": "frame-ancestors 'self'"})


@edge.route("/dl-page")  # listing below a linked file, not at a well-known path
def e_dl_page():
    return _page('<a href="/files2/docs/readme.txt">Readme</a>')


@edge.route("/files2/docs/")
def e_listing():
    return _page("<h1>Index of /files2/docs</h1><a href='readme.txt'>readme.txt</a>")


@edge.route("/basic-page")  # a linked Basic-auth area answers 401 and is never a crawled page
def e_basic_page():
    return _page('<a href="/private/">Members</a>')


@edge.route("/private/")
def e_private():
    return Response("Unauthorized", 401, {"WWW-Authenticate": 'Basic realm="members"'})


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "vuln"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else {"vuln": 5101, "safe": 5102}.get(which, 5103)
    app = {"vuln": vuln, "safe": safe, "edge": edge}[which]
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
