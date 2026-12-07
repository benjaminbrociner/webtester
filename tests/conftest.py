"""
Shared pytest fixtures: the two practice sites from tests/targets.py run in
background threads on free localhost ports for the whole test session.
"""
import asyncio
import os
import sys
import threading

import pytest
from werkzeug.serving import make_server

# The practice sites run on 127.0.0.1, which the scanner refuses by default: opt in for the tests.
# Tests of the refusal itself pass allow_private=False or remove the variable.
os.environ["WEBTESTER_ALLOW_PRIVATE"] = "1"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import targets  # noqa: E402
from scanners import SCANNER_REGISTRY  # noqa: E402
from scanners.base import ScanContext, ScanOptions  # noqa: E402


def _serve(app):
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


@pytest.fixture(scope="session")
def vuln_url():
    server, url = _serve(targets.vuln)
    yield url
    server.shutdown()


@pytest.fixture(scope="session")
def safe_url():
    server, url = _serve(targets.safe)
    yield url
    server.shutdown()


@pytest.fixture(scope="session")
def unreachable_url():
    import socket
    with socket.socket() as s:  # grab a free port and close it again → nothing listens there
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return f"http://127.0.0.1:{port}"


@pytest.fixture(autouse=True)
def no_osv(monkeypatch):
    """Never call the real osv.dev from tests."""
    import scanners.a03_supply_chain_failures as a03
    if hasattr(a03, "osv_query"):
        async def offline(_packages):
            return None
        monkeypatch.setattr(a03, "osv_query", offline)


def run(category, target, **options):
    """Run one scanner synchronously and return its result dict."""
    ctx = ScanContext(ScanOptions(**options))
    return asyncio.run(SCANNER_REGISTRY[category](target, context=ctx).run_scan())


@pytest.fixture
def scan():
    return run
