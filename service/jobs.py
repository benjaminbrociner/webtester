"""
Background scan jobs
====================
``new_scan()`` validates a request and builds a scan record; ``execute()`` runs its
categories one after another on a single asyncio loop, sharing one ``ScanContext``
(so the site is crawled once), and keeps the record's progress up to date. The
CLI (scan.py) calls these two directly; ``JobManager`` runs them on background
worker threads for the web interface, with history, live progress and cancel.
"""

from __future__ import annotations

import asyncio
import logging
import os
import queue
import secrets
import threading
from datetime import datetime, timezone
from typing import Callable

from scanners import OWASP_METADATA, SCANNER_REGISTRY
from scanners.base import SEVERITIES, SEVERITY_RANK, ScanContext, ScanOptions, normalize_target
from service.policy import check_target_allowed, check_target_public
from service.storage import Storage

log = logging.getLogger("webtester.jobs")
CATEGORY_IDS = tuple(sorted(SCANNER_REGISTRY))
MAX_QUEUED = 20  # scans waiting for a worker; more are refused


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_categories(categories) -> list[str]:
    """``"all"``, a list of ids or a comma-separated string → sorted, validated ids."""
    if categories is None or (isinstance(categories, str) and categories.strip().lower() == "all"):
        return list(CATEGORY_IDS)
    if isinstance(categories, str):
        categories = categories.split(",")
    if not isinstance(categories, (list, tuple)):
        raise ValueError('categories must be a list of ids or "all".')
    ids = {str(c).strip().upper() for c in categories if str(c).strip()}
    unknown = sorted(ids - set(CATEGORY_IDS))
    if unknown:
        raise ValueError(f"Unknown category: {', '.join(unknown)}")
    if not ids:
        raise ValueError("No categories selected.")
    return sorted(ids)


def new_scan(target: str, categories, options: ScanOptions) -> dict:
    """Validate target (ValueError), allowlist and address policy (PermissionError) and categories;
    build a queued record."""
    url = str(normalize_target(target))
    check_target_allowed(url)
    check_target_public(url, options.allow_private)
    cats = parse_categories(categories)
    return {"id": secrets.token_hex(6), "target": url, "categories": cats, "options": options.public(),
            "status": "queued", "created": utc_now(), "finished": None,
            "progress": {c: "pending" for c in cats}, "current": None, "results": {},
            "summary": summarize({}), "error": None}


def summarize(results: dict) -> dict:
    findings = [f for r in results.values() for f in r.get("findings") or []]
    counts = {s: sum(1 for f in findings if f.get("severity") == s) for s in SEVERITIES}
    top = max((SEVERITY_RANK.get(f.get("severity"), 0) for f in findings), default=0)
    return {"risk_level": SEVERITIES[len(SEVERITIES) - 1 - top].upper(), "counts": counts,
            "findings": len(findings)}


def _error_result(cat: str, profile: str, message: str) -> dict:
    return {"category": cat, "title": OWASP_METADATA[cat]["title"], "reference": SCANNER_REGISTRY[cat].reference,
            "profile": profile, "stats": {}, "findings": [], "error": True, "message": message,
            "summary": message, "risk_level": "INFO"}


async def execute(scan: dict, options: ScanOptions, on_change: Callable[[dict], None] = lambda s: None) -> dict:
    """Run every category of ``scan`` sequentially, updating it in place; calls on_change after each step.

    Ends as completed, failed (target unreachable / every category crashed) or cancelled
    (task cancelled: finished categories are kept, the rest marked skipped).
    """
    if options.target_check is None:  # the allowlist also applies to every redirect the scanner follows
        options.target_check = check_target_allowed
    ctx = ScanContext(options)
    progress, results = scan["progress"], scan["results"]
    scan["status"] = "running"
    on_change(scan)
    try:
        for cat in scan["categories"]:
            scan["current"], progress[cat] = cat, "running"
            on_change(scan)
            crashed = False
            try:
                result = await SCANNER_REGISTRY[cat](scan["target"], context=ctx).run_scan()
            except Exception as exc:  # a broken check must not take the whole job down
                log.exception("Scanner %s crashed on %s", cat, scan["target"])
                crashed, result = True, _error_result(cat, options.profile,
                                                      f"Scanner crashed: {type(exc).__name__}: {exc}")
            results[cat], progress[cat] = result, "failed" if result.get("error") else "done"
            scan["summary"] = summarize(results)
            if result.get("error") and not crashed and ctx.sitemap is None:  # target unreachable
                scan["status"], scan["error"] = "failed", result.get("message")
                break
            on_change(scan)
        if scan["status"] == "running":
            ok = any(p == "done" for p in progress.values())
            scan["status"], scan["error"] = ("completed", None) if ok else ("failed", "Every category failed.")
    except asyncio.CancelledError:  # the scanner's own cleanup has already stopped its requests
        scan["status"] = "cancelled"
        asyncio.current_task().uncancel()
    finally:
        for cat, state in progress.items():
            if state in ("pending", "running"):
                progress[cat] = "skipped"
        scan["current"], scan["finished"] = None, utc_now()
        on_change(scan)
    return scan


def _snapshot(scan: dict) -> dict:
    """Copy of the mutable parts of a record. Category results are never changed once stored, so they
    are shared rather than deep-copied on every progress update."""
    return {**scan, "progress": dict(scan["progress"]), "results": dict(scan["results"]),
            "summary": dict(scan["summary"])}


class _Job:
    def __init__(self, scan: dict, options: ScanOptions):
        self.scan, self.options = scan, options
        self.snapshot = _snapshot(scan)  # what readers see; replaced, never mutated
        self.saved_state: tuple = ()
        self.loop: asyncio.AbstractEventLoop | None = None
        self.task: asyncio.Task | None = None
        self.cancelled = self.deleted = False


class JobManager:
    """Runs scans on daemon worker threads (one asyncio loop per job) and keeps history in Storage."""

    def __init__(self, storage: Storage, max_workers: int = 2, history_limit: int | None = None):
        self.storage = storage
        self.history_limit = history_limit or int(os.environ.get("WEBTESTER_HISTORY_LIMIT", "200"))
        self._jobs: dict[str, _Job] = {}
        self._lock = threading.RLock()  # re-entered by cancel() → _publish()
        self._queue: queue.Queue[_Job] = queue.Queue()
        for scan in storage.unfinished():  # left over from a previous process
            for cat, state in scan["progress"].items():
                if state in ("pending", "running"):
                    scan["progress"][cat] = "skipped"
            scan.update(status="failed", current=None, finished=scan.get("finished") or utc_now(),
                        error="Interrupted: the server stopped while this scan was running.")
            storage.save(scan)
        for i in range(max_workers):
            threading.Thread(target=self._worker, name=f"webtester-scan-{i}", daemon=True).start()

    # ── public API ────────────────────────────────────────────
    def start(self, target: str, categories="all", options: ScanOptions | None = None) -> dict:
        options = options or ScanOptions()
        job = _Job(new_scan(target, categories, options), options)
        with self._lock:
            if sum(1 for j in self._jobs.values() if j.task is None and not j.cancelled) >= MAX_QUEUED:
                raise OverflowError(f"Too many scans are waiting ({MAX_QUEUED}); try again when some have finished.")
            self._jobs[job.scan["id"]] = job
            self.storage.save(job.snapshot)
        self._queue.put(job)
        return job.snapshot

    def get(self, scan_id: str) -> dict | None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is not None:
                return job.snapshot
        return self.storage.get(scan_id)

    def list(self, limit: int = 50) -> list[dict]:
        return self.storage.list(limit)

    def cancel(self, scan_id: str) -> bool:
        """True if the scan is (now) being cancelled, False if it already finished; KeyError if unknown."""
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                if self.storage.get(scan_id) is None:
                    raise KeyError(scan_id)
                return False
            if job.cancelled:
                return True
            if job.task is not None and job.task.done():
                return False  # finished; the worker is just tidying up
            job.cancelled = True
            if job.task is None:  # still queued: the worker will skip it
                scan = job.scan
                scan.update(status="cancelled", finished=utc_now(),
                            progress={c: "skipped" for c in scan["progress"]})
                self._publish(job)
            else:
                try:
                    job.loop.call_soon_threadsafe(job.task.cancel)
                except RuntimeError:  # loop already closed: the job just finished
                    pass
        return True

    def delete(self, scan_id: str) -> bool:
        """Remove a scan from history (cancelling it first if it is still running)."""
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is not None:
                self.cancel(scan_id)
                job.deleted = True
            return self.storage.delete(scan_id) or job is not None

    # ── workers ───────────────────────────────────────────────
    def _publish(self, job: _Job) -> None:
        """Make the current state visible to readers; persist it when a category or the status changed."""
        snapshot = _snapshot(job.scan)
        state = (snapshot["status"], tuple(sorted(snapshot["results"])))
        with self._lock:  # saving under the lock keeps a concurrent delete() from being undone
            job.snapshot = snapshot
            if state == job.saved_state or job.deleted:
                return
            job.saved_state = state
            try:
                self.storage.save(snapshot)
                if snapshot["status"] not in ("queued", "running"):
                    self.storage.prune(self.history_limit)
            except Exception:
                log.exception("Could not save scan %s", snapshot["id"])

    def _worker(self) -> None:
        while True:
            job = self._queue.get()
            try:
                asyncio.run(self._main(job))
            except (Exception, asyncio.CancelledError) as exc:  # keep the worker alive whatever happens
                if job.scan["status"] in ("queued", "running"):
                    log.exception("Scan %s crashed", job.scan["id"])
                    job.scan.update(status="failed", current=None, finished=utc_now(),
                                    error=f"Internal error: {type(exc).__name__}: {exc}")
                    self._publish(job)
            finally:
                with self._lock:
                    self._jobs.pop(job.scan["id"], None)

    async def _main(self, job: _Job) -> None:
        with self._lock:
            if job.cancelled:
                return
            job.loop, job.task = asyncio.get_running_loop(), asyncio.current_task()
        await execute(job.scan, job.options, lambda _scan: self._publish(job))
