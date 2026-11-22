/* ============================================================
   OWASP 2025 Top 10 Scanner — client
   ------------------------------------------------------------
   Scan results contain text taken from the scanned site (headers,
   cookie names, page content). Everything is inserted with
   textContent / DOM nodes, never innerHTML, so a hostile target
   cannot run script in this page. URLs from results are only
   turned into links when they are absolute http(s) URLs.
   ============================================================ */

document.addEventListener('DOMContentLoaded', () => {
    const $ = (id) => document.getElementById(id);
    const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
    const ACTIVE = ['queued', 'running'];
    const FINISHED_STATES = ['done', 'failed', 'skipped'];
    const POLL_MS = 1000;
    const MAX_POLL_FAILURES = 5;
    const CARD_BADGES = {
        pending: ['Queued', 'pending'], running: ['⏳ Scanning…', 'scanning'], done: ['✅ Done', 'complete'],
        failed: ['⚠️ Failed', 'failed'], skipped: ['Skipped', 'pending'],
    };
    const MISSING_RESULT = {
        skipped: 'Skipped — not run because the scan was cancelled or stopped.',
        failed: 'Failed — no result was recorded.',
        pending: 'Not run — the scan ended before this category started.',
        running: 'Not finished — the scan ended while this category was running.',
    };
    const cards = document.querySelectorAll('.category-card');
    const meta = {};
    cards.forEach(c => { meta[c.dataset.owaspId] = { title: c.dataset.title, icon: c.dataset.icon }; });

    let busy = false;          // a scan is being started or followed → no second scan
    let follow = null;         // { id } of the scan whose progress is polled; a new object per followScan
    let pollTimer = null;
    let historyScans = [];     // last loaded history (newest first)
    let historySeq = 0;
    let viewSeq = 0;
    let compareTouched = false;

    // ═══════════════ Target & options ═══════════════

    $('detectBtn').addEventListener('click', async () => {
        const target = $('targetInput').value.trim();
        if (!target) return showMsg('Please enter a target IP or URL.', 'error');
        try {
            const data = await api('POST', '/api/detect-target', { target });
            $('targetInput').value = data.normalized_target;
            showMsg(data.message, 'success');
        } catch (err) {
            showMsg(err.message, 'error');
        }
    });
    $('targetInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('detectBtn').click(); });

    $('scanAllBtn').addEventListener('click', () => startScan('all'));
    cards.forEach(card => {
        const go = () => startScan([card.dataset.owaspId]);
        card.addEventListener('click', go);
        card.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
    });

    function scanRequest(categories) {
        const maxPages = $('optMaxPages').value.trim();
        return {
            target: $('targetInput').value.trim(),
            categories,
            profile: $('optProfile').value,
            max_pages: maxPages ? Number(maxPages) : null,
            rate_limit: Number($('optRate').value || 0),
            headers: $('optHeaders').value,
            cookies: $('optCookies').value.trim(),
            consent: $('consentBox').checked,
        };
    }

    async function startScan(categories) {
        if (busy) return;
        const body = scanRequest(categories);
        if (!body.target) { showMsg('Please enter a target IP or URL before scanning.', 'error'); $('targetInput').focus(); return; }
        if (!body.consent) { showMsg('Please confirm you are authorised to test this target.', 'error'); $('consentBox').focus(); return; }
        setBusy(true);  // before the request, so a double click cannot start two scans
        try {
            const data = await api('POST', '/api/scans', body);
            showMsg(`Scan started for ${data.scan.target}`, 'success');
            followScan(data.scan);
        } catch (err) {
            if (!follow) setBusy(false);
            showMsg(err.message, 'error');
        }
    }

    // ═══════════════ Progress ═══════════════

    function scanUrl(id, withResults) {
        return `/api/scans/${encodeURIComponent(id)}${withResults ? '' : '?results=0'}`;
    }

    function followScan(scan) {
        const token = { id: scan.id, failures: 0 };
        follow = token;
        clearTimeout(pollTimer);
        setBusy(true);
        $('cancelBtn').disabled = false;
        $('resultsSection').classList.remove('visible');
        updateProgress(scan);
        schedulePoll(token, ACTIVE.includes(scan.status) ? POLL_MS : 0);
    }

    function schedulePoll(token, delay) {
        clearTimeout(pollTimer);
        pollTimer = setTimeout(() => poll(token), delay);
    }

    // One poll per timer; the next one is only scheduled after this one finished (no overlapping requests).
    // Every await is followed by a check that the response still belongs to the followed scan.
    async function poll(token) {
        if (token !== follow) return;
        let scan;
        try {
            scan = (await api('GET', scanUrl(token.id, false))).scan;
            if (token !== follow) return;
            updateProgress(scan);
            if (ACTIVE.includes(scan.status)) {
                token.failures = 0;
                schedulePoll(token, POLL_MS);
                return;
            }
            scan = (await api('GET', scanUrl(token.id, true))).scan;  // finished: load the full record once
        } catch (err) {
            if (token !== follow) return;
            token.failures += 1;
            if (err.status === 404) {
                stopFollowing(token, 'The scan was deleted, so its progress can no longer be shown.');
            } else if (token.failures >= MAX_POLL_FAILURES) {
                stopFollowing(token, `Lost contact with the scan after ${MAX_POLL_FAILURES} failed attempts (${err.message}). `
                    + 'It may still be running — check the scan history.');
            } else {
                $('progressText').textContent = `Connection problem (${err.message}) — retrying `
                    + `(${token.failures}/${MAX_POLL_FAILURES})…`;
                schedulePoll(token, POLL_MS * (token.failures + 1));
            }
            return;
        }
        if (token !== follow) return;
        stopFollowing(token);
        renderScan(scan);
    }

    function stopFollowing(token, error) {
        if (token !== follow) return;
        clearTimeout(pollTimer);
        follow = null;
        setBusy(false);
        $('progressSection').hidden = true;
        if (error) showMsg(error, 'error');
        loadHistory();
    }

    function updateProgress(scan) {
        $('progressSection').hidden = false;
        const ids = scan.categories || [];
        const progress = scan.progress || {};
        const done = ids.filter(id => FINISHED_STATES.includes(progress[id])).length;
        const pct = ids.length ? Math.round((done / ids.length) * 100) : 0;
        $('progressFill').style.width = `${pct}%`;
        $('progressBar').setAttribute('aria-valuenow', String(pct));
        $('progressBar').setAttribute('aria-valuetext', `${done} of ${ids.length} categories finished`);
        const current = scan.current ? `${scan.current} ${meta[scan.current]?.title || ''}` : '';
        $('progressText').textContent = scan.status === 'queued'
            ? 'Waiting for a free scan slot…'
            : `${done} of ${ids.length} categories finished${current ? ` — now running ${current}` : ''}.`;
        setCardBadges(progress);
    }

    $('cancelBtn').addEventListener('click', async () => {
        if (!follow) return;
        const id = follow.id;
        $('cancelBtn').disabled = true;
        try {
            await api('POST', `/api/scans/${encodeURIComponent(id)}/cancel`);
            if (follow && follow.id === id) $('progressText').textContent = 'Cancelling…';
        } catch (err) {
            // 409: the scan already finished — the next poll shows its results.
            if (err.status !== 409) { showMsg(err.message, 'error'); $('cancelBtn').disabled = false; }
        }
    });

    function setBusy(on) {
        busy = on;
        $('scanAllBtn').disabled = on;
        cards.forEach(card => {
            card.classList.toggle('disabled', on);
            if (on) { card.setAttribute('aria-disabled', 'true'); card.tabIndex = -1; }
            else { card.removeAttribute('aria-disabled'); card.tabIndex = 0; }
        });
    }

    function setCardBadges(progress) {
        cards.forEach(card => {
            const [text, cls] = CARD_BADGES[(progress || {})[card.dataset.owaspId]] || ['Ready', ''];
            setBadge(card, text, cls);
        });
    }

    // ═══════════════ Results ═══════════════

    function renderScan(scan) {
        const progress = scan.progress || {};
        const categories = scan.categories || [];
        const options = scan.options || {};
        $('resultTitle').textContent = `📊 ${scan.target}`;
        applyBadge($('resultBadge'), scan.summary?.risk_level, scan.status === 'failed');

        const counts = scan.summary?.counts || {};
        $('countsRow').replaceChildren(...SEVERITIES.map(s =>
            el('span', `count-chip ${s}`, `${counts[s] || 0} ${s}`)));

        const when = new Date(scan.created).toLocaleString();
        const statusNote = scan.status === 'completed' ? '' : ` Status: ${scan.status}.`;
        $('summaryBox').textContent = `${categories.length} categor${categories.length === 1 ? 'y' : 'ies'} · `
            + `profile ${options.profile}${options.authenticated ? ' · authenticated' : ''} · started ${when}.`
            + statusNote + (scan.error ? ` ${scan.error}` : '');

        const base = `/api/scans/${encodeURIComponent(scan.id)}/report`;
        $('exportRow').replaceChildren(
            link('🖨️ View / print report', `${base}?format=html&inline=1`, true),
            link('⬇️ HTML', `${base}?format=html`),
            link('⬇️ JSON', `${base}?format=json`),
            link('⬇️ SARIF', `${base}?format=sarif`),
        );

        const container = $('findingsContainer');
        container.replaceChildren();
        categories.forEach(id => {
            const result = scan.results?.[id];
            container.appendChild(result ? renderCategory(id, result) : renderMissing(id, progress[id]));
        });

        // Card badges mirror the scan on screen, unless another scan is still being followed.
        if (!follow || follow.id === scan.id) setCardBadges(progress);

        $('resultsSection').classList.add('visible');
        $('resultTitle').focus({ preventScroll: true });
        setTimeout(() => $('resultsSection').scrollIntoView({ behavior: 'smooth', block: 'start' }), 100);
    }

    function categoryLabel(id, title) {
        return `${meta[id]?.icon || ''} ${id} ${title || meta[id]?.title || ''}`;
    }

    // A requested category without a result (cancelled, stopped or failed scan): say so instead of omitting it.
    function renderMissing(id, state) {
        const row = el('div', 'category-result category-missing');
        row.appendChild(el('span', 'category-result-title', categoryLabel(id)));
        row.appendChild(el('span', 'category-missing-note', MISSING_RESULT[state] || 'Not run — no result.'));
        return row;
    }

    function renderCategory(id, result) {
        const block = el('details', 'category-result');
        const findings = result.findings || [];
        block.open = !!result.error || findings.some(f => ['critical', 'high'].includes(severityOf(f.severity)));

        const summary = el('summary', 'category-result-head');
        summary.appendChild(el('span', 'category-result-title', categoryLabel(id, result.title)));
        summary.appendChild(badge(result.risk_level, !!result.error));
        block.appendChild(summary);

        if (!result.error && result.summary) block.appendChild(el('p', 'category-summary', result.summary));
        if (result.reference) {
            if (isHttpUrl(result.reference)) {
                const ref = link(`OWASP ${id} reference ↗`, result.reference.trim(), true);
                ref.className = 'reference-link';
                block.appendChild(ref);
            } else {
                block.appendChild(el('p', 'reference-link', `Reference: ${result.reference}`));
            }
        }

        if (result.error) {
            const item = el('div', 'finding-item finding-error');
            item.appendChild(el('p', 'finding-detail', `⚠️ ${result.message || result.summary || 'Scan failed.'}`));
            block.appendChild(item);
        } else if (findings.length) {
            const list = el('div', 'findings-list');
            findings.forEach(f => list.appendChild(renderFinding(f)));
            block.appendChild(list);
        } else {
            const none = el('div', 'no-findings');
            none.appendChild(el('span', 'check-icon', '✅'));
            none.appendChild(el('p', null, 'No issues detected for this category.'));
            block.appendChild(none);
        }
        return block;
    }

    function renderFinding(f) {
        const severity = severityOf(f.severity);
        const item = el('div', `finding-item severity-${severity}`);

        const header = el('div', 'finding-header');
        header.appendChild(el('span', 'finding-title', f.title || 'Finding'));
        header.appendChild(el('span', `result-badge ${severity}`, severity.toUpperCase()));
        item.appendChild(header);

        const metaBits = [f.cwe, f.confidence && `confidence: ${f.confidence}`].filter(Boolean);
        if (metaBits.length || f.location) {
            const metaLine = el('div', 'finding-meta', metaBits.join(' · '));
            if (f.location) {
                if (metaBits.length) metaLine.appendChild(document.createTextNode(' · '));
                metaLine.appendChild(el('span', 'finding-location', f.location));
            }
            item.appendChild(metaLine);
        }
        if (f.detail) item.appendChild(el('p', 'finding-detail', f.detail));
        if (f.explanation) item.appendChild(labelled('finding-explanation', severity === 'info' ? 'Note: ' : 'Why it matters: ', f.explanation));
        if (f.remediation) item.appendChild(labelled('finding-remediation', 'How to fix: ', f.remediation));
        if (f.evidence) {
            const ev = el('details', 'finding-evidence');
            ev.appendChild(el('summary', null, 'Evidence'));
            ev.appendChild(el('pre', null, f.evidence));
            item.appendChild(ev);
        }
        return item;
    }

    $('closeResultsBtn').addEventListener('click', () => $('resultsSection').classList.remove('visible'));

    // ═══════════════ History & compare ═══════════════

    // Returns the scans (newest first), or null if the history could not be loaded.
    async function loadHistory() {
        const seq = ++historySeq;
        const body = $('historyBody');
        let scans;
        try {
            scans = (await api('GET', '/api/scans')).scans || [];
        } catch (err) {
            if (seq === historySeq) body.replaceChildren(messageRow(`Could not load the scan history: ${err.message}`, 'history-error'));
            return null;
        }
        if (seq !== historySeq) return scans;  // a newer refresh is on its way
        historyScans = scans;

        body.replaceChildren();
        if (!scans.length) body.appendChild(messageRow('No scans yet.'));
        scans.forEach(scan => {
            const row = el('tr');
            row.appendChild(el('td', null, new Date(scan.created).toLocaleString()));
            row.appendChild(el('td', 'history-target', scan.target));
            row.appendChild(el('td', null, scan.categories.length === cards.length ? 'All' : scan.categories.join(', ')));
            row.appendChild(el('td', null, scan.status));
            const riskCell = el('td');
            riskCell.appendChild(badge(scan.summary?.risk_level, scan.status === 'failed'));
            row.appendChild(riskCell);

            const cell = el('td');
            const actions = el('div', 'history-actions');
            actions.appendChild(button('View', async () => {
                const seqView = ++viewSeq;
                const data = await api('GET', `/api/scans/${encodeURIComponent(scan.id)}`);
                if (seqView !== viewSeq) return;  // a later click wins
                if (ACTIVE.includes(data.scan.status)) followScan(data.scan); else renderScan(data.scan);
            }));
            actions.appendChild(button('Delete', async () => {
                if (!confirm(`Delete the scan of ${scan.target}?`)) return;
                await api('DELETE', `/api/scans/${encodeURIComponent(scan.id)}`);
                loadHistory();
            }));
            cell.appendChild(actions);
            row.appendChild(cell);
            body.appendChild(row);
        });

        fillCompareSelects(scans.filter(s => s.status === 'completed'));
        return scans;
    }

    function messageRow(text, extraClass) {
        const row = el('tr');
        const cell = el('td', `history-empty${extraClass ? ` ${extraClass}` : ''}`, text);
        cell.colSpan = 6;
        row.appendChild(cell);
        return row;
    }

    // Default pair: the two newest completed scans of the same target (else simply the two newest).
    function defaultPair(finished) {
        for (const newer of finished) {
            const older = finished.find(s => s !== newer && s.target === newer.target
                && Date.parse(s.created) <= Date.parse(newer.created));
            if (older) return [older, newer];
        }
        return finished.length > 1 ? [finished[1], finished[0]] : [finished[0], finished[0]];
    }

    function fillCompareSelects(finished) {
        const selects = [$('compareOld'), $('compareNew')];
        const previous = selects.map(s => s.value);
        selects.forEach(select => select.replaceChildren(...finished.map(s => {
            const opt = el('option', null, `${new Date(s.created).toLocaleString()} — ${s.target}`);
            opt.value = s.id;
            return opt;
        })));
        if (!finished.length) return;
        const keep = compareTouched && previous.every(id => finished.some(s => s.id === id));
        const pair = keep ? previous : defaultPair(finished).map(s => s.id);
        selects.forEach((select, i) => { select.value = pair[i]; });
    }

    [$('compareOld'), $('compareNew')].forEach(select => select.addEventListener('change', () => { compareTouched = true; }));
    $('refreshHistoryBtn').addEventListener('click', loadHistory);

    $('compareBtn').addEventListener('click', async () => {
        const out = $('compareResult');
        let oldId = $('compareOld').value, newId = $('compareNew').value;
        if (!oldId || !newId || oldId === newId) {
            out.replaceChildren(el('p', 'detection-msg error', 'Pick two different completed scans.'));
            return;
        }
        const byId = (id) => historyScans.find(s => s.id === id);
        let oldScan = byId(oldId), newScan = byId(newId);
        if (oldScan && newScan && Date.parse(oldScan.created) > Date.parse(newScan.created)) {
            [oldScan, newScan] = [newScan, oldScan];  // picked in the wrong order: compare older → newer
            [oldId, newId] = [newId, oldId];
            $('compareOld').value = oldId;
            $('compareNew').value = newId;
        }
        try {
            const data = await api('GET', `/api/compare?old=${encodeURIComponent(oldId)}&new=${encodeURIComponent(newId)}`);
            const notes = [];
            if (data.old.target !== data.new.target) {
                notes.push(el('p', 'detection-msg warning',
                    `These scans are of different targets (${data.old.target} → ${data.new.target}); `
                    + 'the comparison may not be meaningful.'));
            }
            if (data.old.options?.profile !== data.new.options?.profile) {
                notes.push(el('p', 'detection-msg warning',
                    `The scans used different profiles (${data.old.options?.profile} → ${data.new.options?.profile}), `
                    + 'so missing findings are listed as not re-tested rather than fixed.'));
            }
            out.replaceChildren(
                ...notes,
                diffList('🆕 New issues', data.diff.new, 'diff-new'),
                diffList('✅ Fixed', data.diff.fixed, 'diff-fixed'),
                diffList('❔ Not re-tested', data.diff.untested || [], 'diff-untested'),
                diffList('＝ Still present', data.diff.unchanged, 'diff-same'),
            );
        } catch (err) {
            out.replaceChildren(el('p', 'detection-msg error', err.message));
        }
    });

    function diffList(title, items, cls) {
        const box = el('div', `diff-block ${cls}`);
        box.appendChild(el('h3', null, `${title} (${items.length})`));
        const list = el('ul');
        items.forEach(i => {
            const li = el('li');
            li.appendChild(badge(i.severity, false));
            li.appendChild(el('span', 'diff-text', ` ${i.category} — ${i.title}`));
            if (i.location) li.appendChild(el('span', 'finding-location', ` ${i.location}`));
            if (i.reason) li.appendChild(el('span', 'diff-reason', ` (${i.reason})`));
            list.appendChild(li);
        });
        if (!items.length) list.appendChild(el('li', 'history-empty', 'None'));
        box.appendChild(list);
        return box;
    }

    // ═══════════════ Helpers ═══════════════

    async function api(method, url, body) {
        const opts = { method, headers: {} };
        if (body !== undefined) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(body);
        }
        const response = await fetch(url, opts);
        let data;
        try { data = await response.json(); } catch (e) { data = null; }
        if (!response.ok || !data || data.success === false) {
            const error = new Error((data && data.message) || `Server returned HTTP ${response.status}`);
            error.status = response.status;
            throw error;
        }
        return data;
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function labelled(className, label, text) {
        const box = el('div', className);
        box.appendChild(el('strong', null, label));
        box.appendChild(document.createTextNode(text));
        return box;
    }

    function isHttpUrl(value) {
        return typeof value === 'string' && /^https?:\/\//i.test(value.trim());
    }

    function link(text, href, newTab) {
        const a = el('a', 'btn btn-export', text);
        a.href = href;
        if (newTab) { a.target = '_blank'; a.rel = 'noopener noreferrer'; }
        return a;
    }

    function button(text, onClick) {
        const b = el('button', 'btn btn-small', text);
        b.addEventListener('click', () => onClick().catch(err => showMsg(err.message, 'error')));
        return b;
    }

    function severityOf(value) {
        const s = String(value || 'info').toLowerCase();
        return SEVERITIES.includes(s) ? s : 'info';
    }

    // One badge rule everywhere: a failed scan or category shows ERROR instead of its (empty) risk level.
    function applyBadge(node, level, failed) {
        const severity = severityOf(level);
        node.textContent = failed ? 'ERROR' : severity.toUpperCase();
        node.className = `result-badge ${failed ? 'error' : severity}`;
        return node;
    }

    function badge(level, failed) {
        return applyBadge(el('span'), level, failed);
    }

    function setBadge(card, text, state) {
        const node = card.querySelector('.scan-status-badge');
        node.textContent = text;
        node.className = `scan-status-badge ${state}`;
    }

    function showMsg(message, type) {
        $('detectionMsg').textContent = message;
        $('detectionMsg').className = `detection-msg ${type}`;
    }

    // On load: show the history and re-attach to a scan that is still queued/running (e.g. after a reload).
    loadHistory().then(scans => {
        const active = (scans || []).find(s => ACTIVE.includes(s.status));
        if (active && !follow && !busy) {
            showMsg(`Showing the progress of the running scan of ${active.target}.`, 'success');
            followScan(active);
        }
    });
});
