/* ============================================================
   OWASP 2025 Top 10 Scanner — Client-Side Application Logic
   ============================================================ */

document.addEventListener('DOMContentLoaded', () => {

    // ─── DOM References ───
    const targetInput      = document.getElementById('targetInput');
    const detectBtn        = document.getElementById('detectBtn');
    const detectionMsg     = document.getElementById('detectionMsg');
    const categoryCards    = document.querySelectorAll('.category-card');
    const resultsSection   = document.getElementById('resultsSection');
    const loadingOverlay   = document.getElementById('loadingOverlay');
    const closeResultsBtn  = document.getElementById('closeResultsBtn');

    let isScanning = false;

    // ─── Auto-Detect Target Type ───
    detectBtn.addEventListener('click', async () => {
        const target = targetInput.value.trim();
        if (!target) {
            showDetectionMsg("Please enter a target IP or URL.", "error");
            return;
        }

        try {
            const response = await fetch('/api/detect-target', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target })
            });
            const data = await response.json();

            if (data.success) {
                showDetectionMsg(data.message, "success");
                // Auto-select the radio button
                const radios = document.querySelectorAll('input[name="targetType"]');
                radios.forEach(r => { if (r.value === data.detected_type) r.checked = true; });
            } else {
                showDetectionMsg(data.message, "error");
            }
        } catch (err) {
            showDetectionMsg("Detection failed. Please try again.", "error");
        }
    });

    // ─── Category Card Click → Trigger Scan ───
    categoryCards.forEach(card => {
        card.addEventListener('click', async () => {
            if (isScanning) return;

            const owaspId = card.dataset.owaspId;
            const target  = targetInput.value.trim();

            // Validate target is filled
            if (!target) {
                showDetectionMsg("Please enter a target IP or URL before scanning.", "error");
                targetInput.focus();
                return;
            }

            // Show loading state
            isScanning = true;
            card.querySelector('.scan-status-badge').textContent = '⏳ Scanning...';
            card.querySelector('.scan-status-badge').className = 'scan-status-badge scanning';
            disableAllCards(true);
            showLoading(true, `Running ${card.dataset.title} scan on "${target}"...`);

            try {
                const response = await fetch('/api/scan', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target, owasp_id: owaspId })
                });

                const result = await response.json();
                renderResults(result, card);

            } catch (err) {
                console.error('Scan error:', err);
                alert(`Scan failed: ${err.message}`);
            } finally {
                isScanning = false;
                disableAllCards(false);
                showLoading(false);
                // Reset badge
                card.querySelector('.scan-status-badge').textContent = '✅ Done';
                card.querySelector('.scan-status-badge').className = 'scan-status-badge complete';
            }
        });
    });

    // ─── Close Results ───
    if (closeResultsBtn) {
        closeResultsBtn.addEventListener('click', () => {
            resultsSection.classList.remove('visible');
        });
    }


    // ═══════════════════════════════════════════
    //  Helper Functions
    // ═══════════════════════════════════════════

    function showDetectionMsg(message, type) {
        detectionMsg.textContent = message;
        detectionMsg.className   = `detection-msg ${type}`;
    }

    function disableAllCards(disabled) {
        categoryCards.forEach(card => {
            if (disabled) card.classList.add('disabled');
            else card.classList.remove('disabled');
        });
    }

    function showLoading(show, text = '') {
        loadingOverlay.querySelector('.loading-text').textContent = text || 'Scanning in progress...';
        loadingOverlay.classList.toggle('active', show);
    }

    function renderResults(result, sourceCard) {
        const resultsSection   = document.getElementById('resultsSection');
        const resultTitle      = document.getElementById('resultTitle');
        const resultBadge      = document.getElementById('resultBadge');
        const summaryBox       = document.getElementById('summaryBox');
        const findingsContainer = document.getElementById('findingsContainer');

        // Header
        resultTitle.textContent = `${sourceCard.dataset.icon} ${result.title || sourceCard.dataset.title}`;

        // Risk badge
        const riskLevel = (result.risk_level || 'INFO').toUpperCase();
        resultBadge.textContent = riskLevel;
        resultBadge.className   = `result-badge ${riskLevel.toLowerCase()}`;

        // Summary
        summaryBox.textContent = result.summary || 'Scan completed.';

        // Findings
        findingsContainer.innerHTML = '';

        if (result.error) {
            findingsContainer.innerHTML = `
                <div class="finding-item" style="border-color: var(--accent-red);">
                    <p class="finding-detail" style="color:var(--accent-red);">⚠️ ${result.message}</p>
                </div>`;
        } else if (result.findings && result.findings.length > 0) {
            const findingsList = document.createElement('div');
            findingsList.className = 'findings-list';

            result.findings.forEach(f => {
                const item = document.createElement('div');
                item.className = 'finding-item';

                const severityClass = (f.severity || f.risk_level || 'info').toLowerCase();

                item.innerHTML = `
                    <div class="finding-header">
                        <span class="finding-title">${f.title || f.type || 'Finding'}</span>
                        <span class="finding-severity result-badge ${severityClass}">${(f.severity || f.risk_level || 'INFO').toUpperCase()}</span>
                    </div>
                    <p class="finding-detail">${f.detail || f.description || ''}</p>
                    ${f.explanation ? `
                        <div class="finding-explanation">
                            <strong>You are vulnerable because:</strong> ${f.explanation}
                        </div>` : ''}
                `;
                findingsList.appendChild(item);
            });

            findingsContainer.appendChild(findingsList);
        } else {
            findingsContainer.innerHTML = `
                <div class="no-findings">
                    <span class="check-icon">✅</span>
                    <p>No vulnerabilities detected for this category.</p>
                </div>`;
        }

        // Show results section & scroll to it
        resultsSection.classList.add('visible');
        setTimeout(() => {
            resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }, 100);
    }
});