// Navigation, authentication UI, Overview, Reports, and Settings controllers.

const PAGE_META = {
    overview: ['Overview', 'Real-time operational telemetry & model posture'],
    scanner: ['File Scanner', 'Multipart binary upload, PE extraction & classification'],
    sample: ['Sample Intelligence', 'PE headers, sections, imports, XAI & ATT&CK'],
    hunting: ['Investigation Workbench', 'Threat hunting search & case management'],
    graph: ['Threat Graph', 'Provenance-tracked sample & indicator relationships'],
    intel: ['Threat Intelligence', 'External TI adapters, DB analytics & family catalog'],
    continual: ['Continual Learning', 'Replay strategy benchmarks & forgetting curves'],
    laboratory: ['Model Laboratory', 'Model training, calibration & evaluation metrics'],
    experiments: ['Experiment History', 'Training runs, checkpoints & datasets'],
    reports: ['Reports', 'JSON & PDF incident report generation'],
    settings: ['Settings', 'Governance, sandbox status & audit logs'],
};

window.currentScanId = null;

function toggleSidebar() {
    document.getElementById('sidebar').classList.toggle('open');
}

function nav(pageId) {
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

    const pageEl = document.getElementById('page-' + pageId);
    if (!pageEl) return;
    pageEl.classList.add('active');

    const navBtn = document.querySelector(`.nav-item[data-page="${pageId}"]`);
    if (navBtn) navBtn.classList.add('active');

    const meta = PAGE_META[pageId] || [pageId, ''];
    document.getElementById('topbar-title').textContent = meta[0];
    document.getElementById('topbar-sub').textContent = meta[1];
    document.getElementById('sidebar').classList.remove('open');

    if (pageId === 'overview') loadOverview();
    if (pageId === 'sample') initSamplePage();
    if (pageId === 'hunting') { loadCases(); runThreatHunt(); }
    if (pageId === 'graph') loadThreatGraph();
    if (pageId === 'intel') initIntelPage();
    if (pageId === 'continual') loadContinualObservatory();
    if (pageId === 'laboratory') loadModelLaboratory();
    if (pageId === 'experiments') loadExperimentHistory();
    if (pageId === 'reports') initReportsPage();
    if (pageId === 'settings') loadSettingsPage();
}

function updateAuthUI() {
    const user = SentinelAPI.getUser();
    const badge = document.getElementById('auth-user-badge');
    const btn = document.getElementById('auth-action-btn');
    if (user && SentinelAPI.getToken()) {
        badge.textContent = `${user.email} (${user.role})`;
        badge.className = 'badge blue';
        btn.textContent = 'Sign Out';
        btn.onclick = logoutUser;
    } else {
        badge.textContent = 'Not signed in';
        badge.className = 'badge gray';
        btn.textContent = 'Sign In';
        btn.onclick = openAuthModal;
    }
}

function openAuthModal() {
    document.getElementById('auth-error').style.display = 'none';
    document.getElementById('auth-modal').classList.add('open');
}

function closeAuthModal() {
    document.getElementById('auth-modal').classList.remove('open');
}

function logoutUser() {
    SentinelAPI.clearSession();
    updateAuthUI();
    openAuthModal();
}

async function submitAuth(action) {
    const email = document.getElementById('auth-email').value.trim();
    const password = document.getElementById('auth-password').value;
    const errEl = document.getElementById('auth-error');
    errEl.style.display = 'none';
    try {
        const res = await SentinelAPI.request(`/api/auth/${action}`, {
            method: 'POST',
            body: JSON.stringify({ email, password }),
        });
        SentinelAPI.setSession(res.access_token, res.user);
        updateAuthUI();
        closeAuthModal();
        refreshSystemHealth();
        loadOverview();
    } catch (err) {
        errEl.textContent = err.message;
        errEl.style.display = 'block';
    }
}

async function refreshSystemHealth() {
    try {
        const resp = await fetch('/health');
        const h = await resp.json();
        document.getElementById('sys-status-text').textContent = h.status === 'ok' ? 'System Online' : 'Degraded';
        document.getElementById('sys-mode-text').textContent =
            h.active_model ? `ML: ${h.active_model}` : 'Mode: Heuristic Fallback';
    } catch {
        document.getElementById('sys-status-text').textContent = 'Offline';
    }
}

async function loadOverview() {
    const { esc, verdictBadge } = SentinelAPI;
    const kpiRoot = document.getElementById('overview-kpis');
    if (!SentinelAPI.getToken()) {
        kpiRoot.innerHTML = '<div class="alert info" style="grid-column:1/-1;">Sign in or register an account to access operational scan telemetry and analysis endpoints.</div>';
        return;
    }
    try {
        const data = await SentinelAPI.request('/api/overview');
        const k = data.kpis;
        kpiRoot.innerHTML = `
            <div class="kpi-card"><div class="kpi-val">${k.total_scans}</div><div class="kpi-label">Samples Analyzed</div></div>
            <div class="kpi-card"><div class="kpi-val" style="color:var(--red)">${k.malware_detections}</div><div class="kpi-label">Malware Detections</div></div>
            <div class="kpi-card"><div class="kpi-val" style="color:var(--amber)">${k.suspicious_samples}</div><div class="kpi-label">Suspicious Samples</div></div>
            <div class="kpi-card"><div class="kpi-val" style="color:var(--green)">${k.clean_samples}</div><div class="kpi-label">Clean Samples</div></div>
            <div class="kpi-card"><div class="kpi-val" style="color:var(--accent-hi)">${k.open_cases}</div><div class="kpi-label">Open Investigations</div></div>
        `;

        const mh = data.model_health;
        const le = data.latest_experiment;
        document.getElementById('overview-model-health').innerHTML = `
            <div style="display:flex;flex-direction:column;gap:8px;font-size:0.8rem;">
                <div>Active Mode: <span class="badge ${mh.mode === 'ml_inference' ? 'green' : 'amber'}">${esc(mh.mode)}</span></div>
                <div>Active Model: <span class="mono">${esc(mh.active_version || 'None (heuristic fallback)')}</span></div>
                <div>Calibrated: <span class="badge ${mh.is_calibrated ? 'green' : 'gray'}">${mh.is_calibrated ? 'Yes' : 'No'}</span></div>
                <div>Latest Eval Accuracy / Macro-F1: <span class="mono">${mh.latest_eval_accuracy !== null ? mh.latest_eval_accuracy + '% / ' + mh.latest_eval_f1 + '%' : 'Not evaluated'}</span></div>
                <hr style="border:none;border-top:1px solid var(--border);margin:4px 0;">
                <div>Latest CL Experiment: ${le ? `<b>${esc(le.name)}</b> (best: ${esc(le.summary?.best_strategy || '—')} @ ${le.summary?.best_final_accuracy ?? '—'}%)` : '<span style="color:var(--text3)">No CL benchmark run yet</span>'}</div>
            </div>
        `;

        const fams = data.family_distribution || [];
        if (fams.length === 0) {
            document.getElementById('overview-family-dist').innerHTML = '<div class="empty-state">No threat family assignments recorded yet.</div>';
        } else {
            const maxC = Math.max(...fams.map(f => f.count), 1);
            document.getElementById('overview-family-dist').innerHTML = fams.map(f => `
                <div class="bar-row">
                    <div>${esc(f.family)}</div>
                    <div class="bar-track"><div class="bar-fill" style="width:${(f.count / maxC) * 100}%;background:var(--accent);"></div></div>
                    <div class="mono" style="text-align:right;">${f.count}</div>
                </div>
            `).join('');
        }

        const scansTbody = document.getElementById('overview-recent-scans');
        scansTbody.innerHTML = data.recent_scans.length ? data.recent_scans.map(s => `
            <tr style="cursor:pointer;" onclick="openScan(${s.id})">
                <td class="mono">${esc(s.filename)}</td>
                <td><span class="badge gray">${esc(s.analysis_mode)}</span></td>
                <td><span class="badge ${verdictBadge(s.verdict)}">${esc(s.verdict)}</span></td>
                <td class="mono">${s.risk_score ?? '—'}</td>
                <td class="mono">${esc((s.sha256 || '').slice(0, 14))}...</td>
            </tr>
        `).join('') : '<tr><td colspan="5" class="empty-state">No scans yet.</td></tr>';

        const casesTbody = document.getElementById('overview-recent-cases');
        casesTbody.innerHTML = data.recent_investigations.length ? data.recent_investigations.map(c => `
            <tr>
                <td>${esc(c.title)}</td>
                <td><span class="badge ${c.severity === 'critical' || c.severity === 'high' ? 'red' : 'amber'}">${esc(c.severity)}</span></td>
                <td><span class="badge blue">${esc(c.status)}</span></td>
                <td class="mono">${esc((c.created_at || '').slice(0, 10))}</td>
            </tr>
        `).join('') : '<tr><td colspan="4" class="empty-state">No investigations created yet.</td></tr>';
    } catch (err) {
        kpiRoot.innerHTML = `<div class="alert err" style="grid-column:1/-1;">${esc(err.message)}</div>`;
    }
}

function openScan(scanId) {
    window.currentScanId = scanId;
    nav('sample');
}

async function initReportsPage() {
    const sel = document.getElementById('report-scan-select');
    const { esc } = SentinelAPI;
    try {
        const scans = await SentinelAPI.request('/api/scans?limit=50');
        sel.innerHTML = scans.length
            ? scans.map(s => `<option value="${s.id}">#${s.id} — ${esc(s.filename)} (${esc(s.verdict)})</option>`).join('')
            : '<option value="">No scans available</option>';
        if (window.currentScanId) sel.value = String(window.currentScanId);
    } catch {
        sel.innerHTML = '<option value="">Sign in required</option>';
    }
}

async function previewJsonReport() {
    const id = document.getElementById('report-scan-select').value;
    if (!id) return;
    const pre = document.getElementById('report-json-preview');
    try {
        const rep = await SentinelAPI.request(`/api/reports/${id}/json`);
        pre.textContent = JSON.stringify(rep, null, 2);
        pre.style.display = 'block';
    } catch (err) {
        pre.textContent = err.message;
        pre.style.display = 'block';
    }
}

async function downloadReport(fmt) {
    const id = document.getElementById('report-scan-select').value;
    if (!id) return;
    const resp = await SentinelAPI.request(`/api/reports/${id}/${fmt}`);
    if (fmt === 'json') {
        const blob = new Blob([JSON.stringify(resp, null, 2)], { type: 'application/json' });
        triggerBlobDownload(blob, `sentinel_report_scan_${id}.json`);
    } else {
        const blob = await resp.blob();
        triggerBlobDownload(blob, `sentinel_report_scan_${id}.pdf`);
    }
}

function triggerBlobDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
}

async function loadSettingsPage() {
    const { esc } = SentinelAPI;
    try {
        const cfg = await SentinelAPI.request('/api/settings/config');
        document.getElementById('settings-config-box').innerHTML = `
            <div style="display:flex;flex-direction:column;gap:6px;font-size:0.78rem;">
                <div>Environment: <span class="badge blue">${esc(cfg.environment)}</span></div>
                <div>Auth Required: <span class="badge ${cfg.auth_required ? 'green' : 'amber'}">${cfg.auth_required}</span></div>
                <div>Max Upload Size: <span class="mono">${cfg.max_upload_size_mb} MB</span></div>
                <div>Retain Uploaded Samples: <span class="badge ${cfg.retain_uploaded_samples ? 'amber' : 'green'}">${cfg.retain_uploaded_samples} (${cfg.sample_retention_days}d)</span></div>
                <div>Rate Limits: <span class="mono">${cfg.rate_limit_per_minute}/min API · ${cfg.upload_rate_limit_per_minute}/min upload</span></div>
                <div>External AI Providers Allowed: <span class="badge ${cfg.ai_provider_allow_external ? 'amber' : 'green'}">${cfg.ai_provider_allow_external}</span></div>
            </div>
        `;

        const sb = cfg.sandbox;
        const subs = await SentinelAPI.request('/api/sandbox/submissions');
        document.getElementById('settings-sandbox-box').innerHTML = `
            <div class="alert ${sb.configured ? 'ok' : 'warn'}">${esc(sb.message)}</div>
            <div style="font-size:0.76rem;color:var(--text2);">Recent Sandbox Jobs: ${(subs.submissions || []).length}</div>
        `;

        const user = SentinelAPI.getUser();
        if (user && user.role === 'admin') {
            document.getElementById('admin-users-card').style.display = 'block';
            document.getElementById('admin-audit-card').style.display = 'block';
            const users = await SentinelAPI.request('/api/auth/users');
            document.getElementById('admin-users-box').innerHTML = `
                <table class="tbl"><thead><tr><th>ID</th><th>Email</th><th>Role</th><th>Change Role</th></tr></thead>
                <tbody>${users.map(u => `
                    <tr>
                        <td class="mono">${u.id}</td><td>${esc(u.email)}</td><td><span class="badge blue">${esc(u.role)}</span></td>
                        <td>
                            <select class="select" style="width:120px;" onchange="changeUserRole(${u.id}, this.value)">
                                <option value="viewer" ${u.role === 'viewer' ? 'selected' : ''}>viewer</option>
                                <option value="analyst" ${u.role === 'analyst' ? 'selected' : ''}>analyst</option>
                                <option value="admin" ${u.role === 'admin' ? 'selected' : ''}>admin</option>
                            </select>
                        </td>
                    </tr>
                `).join('')}</tbody></table>
            `;

            const logs = await SentinelAPI.request('/api/settings/audit-logs?limit=40');
            document.getElementById('admin-audit-box').innerHTML = `
                <div class="table-wrap"><table class="tbl"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Status</th></tr></thead>
                <tbody>${logs.map(l => `
                    <tr>
                        <td class="mono">${esc((l.created_at || '').slice(0, 19))}</td>
                        <td>${esc(l.actor_email)}</td>
                        <td class="mono">${esc(l.action)}</td>
                        <td class="mono">${esc(l.resource_type || '')}:${esc(l.resource_id || '')}</td>
                        <td><span class="badge ${l.status === 'success' ? 'green' : 'red'}">${esc(l.status)}</span></td>
                    </tr>
                `).join('')}</tbody></table></div>
            `;
        } else {
            document.getElementById('admin-users-card').style.display = 'none';
            document.getElementById('admin-audit-card').style.display = 'none';
        }
    } catch (err) {
        document.getElementById('settings-config-box').innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
    }
}

async function changeUserRole(uid, role) {
    await SentinelAPI.request(`/api/auth/users/${uid}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
    });
    loadSettingsPage();
}

document.addEventListener('DOMContentLoaded', () => {
    updateAuthUI();
    refreshSystemHealth();
    loadOverview();
});
