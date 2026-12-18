// File Scanner (multipart upload + manual metadata) & Sample Intelligence Inspector.

let selectedUploadFile = null;
let sectionEntropyChart = null;

const MANUAL_PRESETS = {
    packed: ['packed_sample.exe', 45056, 7.6, 68, 9, 312, 45],
    ransomware: ['ransom_profile.exe', 524288, 7.3, 48, 6, 220, 80],
    clean: ['clean_tool.exe', 2097152, 3.2, 15, 4, 45, 320],
};

function initScannerListeners() {
    const dz = document.getElementById('drop-zone');
    const fi = document.getElementById('file-inp');
    if (!dz || !fi) return;

    dz.addEventListener('click', () => fi.click());
    dz.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') fi.click(); });
    dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
    dz.addEventListener('drop', e => {
        e.preventDefault();
        dz.classList.remove('drag');
        if (e.dataTransfer.files[0]) setSelectedFile(e.dataTransfer.files[0]);
    });
    fi.addEventListener('change', e => {
        if (e.target.files[0]) setSelectedFile(e.target.files[0]);
    });
}

function setSelectedFile(file) {
    selectedUploadFile = file;
    document.getElementById('upload-title').textContent = `Selected: ${file.name} (${SentinelAPI.fmtBytes(file.size)})`;
    document.getElementById('scanner-error').style.display = 'none';
}

function clearUpload() {
    selectedUploadFile = null;
    document.getElementById('file-inp').value = '';
    document.getElementById('upload-title').textContent = 'Drop PE or script file here, or click to select';
    document.getElementById('scanner-error').style.display = 'none';
    document.getElementById('scan-timeline-card').style.display = 'none';
}

function fillManualPreset(key) {
    const p = MANUAL_PRESETS[key];
    if (!p) return;
    document.getElementById('mf-name').value = p[0];
    document.getElementById('mf-size').value = p[1];
    document.getElementById('mf-ent').value = p[2];
    document.getElementById('mf-imp').value = p[3];
    document.getElementById('mf-sec').value = p[4];
    document.getElementById('mf-api').value = p[5];
    document.getElementById('mf-str').value = p[6];
}

async function runUploadScan() {
    const errEl = document.getElementById('scanner-error');
    errEl.style.display = 'none';
    if (!selectedUploadFile) {
        errEl.textContent = 'Please select a file before starting analysis.';
        errEl.style.display = 'block';
        return;
    }
    const btn = document.getElementById('upload-scan-btn');
    btn.disabled = true;
    btn.textContent = 'Analyzing...';

    try {
        const fd = new FormData();
        fd.append('file', selectedUploadFile);
        fd.append('analysis_mode', document.getElementById('upload-mode').value);
        fd.append('strategy', document.getElementById('upload-strategy').value);
        const detail = await SentinelAPI.request('/api/scans/upload', { method: 'POST', body: fd });
        renderScanTimeline(detail);
    } catch (err) {
        errEl.textContent = err.message;
        errEl.style.display = 'block';
    } finally {
        btn.disabled = false;
        btn.textContent = 'Analyze Uploaded File';
    }
}

async function runManualScan() {
    const errEl = document.getElementById('scanner-error');
    errEl.style.display = 'none';
    try {
        const payload = {
            filename: document.getElementById('mf-name').value.trim() || 'sample.exe',
            file_size: Number(document.getElementById('mf-size').value),
            entropy: Number(document.getElementById('mf-ent').value),
            imports_count: parseInt(document.getElementById('mf-imp').value, 10),
            sections_count: parseInt(document.getElementById('mf-sec').value, 10),
            api_calls: parseInt(document.getElementById('mf-api').value, 10),
            strings_count: parseInt(document.getElementById('mf-str').value, 10),
            analysis_mode: document.getElementById('upload-mode').value,
            strategy: document.getElementById('upload-strategy').value,
        };
        const detail = await SentinelAPI.request('/api/scan', { method: 'POST', body: JSON.stringify(payload) });
        renderScanTimeline(detail);
    } catch (err) {
        errEl.textContent = err.message;
        errEl.style.display = 'block';
    }
}

function renderScanTimeline(detail) {
    const { esc, verdictBadge } = SentinelAPI;
    window.currentScanId = detail.id;
    const card = document.getElementById('scan-timeline-card');
    card.style.display = 'block';

    document.getElementById('scan-quick-verdict').innerHTML = `
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
            <span class="badge ${verdictBadge(detail.verdict)}">${esc(detail.verdict)}</span>
            <span class="badge blue">${esc(detail.analysis_mode)} (${esc(detail.model_version)})</span>
            <span class="mono">Risk: ${detail.risk_score}/100 (${esc(detail.risk_level)})</span>
            <span class="mono">Confidence: ${detail.confidence}%</span>
            <span class="mono">Family: ${esc(detail.threat_family)}</span>
        </div>
        <div class="mono" style="font-size:0.7rem;color:var(--text3);margin-top:6px;">SHA-256: ${esc(detail.sha256)}</div>
    `;

    const statusBadge = s => s === 'success' ? 'green' : s === 'warning' ? 'amber' : s === 'failure' ? 'red' : 'gray';
    document.getElementById('scan-stages-list').innerHTML = (detail.stages || []).map(st => `
        <div class="stage-row">
            <div><b>${esc(st.stage)}</b> — <span style="color:var(--text2)">${esc(st.detail)}</span></div>
            <div style="display:flex;gap:8px;align-items:center;">
                <span class="mono" style="color:var(--text3)">${st.duration_ms} ms</span>
                <span class="badge ${statusBadge(st.status)}">${esc(st.status)}</span>
            </div>
        </div>
    `).join('');
}

async function initSamplePage() {
    const sel = document.getElementById('sample-selector');
    const { esc } = SentinelAPI;
    try {
        const scans = await SentinelAPI.request('/api/scans?limit=50');
        sel.innerHTML = scans.length
            ? scans.map(s => `<option value="${s.id}">#${s.id} · ${esc(s.filename)} (${esc(s.verdict)})</option>`).join('')
            : '<option value="">No scans available</option>';

        const targetId = window.currentScanId || (scans[0] && scans[0].id);
        if (targetId) {
            sel.value = String(targetId);
            await loadSampleDetail(targetId);
        }
    } catch (err) {
        document.getElementById('sample-detail-root').innerHTML = `<div class="alert warn">${esc(err.message)}</div>`;
    }
}

async function loadSampleDetail(scanId) {
    if (!scanId) return;
    window.currentScanId = Number(scanId);
    const root = document.getElementById('sample-detail-root');
    const { esc, verdictBadge, fmtBytes } = SentinelAPI;
    root.innerHTML = '<div class="card"><div class="card-body">Loading sample intelligence...</div></div>';

    try {
        const d = await SentinelAPI.request(`/api/scans/${scanId}`);
        const pe = d.pe_metadata || {};
        const hdr = pe.headers || {};
        const sig = pe.digital_signature || {};
        const contribs = d.feature_contributions || [];
        const maxAbs = Math.max(...contribs.map(c => Math.abs(Number(c.contribution || 0))), 0.001);

        root.innerHTML = `
            <div class="kpi-grid">
                <div class="kpi-card"><div class="kpi-val">${esc(d.verdict)}</div><div class="kpi-label">Classification Verdict</div><div class="kpi-meta">${esc(d.analysis_mode)} · ${esc(d.model_version)}</div></div>
                <div class="kpi-card"><div class="kpi-val">${d.risk_score}/100</div><div class="kpi-label">Risk Score (${esc(d.risk_level)})</div><div class="kpi-meta">Confidence: ${d.confidence}% · Uncertainty: ${d.uncertainty_score ?? '—'}</div></div>
                <div class="kpi-card"><div class="kpi-val" style="font-size:1.1rem;">${esc(d.threat_family)}</div><div class="kpi-label">Threat Family</div><div class="kpi-meta">${esc(d.file_type)} · ${fmtBytes(d.file_size)}</div></div>
                <div class="kpi-card"><div class="kpi-val">${d.entropy}</div><div class="kpi-label">Overall Entropy</div><div class="kpi-meta">${d.sections_count} sections · ${d.imports_count} DLLs · ${d.api_calls} APIs</div></div>
            </div>

            <div class="card">
                <div class="card-header"><div class="card-title">Cryptographic Fingerprint &amp; Explanation</div><span class="badge ${verdictBadge(d.verdict)}">${esc(d.risk_level)}</span></div>
                <div class="card-body">
                    <div class="mono" style="font-size:0.74rem;margin-bottom:8px;">SHA-256: ${esc(d.sha256)} ${d.md5 ? `| MD5: ${esc(d.md5)}` : ''}</div>
                    <p style="font-size:0.82rem;color:var(--text);margin-bottom:10px;">${esc(d.explanation)}</p>
                    ${d.calibrated_probabilities ? `<div class="mono" style="font-size:0.74rem;color:var(--accent-hi);margin-bottom:8px;">Calibrated Probabilities (${esc(d.calibrated_probabilities.calibration_method)}): ${esc(JSON.stringify(d.calibrated_probabilities.risk_classes))}</div>` : ''}
                    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
                        <div>
                            <div class="field-label">Supporting Evidence</div>
                            <ul style="padding-left:18px;font-size:0.76rem;color:var(--text2);">${(d.evidence || []).map(e => `<li>${esc(e)}</li>`).join('')}</ul>
                        </div>
                        <div>
                            <div class="field-label">Limitations &amp; Uncertainty</div>
                            <ul style="padding-left:18px;font-size:0.76rem;color:var(--amber);">${(d.limitations || []).map(l => `<li>${esc(l)}</li>`).join('')}</ul>
                        </div>
                    </div>
                </div>
            </div>

            <div class="grid-2">
                <div class="card">
                    <div class="card-header"><div class="card-title">Explainable AI — Feature Contributions</div></div>
                    <div class="card-body">
                        ${contribs.length ? contribs.map(c => {
                            const mag = Math.min(100, (Math.abs(Number(c.contribution || 0)) / maxAbs) * 100);
                            const color = c.direction === 'risk_increasing' ? 'var(--red)' : c.direction === 'risk_decreasing' ? 'var(--green)' : 'var(--accent)';
                            return `<div class="bar-row">
                                <div title="${esc(c.reason)}">${esc(c.label)} <span class="mono" style="color:var(--text3)">(${c.value})</span></div>
                                <div class="bar-track"><div class="bar-fill" style="width:${mag}%;background:${color};"></div></div>
                                <div class="mono" style="text-align:right;color:${color}">${Number(c.contribution) >= 0 ? '+' : ''}${c.contribution}</div>
                            </div>`;
                        }).join('') : '<div class="empty-state">No feature attributions recorded.</div>'}
                    </div>
                </div>
                <div class="card">
                    <div class="card-header"><div class="card-title">Section Entropy Distribution</div></div>
                    <div class="card-body"><div style="height:220px;"><canvas id="sample-sec-entropy-chart"></canvas></div></div>
                </div>
            </div>

            <div class="grid-2">
                <div class="card">
                    <div class="card-header"><div class="card-title">PE Headers &amp; Digital Signature</div></div>
                    <div class="card-body">
                        ${d.is_pe && d.pe_valid ? `
                            <div class="mono" style="font-size:0.75rem;display:flex;flex-direction:column;gap:4px;">
                                <div>Machine: ${esc(hdr.machine)} | Subsystem: ${esc(hdr.subsystem)}</div>
                                <div>Entry Point: ${esc(hdr.entry_point)} | ImageBase: ${esc(hdr.image_base)}</div>
                                <div>Compile Time (UTC): ${esc(hdr.compile_time_utc || 'Unknown')}</div>
                                <div>Digital Signature: <span class="badge ${sig.present ? 'green' : 'gray'}">${esc(sig.status || 'Not Present')}</span></div>
                                <div>Resources: ${pe.resources_count || 0} | Exports: ${pe.exports_count || 0} | Overlay: ${pe.has_overlay ? fmtBytes(pe.overlay_size) : 'None'}</div>
                            </div>
                        ` : `<div class="empty-state">${d.is_pe ? esc(pe.pe_error || 'Malformed PE') : 'Non-PE artifact — PE headers unavailable.'}</div>`}
                    </div>
                </div>
                <div class="card">
                    <div class="card-header"><div class="card-title">MITRE ATT&amp;CK &amp; Suspicious API Categories</div></div>
                    <div class="card-body">
                        ${(d.mitre_techniques || []).length ? d.mitre_techniques.map(m => `
                            <div style="margin-bottom:6px;font-size:0.76rem;">
                                <span class="badge purple">${esc(m.id)}</span> <b>${esc(m.name)}</b> <span style="color:var(--text3)">(${esc(m.tactic)})</span>
                                <div style="color:var(--text2);font-size:0.72rem;">${esc(m.evidence)}</div>
                            </div>
                        `).join('') : '<div class="empty-state">No MITRE ATT&amp;CK techniques mapped from static evidence.</div>'}
                    </div>
                </div>
            </div>

            <div class="grid-2">
                <div class="card">
                    <div class="card-header"><div class="card-title">PE Sections (${(pe.sections || []).length})</div></div>
                    <div class="table-wrap"><table class="tbl"><thead><tr><th>Name</th><th>Raw Size</th><th>Entropy</th><th>Permissions</th></tr></thead>
                    <tbody>${(pe.sections || []).length ? pe.sections.map(s => `
                        <tr>
                            <td class="mono">${esc(s.name)}</td>
                            <td class="mono">${fmtBytes(s.raw_size)}</td>
                            <td class="mono" style="color:${s.is_high_entropy ? 'var(--red)' : 'var(--text)'}">${s.entropy}</td>
                            <td class="mono">${esc((s.permissions || []).join(', '))} ${s.is_rwx ? '<span class="badge red">RWX</span>' : ''}</td>
                        </tr>
                    `).join('') : '<tr><td colspan="4" class="empty-state">No PE sections.</td></tr>'}</tbody></table></div>
                </div>
                <div class="card">
                    <div class="card-header"><div class="card-title">Imported DLLs &amp; Extracted Indicators (${(d.indicators || []).length})</div></div>
                    <div class="card-body" style="max-height:260px;overflow:auto;">
                        ${(pe.imports || []).map(imp => `<div style="margin-bottom:6px;font-size:0.75rem;"><b class="mono">${esc(imp.dll)}</b> (${imp.function_count}): <span class="mono" style="color:var(--text3)">${esc((imp.functions || []).slice(0, 8).join(', '))}</span></div>`).join('')}
                        ${(d.indicators || []).slice(0, 25).map(i => `<div style="margin-top:4px;font-size:0.73rem;"><span class="badge blue">${esc(i.indicator_type)}</span> <span class="mono">${esc(i.value)}</span></div>`).join('')}
                        ${(!(pe.imports || []).length && !(d.indicators || []).length) ? '<div class="empty-state">No imports or IOCs extracted.</div>' : ''}
                    </div>
                </div>
            </div>
        `;

        const secs = pe.sections || [];
        const ctx = document.getElementById('sample-sec-entropy-chart');
        if (sectionEntropyChart) sectionEntropyChart.destroy();
        if (ctx && secs.length) {
            sectionEntropyChart = new Chart(ctx.getContext('2d'), {
                type: 'bar',
                data: {
                    labels: secs.map(s => s.name),
                    datasets: [{
                        label: 'Section Entropy (0-8)',
                        data: secs.map(s => s.entropy),
                        backgroundColor: secs.map(s => s.entropy >= 7 ? 'rgba(239,68,68,0.75)' : 'rgba(14,165,233,0.7)'),
                        borderRadius: 4,
                    }],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: { y: { min: 0, max: 8, ticks: { color: '#9fb0cc' } }, x: { ticks: { color: '#9fb0cc' } } },
                    plugins: { legend: { labels: { color: '#9fb0cc' } } },
                },
            });
        }
    } catch (err) {
        root.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
    }
}

async function exportSampleReport(fmt) {
    if (!window.currentScanId) return;
    const resp = await SentinelAPI.request(`/api/reports/${window.currentScanId}/${fmt}`);
    if (fmt === 'json') {
        triggerBlobDownload(new Blob([JSON.stringify(resp, null, 2)], { type: 'application/json' }), `sentinel_report_scan_${window.currentScanId}.json`);
    } else {
        triggerBlobDownload(await resp.blob(), `sentinel_report_scan_${window.currentScanId}.pdf`);
    }
}

async function submitSelectedToSandbox() {
    if (!window.currentScanId) return;
    try {
        const res = await SentinelAPI.request('/api/sandbox/submit', {
            method: 'POST',
            body: JSON.stringify({ scan_id: window.currentScanId }),
        });
        alert(`Submitted to sandbox job ${res.external_job_id} (${res.status}).`);
    } catch (err) {
        alert(`Sandbox unavailable: ${err.message}`);
    }
}

function askAssistantAboutSample() {
    if (!window.currentScanId) return;
    window.chatAttachedScanId = window.currentScanId;
    document.getElementById('chat-context-label').textContent = `Attached: Scan #${window.currentScanId}`;
    document.getElementById('chat-attach-btn').textContent = 'Detach Scan';
    if (!document.getElementById('chat-window').classList.contains('open')) {
        toggleChat();
    }
}

document.addEventListener('DOMContentLoaded', initScannerListeners);
