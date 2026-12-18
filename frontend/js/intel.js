// Threat Hunting Workbench, Investigation Cases, Threat Graph SVG, and Threat Intelligence.

let allFamiliesCache = [];

async function runThreatHunt() {
    const tbody = document.getElementById('hunt-results-tbody');
    const { esc, verdictBadge } = SentinelAPI;
    const params = new URLSearchParams();
    const q = document.getElementById('hunt-q').value.trim();
    const fam = document.getElementById('hunt-family').value.trim();
    const risk = document.getElementById('hunt-risk').value;
    const mitre = document.getElementById('hunt-mitre').value.trim();
    if (q) params.set('q', q);
    if (fam) params.set('family', fam);
    if (risk) params.set('risk_level', risk);
    if (mitre) params.set('mitre_id', mitre);

    try {
        const res = await SentinelAPI.request('/api/hunting/search?' + params.toString());
        const items = res.items || [];
        tbody.innerHTML = items.length ? items.map(s => `
            <tr>
                <td class="mono">#${s.id}</td>
                <td class="mono">${esc(s.filename)}</td>
                <td><span class="badge ${verdictBadge(s.verdict)}">${esc(s.verdict)}</span></td>
                <td>${esc(s.risk_level)} (${s.risk_score ?? '—'})</td>
                <td>${esc(s.threat_family)}</td>
                <td class="mono">${s.indicators_count}</td>
                <td class="mono">${esc((s.sha256 || '').slice(0, 14))}...</td>
                <td><button class="btn btn-sm" onclick="openScan(${s.id})">Inspect</button></td>
            </tr>
        `).join('') : '<tr><td colspan="8" class="empty-state">No matching samples found.</td></tr>';
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="8"><div class="alert err">${esc(err.message)}</div></td></tr>`;
    }
}

function clearHunt() {
    ['hunt-q', 'hunt-family', 'hunt-mitre'].forEach(id => { document.getElementById(id).value = ''; });
    document.getElementById('hunt-risk').value = '';
    runThreatHunt();
}

async function createInvestigationCase() {
    const title = document.getElementById('case-title').value.trim();
    if (!title) return alert('Case title is required.');
    const samplesRaw = document.getElementById('case-samples').value.trim();
    const sampleIds = samplesRaw ? samplesRaw.split(',').map(s => s.trim()).filter(Boolean) : [];
    await SentinelAPI.request('/api/cases', {
        method: 'POST',
        body: JSON.stringify({
            title,
            severity: document.getElementById('case-severity').value,
            description: document.getElementById('case-desc').value.trim(),
            sample_ids: sampleIds,
        }),
    });
    document.getElementById('case-title').value = '';
    document.getElementById('case-desc').value = '';
    document.getElementById('case-samples').value = '';
    await loadCases();
}

async function loadCases() {
    const root = document.getElementById('cases-list');
    const { esc } = SentinelAPI;
    try {
        const res = await SentinelAPI.request('/api/cases');
        const cases = res.cases || [];
        if (!cases.length) {
            root.innerHTML = '<div class="empty-state">No investigation cases created yet.</div>';
            return;
        }
        root.innerHTML = cases.map(c => `
            <div style="border:1px solid var(--border);border-radius:var(--radius-sm);padding:10px;margin-bottom:10px;background:var(--bg);">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                    <b>${esc(c.title)}</b>
                    <div style="display:flex;gap:4px;">
                        <span class="badge ${c.severity === 'critical' || c.severity === 'high' ? 'red' : 'amber'}">${esc(c.severity)}</span>
                        <span class="badge blue">${esc(c.status)}</span>
                    </div>
                </div>
                <div style="font-size:0.75rem;color:var(--text2);margin:4px 0;">${esc(c.description || 'No description')}</div>
                <div style="margin-top:6px;">
                    ${(c.notes || []).map(n => `<div style="font-size:0.72rem;color:var(--text3);border-left:2px solid var(--border-strong);padding-left:8px;margin-bottom:4px;"><b>${esc(n.author_email)}:</b> ${esc(n.content)}</div>`).join('')}
                </div>
                <div style="display:flex;gap:6px;margin-top:6px;">
                    <input class="input" id="note-inp-${esc(c.id)}" placeholder="Add investigation note...">
                    <button class="btn btn-sm" onclick="addCaseNote('${esc(c.id)}')">Add Note</button>
                </div>
            </div>
        `).join('');
    } catch (err) {
        root.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
    }
}

async function addCaseNote(caseId) {
    const inp = document.getElementById('note-inp-' + caseId);
    const content = inp.value.trim();
    if (!content) return;
    await SentinelAPI.request(`/api/cases/${encodeURIComponent(caseId)}/notes`, {
        method: 'POST',
        body: JSON.stringify({ content, scan_id: window.currentScanId }),
    });
    await loadCases();
}

async function loadThreatGraph() {
    const svg = document.getElementById('threat-graph-svg');
    const counts = document.getElementById('graph-counts');
    const inspector = document.getElementById('graph-inspector');
    const { esc } = SentinelAPI;

    const params = new URLSearchParams();
    const s = document.getElementById('graph-search').value.trim();
    const rel = document.getElementById('graph-rel-filter').value;
    if (s) params.set('search', s);
    if (rel) params.set('relationship_type', rel);

    try {
        const data = await SentinelAPI.request('/api/graph?' + params.toString());
        const nodes = data.nodes || [];
        const edges = data.edges || [];
        counts.textContent = `${nodes.length} nodes · ${edges.length} edges`;
        svg.innerHTML = '';

        if (!nodes.length) {
            inspector.innerHTML = '<div class="empty-state">No relationship edges match the current filter. Scan files to populate the threat graph.</div>';
            return;
        }

        const W = svg.clientWidth || 720;
        const H = svg.clientHeight || 440;
        const cx = W / 2, cy = H / 2;
        const R = Math.min(W, H) * 0.37;

        const pos = {};
        nodes.forEach((n, idx) => {
            const angle = (2 * Math.PI * idx) / nodes.length;
            const ring = n.type === 'scan' ? R * 0.55 : R;
            pos[n.id] = {
                x: cx + Math.cos(angle) * ring,
                y: cy + Math.sin(angle) * ring,
            };
        });

        const ns = 'http://www.w3.org/2000/svg';
        edges.forEach(e => {
            const a = pos[e.source], b = pos[e.target];
            if (!a || !b) return;
            const line = document.createElementNS(ns, 'line');
            line.setAttribute('x1', a.x); line.setAttribute('y1', a.y);
            line.setAttribute('x2', b.x); line.setAttribute('y2', b.y);
            line.setAttribute('stroke', e.relationship_type === 'shares_indicator' ? '#ef4444' : '#324363');
            line.setAttribute('stroke-width', '1.4');
            line.setAttribute('opacity', '0.85');
            svg.appendChild(line);
        });

        const nodeColors = { scan: '#0ea5e9', family: '#ef4444', mitre_technique: '#8b5cf6', external_intel: '#10b981' };
        nodes.forEach(n => {
            const p = pos[n.id];
            const g = document.createElementNS(ns, 'g');
            g.style.cursor = 'pointer';
            const circle = document.createElementNS(ns, 'circle');
            circle.setAttribute('cx', p.x); circle.setAttribute('cy', p.y);
            circle.setAttribute('r', n.type === 'scan' ? '10' : '7');
            circle.setAttribute('fill', nodeColors[n.type] || '#f59e0b');
            circle.setAttribute('stroke', '#0b0f17');
            circle.setAttribute('stroke-width', '2');

            const label = document.createElementNS(ns, 'text');
            label.setAttribute('x', p.x + 12); label.setAttribute('y', p.y + 4);
            label.setAttribute('fill', '#cbd5e1');
            label.setAttribute('font-size', '10');
            label.textContent = (n.label || '').slice(0, 24);

            g.appendChild(circle);
            g.appendChild(label);
            g.addEventListener('click', () => {
                const connected = edges.filter(e => e.source === n.id || e.target === n.id);
                inspector.innerHTML = `
                    <div style="font-size:0.82rem;margin-bottom:8px;"><b>${esc(n.label)}</b> <span class="badge blue">${esc(n.type)}</span></div>
                    <pre class="mono" style="font-size:0.7rem;background:var(--bg);padding:8px;border-radius:6px;overflow:auto;">${esc(JSON.stringify(n.meta, null, 2))}</pre>
                    <div class="field-label" style="margin-top:10px;">Connected Edges (${connected.length})</div>
                    ${connected.map(ed => `<div style="font-size:0.72rem;border-bottom:1px solid var(--border);padding:5px 0;">
                        <span class="badge gray">${esc(ed.relationship_type)}</span>
                        <div class="mono" style="color:var(--text3);margin-top:2px;">Provenance: ${esc(ed.provenance)}</div>
                    </div>`).join('')}
                `;
            });
            svg.appendChild(g);
        });
    } catch (err) {
        inspector.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
    }
}

async function initIntelPage() {
    const { esc } = SentinelAPI;
    try {
        const [provRes, anaRes, famRes] = await Promise.all([
            SentinelAPI.request('/api/intel/providers'),
            SentinelAPI.request('/api/intel/analytics'),
            fetch('/api/families').then(r => r.json()),
        ]);

        document.getElementById('ti-providers-list').innerHTML = (provRes.providers || []).map(p => `
            <span class="badge ${p.configured ? 'green' : 'gray'}" style="margin-right:6px;margin-bottom:6px;">
                ${esc(p.provider)}: ${p.configured ? 'Configured' : 'Unconfigured (Backend Key Required)'}
            </span>
        `).join('');

        document.getElementById('ti-analytics-box').innerHTML = `
            <div style="font-size:0.78rem;display:flex;flex-direction:column;gap:6px;">
                <div>Total Persisted Scans: <b class="mono">${anaRes.total_scans}</b></div>
                <div>Avg Malware Entropy: <b class="mono">${anaRes.avg_malware_entropy ?? '—'}</b></div>
                <div>Verdict Breakdown: <span class="mono">${esc(JSON.stringify(anaRes.verdict_counts))}</span></div>
                <div>Top Extensions: ${(anaRes.top_extensions || []).map(e => `<span class="badge gray mono">${esc(e.ext)} (${e.count})</span>`).join(' ')}</div>
            </div>
        `;

        allFamiliesCache = famRes.families || [];
        const cats = [...new Set(allFamiliesCache.map(f => f.cat))];
        document.getElementById('families-filter').innerHTML =
            `<button class="btn btn-sm" onclick="renderFamiliesGrid(null)">All</button>` +
            cats.map(c => `<button class="btn btn-sm" onclick="renderFamiliesGrid('${esc(c)}')">${esc(c)}</button>`).join('');
        renderFamiliesGrid(null);
    } catch (err) {
        document.getElementById('ti-analytics-box').innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
    }
}

function renderFamiliesGrid(cat) {
    const { esc } = SentinelAPI;
    const rows = cat ? allFamiliesCache.filter(f => f.cat === cat) : allFamiliesCache;
    document.getElementById('families-grid').innerHTML = rows.map(f => `
        <div style="background:var(--bg);border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
                <b>${esc(f.name)}</b>
                <span class="badge blue">${esc(f.cat)}</span>
            </div>
            <div style="font-size:0.74rem;color:var(--text2);margin-bottom:6px;">${esc(f.desc)}</div>
            <div style="font-size:0.7rem;color:var(--text3);">MITRE: ${(f.mitre || []).map(m => `<span class="badge purple">${esc(m)}</span>`).join(' ')}</div>
        </div>
    `).join('');
}

async function runTILookup() {
    const box = document.getElementById('ti-lookup-results');
    const { esc } = SentinelAPI;
    try {
        const res = await SentinelAPI.request('/api/intel/lookup', {
            method: 'POST',
            body: JSON.stringify({
                indicator_type: document.getElementById('ti-type').value,
                indicator_value: document.getElementById('ti-val').value.trim(),
            }),
        });
        box.innerHTML = (res.results || []).map(r => `
            <div style="border:1px solid var(--border);border-radius:var(--radius-sm);padding:8px;margin-bottom:6px;background:var(--bg);font-size:0.75rem;">
                <div style="display:flex;justify-content:space-between;">
                    <b>${esc(r.provider)}</b>
                    <span class="badge ${r.status === 'ok' ? 'green' : r.status === 'unconfigured' ? 'gray' : 'amber'}">${esc(r.status)}</span>
                </div>
                <div style="color:var(--text2);margin-top:3px;">${esc(r.summary)}</div>
                <div class="mono" style="font-size:0.66rem;color:var(--text3);margin-top:2px;">Retrieved: ${esc(r.retrieved_at || '')} ${r.cached ? '(cached)' : ''}</div>
            </div>
        `).join('');
    } catch (err) {
        box.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
    }
}
