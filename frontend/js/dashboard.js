// ════════════════════════════════════════════
//   DASHBOARD
// ════════════════════════════════════════════
let dashInit = false;

function initDashboard() {
    if (dashInit) return;
    dashInit = true;
    buildDashTaskChips();
    buildAccuracyChart();
    loadScanHistory();
}

function buildAccuracyChart() {
    new Chart(document.getElementById('accuracy-chart').getContext('2d'), {
        type: 'line',
        data: {
            labels: TASKS.map(t => 'T' + t.t),
            datasets: [
                { label: 'Per-Class Logits', data: TASKS.map(t => t.perC), borderColor: '#10B981', backgroundColor: 'rgba(16,185,129,.08)', tension: .3, pointRadius: 4, borderWidth: 2 },
                { label: 'Per-Batch Logits', data: TASKS.map(t => t.perB), borderColor: '#0EA5E9', backgroundColor: 'rgba(14,165,233,.06)', tension: .3, pointRadius: 4, borderWidth: 2 },
                { label: 'GAN Unfiltered', data: TASKS.map(t => t.ganU), borderColor: '#F59E0B', backgroundColor: 'rgba(245,158,11,.05)', tension: .3, pointRadius: 4, borderWidth: 2 },
                { label: 'No Replay', data: TASKS.map(t => t.noR), borderColor: '#EF4444', backgroundColor: 'rgba(239,68,68,.04)', tension: .3, pointRadius: 3, borderWidth: 1.5, borderDash: [5, 4] },
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { labels: { font: { family: 'Plus Jakarta Sans', size: 11 }, color: '#5A6480', padding: 14 } } },
            scales: {
                x: { grid: { color: 'rgba(0,0,0,.04)' }, ticks: { font: { family: 'Plus Jakarta Sans', size: 10 }, color: '#9BA5BE' } },
                y: { grid: { color: 'rgba(0,0,0,.04)' }, ticks: { font: { family: 'Plus Jakarta Sans', size: 10 }, color: '#9BA5BE', callback: v => v + '%' }, min: 0, max: 100 }
            }
        }
    });
}

function buildDashTaskChips() {
    const row = document.getElementById('dash-task-track');
    row.innerHTML = TASKS.map(t => `<div class="task-chip" onclick="selectDashTask(${t.t})" id="dtc-${t.t}"><div class="task-chip-num">T${t.t}</div><div class="task-chip-acc">${t.perC}%</div></div>`).join('');
    selectDashTask(11);
}

function selectDashTask(n) {
    document.querySelectorAll('[id^="dtc-"]').forEach(c => c.classList.remove('active'));
    document.getElementById('dtc-' + n).classList.add('active');
    const t = TASKS[n - 1];
    document.getElementById('dash-task-detail').innerHTML = `
    <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-top:8px;">
      <div style="background:var(--bg);border-radius:8px;padding:10px;text-align:center;"><div style="font-size:.62rem;color:var(--text3);">No Replay</div><div style="font-family:'JetBrains Mono',monospace;font-size:.95rem;font-weight:700;color:var(--red);">${t.noR}%</div></div>
      <div style="background:var(--bg);border-radius:8px;padding:10px;text-align:center;"><div style="font-size:.62rem;color:var(--text3);">GAN Unfilt.</div><div style="font-family:'JetBrains Mono',monospace;font-size:.95rem;font-weight:700;color:var(--amber);">${t.ganU}%</div></div>
      <div style="background:var(--bg);border-radius:8px;padding:10px;text-align:center;"><div style="font-size:.62rem;color:var(--text3);">Per-Batch</div><div style="font-family:'JetBrains Mono',monospace;font-size:.95rem;font-weight:700;color:var(--accent);">${t.perB}%</div></div>
      <div style="background:var(--bg);border-radius:8px;padding:10px;text-align:center;"><div style="font-size:.62rem;color:var(--text3);">Per-Class ★</div><div style="font-family:'JetBrains Mono',monospace;font-size:.95rem;font-weight:700;color:var(--green);">${t.perC}%</div></div>
    </div>
  `;
}

// ════════════════════════════════════════════
//   SCAN HISTORY (from backend)
// ════════════════════════════════════════════
async function loadScanHistory() {
    const tbody = document.getElementById('scan-history-tbody');
    if (!tbody) return;
    try {
        const resp = await fetch('/api/scans');
        if (!resp.ok) throw new Error('Not OK');
        const data = await resp.json();
        tbody.innerHTML = data.map(s => `
      <tr>
        <td class="bold">${s.filename || 'unknown'}</td>
        <td><span class="badge ${s.verdict === 'Malware Detected' ? 'red' : s.verdict === 'File is Clean' ? 'green' : 'amber'}">${s.verdict || '—'}</span></td>
        <td>${s.risk_score ?? '—'}</td>
        <td>${s.confidence ?? '—'}%</td>
        <td style="font-family:'JetBrains Mono',monospace;font-size:.7rem;">${(s.sha256 || '').slice(0, 16)}…</td>
        <td>${s.created_at ? new Date(s.created_at).toLocaleDateString() : '—'}</td>
      </tr>
    `).join('');
    } catch {
        if (tbody) tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--text3);padding:20px;">No scan history available yet. Run a scan to see results.</td></tr>';
    }
}

// ════════════════════════════════════════════
//   CONTINUAL LEARNING
// ════════════════════════════════════════════
let clInit = false, forgettingChart = null;

function initContinual() {
    if (clInit) return;
    clInit = true;
    buildCLTaskChips();
    buildForgettingChart();
    buildCLFamilies();
}

function buildCLTaskChips() {
    const row = document.getElementById('cl-task-track');
    row.innerHTML = TASKS.map(t => `<div class="task-chip" onclick="selectCLTask(${t.t})" id="clc-${t.t}"><div class="task-chip-num">T${t.t}</div><div class="task-chip-acc">${t.perC}%</div></div>`).join('');
    selectCLTask(1);
}

function selectCLTask(n) {
    document.querySelectorAll('[id^="clc-"]').forEach(c => c.classList.remove('active'));
    document.getElementById('clc-' + n).classList.add('active');
    const t = TASKS[n - 1];
    const detail = document.getElementById('cl-task-detail');
    detail.style.display = 'block';
    detail.innerHTML = `
    <div style="font-weight:700;font-size:.9rem;color:var(--text);margin-bottom:4px;">Task ${t.t} — ${t.cls} Classes Learned</div>
    <div style="font-size:.75rem;color:var(--text3);margin-bottom:14px;">${t.n} new class${t.n > 1 ? 'es' : ''} introduced · GAN generates ${t.n * 150} synthetic replay samples</div>
    <div class="task-detail-grid">
      <div class="td-stat"><div class="td-key">Per-Class Accuracy</div><div class="td-val" style="color:var(--green)">${t.perC}%</div></div>
      <div class="td-stat"><div class="td-key">No-Replay Accuracy</div><div class="td-val" style="color:var(--red)">${t.noR}%</div></div>
      <div class="td-stat"><div class="td-key">Forgetting Gap</div><div class="td-val" style="color:var(--amber)">${(t.perC - t.noR).toFixed(1)}%</div></div>
      <div class="td-stat"><div class="td-key">Total Classes</div><div class="td-val">${t.cls}</div></div>
    </div>
    ${n > 1
            ? `<div style="margin-top:12px;font-size:.72rem;color:var(--text3);">New family added: <b style="color:var(--accent)">${FAMILIES[9 + (n - 1)]?.name || 'Unknown'}</b></div>`
            : `<div style="margin-top:12px;font-size:.72rem;color:var(--text3);">Initial 10 families: ${FAMILIES.slice(0, 10).map(f => '<b>' + f.name + '</b>').join(', ')}</div>`
        }
  `;
}

function buildForgettingChart() {
    forgettingChart = new Chart(document.getElementById('forgetting-chart').getContext('2d'), {
        type: 'line',
        data: {
            labels: TASKS.map(t => 'Task ' + t.t),
            datasets: [{
                label: 'With GAN Replay (Per-Class)',
                data: TASKS.map(t => t.perC),
                borderColor: '#10B981', backgroundColor: 'rgba(16,185,129,.1)', tension: .3, pointRadius: 4, borderWidth: 2.5
            }, {
                label: 'Without Replay',
                data: TASKS.map(t => t.noR),
                borderColor: '#EF4444', backgroundColor: 'rgba(239,68,68,.06)', tension: .3, pointRadius: 4, borderWidth: 2, borderDash: [5, 4]
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { labels: { font: { family: 'Plus Jakarta Sans', size: 11 }, color: '#5A6480' } } },
            scales: {
                x: { grid: { color: 'rgba(0,0,0,.04)' }, ticks: { color: '#9BA5BE', font: { size: 10 } } },
                y: { min: 0, max: 100, grid: { color: 'rgba(0,0,0,.04)' }, ticks: { callback: v => v + '%', color: '#9BA5BE', font: { size: 10 } } }
            }
        }
    });
}

function updateForgettingChart() {
    const on = document.getElementById('replay-toggle').checked;
    document.getElementById('replay-toggle-label').textContent = 'GAN Replay: ' + (on ? 'ON' : 'OFF');
    const desc = document.getElementById('forgetting-desc');
    if (on) {
        forgettingChart.data.datasets[0].data = TASKS.map(t => t.perC);
        desc.style.background = 'var(--green-bg)'; desc.style.borderColor = '#A7F3D0';
        desc.innerHTML = '✅ <b>GAN Replay active.</b> Accuracy is well maintained across all tasks as synthetic replay samples preserve knowledge of old classes.';
    } else {
        forgettingChart.data.datasets[0].data = TASKS.map(t => t.noR);
        desc.style.background = 'var(--red-bg)'; desc.style.borderColor = '#FECACA';
        desc.innerHTML = '❌ <b>No Replay.</b> Catastrophic forgetting is clearly visible — accuracy collapses from 78% to 14.9% as new tasks are introduced.';
    }
    forgettingChart.update();
}

function buildCLFamilies() {
    const grid = document.getElementById('cl-families-grid');
    grid.innerHTML = FAMILIES.map((f, i) => `
    <div style="display:flex;align-items:center;gap:8px;padding:8px 12px;border-radius:8px;border:1px solid var(--border);background:var(--white);">
      <span style="font-size:.88rem;">${f.icon}</span>
      <div>
        <div style="font-size:.75rem;font-weight:600;color:var(--text);">${f.name}</div>
        <div style="font-size:.62rem;color:var(--text3);">Task ${i < 10 ? 1 : i - 8}</div>
      </div>
      <span class="badge ${i < 10 ? 'blue' : 'green'}" style="margin-left:auto;font-size:.55rem;">${i < 10 ? 'T1' : 'T' + (i - 8)}</span>
    </div>
  `).join('');
}
