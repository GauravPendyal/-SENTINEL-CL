// ════════════════════════════════════════════
//   CHARTS — REPLAY LAB
// ════════════════════════════════════════════
let replayInit = false, ganChart = null;

function initReplay() {
    if (replayInit) return;
    replayInit = true;
    buildGANChart();
}

function buildGANChart() {
    ganChart = new Chart(document.getElementById('gan-chart').getContext('2d'), {
        type: 'bar',
        data: {
            labels: ['No Replay\n(0)', 'Min Replay\n(25)', 'Moderate\n(50)', 'Standard\n(100)', 'High\n(150)', 'Max\n(200)'],
            datasets: [
                { label: 'Per-Class Logits', data: [14.9, 20.2, 24.8, 30.9, 32.1, 32.8], backgroundColor: 'rgba(16,185,129,.7)', borderColor: '#10B981', borderWidth: 1.5, borderRadius: 6 },
                { label: 'Per-Batch Logits', data: [14.9, 18.5, 22.3, 27.9, 29.2, 30.1], backgroundColor: 'rgba(14,165,233,.7)', borderColor: '#0EA5E9', borderWidth: 1.5, borderRadius: 6 },
                { label: 'GAN Unfiltered', data: [14.9, 17.2, 20.8, 24.9, 26.5, 27.2], backgroundColor: 'rgba(245,158,11,.7)', borderColor: '#F59E0B', borderWidth: 1.5, borderRadius: 6 },
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { labels: { font: { family: 'Plus Jakarta Sans', size: 11 }, color: '#5A6480' } } },
            scales: {
                x: { grid: { display: false }, ticks: { font: { size: 10 }, color: '#9BA5BE' } },
                y: { grid: { color: 'rgba(0,0,0,.04)' }, ticks: { callback: v => v + '%', font: { size: 10 }, color: '#9BA5BE' }, min: 0, max: 40 }
            }
        }
    });
}

function updateGANChart(val) {
    document.getElementById('slider-val').textContent = val;
    const idx = Math.floor(val / 200 * 5);
    const allData = [[14.9, 14.9, 14.9], [20.2, 18.5, 17.2], [24.8, 22.3, 20.8], [30.9, 27.9, 24.9], [32.1, 29.2, 26.5], [32.8, 30.1, 27.2]];
    const point = allData[Math.min(idx, 5)];
    const descs = {
        0: 'At <b>0 samples</b>: No replay — catastrophic forgetting occurs. Accuracy collapses to 14.9% by Task 11.',
        1: `At <b>${val} samples</b>: Minimal replay. Some knowledge preserved but still significant forgetting.`,
        2: `At <b>${val} samples</b>: Moderate replay shows clear improvement. Per-Class Logits reaches ~25%.`,
        3: `At <b>${val} samples</b>: Standard replay. Per-Class Mean Logits achieves <b>30.9%</b> — best accuracy.`,
        4: `At <b>${val} samples</b>: High replay. Marginal gains over standard. Computational cost increases.`,
        5: `At <b>${val} samples</b>: Maximum replay. Near-plateau performance. Diminishing returns evident.`,
    };
    document.getElementById('gan-desc').innerHTML = descs[Math.min(idx, 5)];
}

// ════════════════════════════════════════════
//   MALWARE EXPLORER
// ════════════════════════════════════════════
let explorerInit = false;

function initExplorer() {
    if (explorerInit) return;
    explorerInit = true;

    // Try to load from backend API first
    fetch('/api/families')
        .then(r => r.ok ? r.json() : null)
        .then(data => {
            const families = (data && data.families) ? data.families : FAMILIES;
            renderExplorerUI(families);
        })
        .catch(() => renderExplorerUI(FAMILIES));
}

function renderExplorerUI(families) {
    const cats = [...new Set(families.map(f => f.cat))];
    const filter = document.getElementById('explorer-filter');
    filter.innerHTML = '<button class="filter-btn active" onclick="filterExplorer(this,null)">All</button>' +
        cats.map(c => `<button class="filter-btn" onclick="filterExplorer(this,'${c}')">${c}</button>`).join('');
    renderExplorer(null, families);
}

function filterExplorer(btn, cat) {
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    renderExplorer(cat);
}

function renderExplorer(cat, override) {
    const source = override || FAMILIES;
    const filtered = cat ? source.filter(f => f.cat === cat) : source;
    document.getElementById('explorer-grid').innerHTML = filtered.map(f => `
    <div class="family-card">
      <div class="family-icon" style="background:${f.color}18;">${f.icon}</div>
      <div class="family-name">${f.name}</div>
      <div class="family-type"><span class="badge" style="background:${f.color}15;color:${f.color};border-color:${f.color}30;">${f.cat}</span></div>
      <div class="family-desc">${f.desc}</div>
      <div style="margin-top:8px;font-size:.7rem;color:var(--text3);"><b>Behavior:</b> ${f.behavior}</div>
      <div class="family-example">📌 ${f.example}</div>
    </div>
  `).join('');
}

// ════════════════════════════════════════════
//   THREAT INTEL
// ════════════════════════════════════════════
let intelInit = false;

function initIntel() {
    if (intelInit) return;
    intelInit = true;

    const types = [
        { name: 'Trojan', count: 312, color: '#F59E0B' },
        { name: 'Ransomware', count: 224, color: '#EF4444' },
        { name: 'Spyware', count: 158, color: '#0EA5E9' },
        { name: 'Adware', count: 132, color: '#10B981' },
        { name: 'Worm', count: 98, color: '#8B5CF6' },
        { name: 'Rootkit', count: 74, color: '#6366F1' },
        { name: 'Botnet', count: 61, color: '#F97316' },
    ];

    document.getElementById('intel-types').innerHTML = types.map(t => `
    <div class="intel-stat-row">
      <div class="intel-name">${t.name}</div>
      <div class="intel-bar"><div class="intel-fill" style="width:${t.count / 312 * 100}%;background:${t.color}"></div></div>
      <div class="intel-count">${t.count}</div>
    </div>
  `).join('');

    const exts = [
        { name: '.exe', count: 445 }, { name: '.dll', count: 198 }, { name: '.bat', count: 143 },
        { name: '.js', count: 112 }, { name: '.pdf', count: 89 }, { name: '.zip', count: 64 }
    ];
    document.getElementById('intel-exts').innerHTML = exts.map(e => `
    <div class="intel-stat-row">
      <div class="intel-name" style="font-family:'JetBrains Mono',monospace">${e.name}</div>
      <div class="intel-bar"><div class="intel-fill" style="width:${e.count / 445 * 100}%;background:var(--red)"></div></div>
      <div class="intel-count">${e.count}</div>
    </div>
  `).join('');

    new Chart(document.getElementById('intel-chart').getContext('2d'), {
        type: 'line',
        data: {
            labels: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
            datasets: [
                { label: 'Malware Detections', data: [45, 62, 38, 74, 52, 28, 41], borderColor: '#EF4444', backgroundColor: 'rgba(239,68,68,.08)', tension: .4, fill: true, borderWidth: 2, pointRadius: 4 },
                { label: 'Suspicious Files', data: [88, 104, 95, 120, 98, 71, 85], borderColor: '#F59E0B', backgroundColor: 'rgba(245,158,11,.06)', tension: .4, fill: true, borderWidth: 2, pointRadius: 4 },
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { labels: { font: { family: 'Plus Jakarta Sans', size: 11 }, color: '#5A6480' } } },
            scales: {
                x: { grid: { color: 'rgba(0,0,0,.03)' }, ticks: { color: '#9BA5BE', font: { size: 10 } } },
                y: { grid: { color: 'rgba(0,0,0,.03)' }, ticks: { color: '#9BA5BE', font: { size: 10 } } }
            }
        }
    });
}

// ════════════════════════════════════════════
//   RADAR CHART (Scanner Result)
// ════════════════════════════════════════════
function initRadarChart(en, ap, im, sc, sz, st, cls) {
    if (typeof radarChart !== 'undefined' && radarChart) {
        radarChart.destroy();
    }
    const malwareAvg = [6.8, 200, 50, 7, 220, 85];
    const cleanAvg = [3.5, 40, 12, 3, 35, 250];
    radarChart = new Chart(document.getElementById('radar-chart').getContext('2d'), {
        type: 'radar',
        data: {
            labels: ['Entropy', 'API Calls', 'Imports', 'Sections', 'File Size (norm)', 'Strings'],
            datasets: [
                {
                    label: 'This File',
                    data: [en / 8 * 100, ap / 400 * 100, im / 100 * 100, sc / 15 * 100, Math.min(sz / 5000000, 1) * 100, st / 500 * 100],
                    borderColor: '#0EA5E9', backgroundColor: 'rgba(14,165,233,.1)', borderWidth: 2, pointBackgroundColor: '#0EA5E9', pointRadius: 4
                },
                {
                    label: 'Malware Average',
                    data: malwareAvg.map((v, i) => [v / 8 * 100, v / 400 * 100, v / 100 * 100, v / 15 * 100, v / 100, v / 500 * 100][i]),
                    borderColor: '#EF4444', backgroundColor: 'rgba(239,68,68,.06)', borderWidth: 1.5, pointBackgroundColor: '#EF4444', pointRadius: 3, borderDash: [4, 3]
                },
                {
                    label: 'Clean Average',
                    data: cleanAvg.map((v, i) => [v / 8 * 100, v / 400 * 100, v / 100 * 100, v / 15 * 100, v / 100, v / 500 * 100][i]),
                    borderColor: '#10B981', backgroundColor: 'rgba(16,185,129,.04)', borderWidth: 1.5, pointBackgroundColor: '#10B981', pointRadius: 3, borderDash: [4, 3]
                },
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { labels: { font: { family: 'Plus Jakarta Sans', size: 11 }, color: '#5A6480', padding: 12 } } },
            scales: { r: { grid: { color: 'rgba(0,0,0,.06)' }, ticks: { display: false }, pointLabels: { font: { family: 'Plus Jakarta Sans', size: 10 }, color: '#5A6480' } } }
        }
    });
}
