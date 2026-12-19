// Continual Learning Observatory, Model Laboratory, and Experiment History controllers.

let clProgressionChart = null;
let clRetentionChart = null;

async function runCLExperiment() {
    const btn = document.getElementById('cl-run-btn');
    const st = document.getElementById('cl-run-status');
    btn.disabled = true;
    st.textContent = 'Running 6 continual-learning strategies (including TransferGAN)...';
    try {
        await SentinelAPI.request('/api/continual/run', {
            method: 'POST',
            body: JSON.stringify({
                name: document.getElementById('cl-name').value.trim() || 'CL-Transfer-GAN Benchmark',
                strategies: [
                    'noreplay',
                    'standard_replay',
                    'gan_unfiltered',
                    'gan_perbatch',
                    'gan_perclass',
                    'transfer_gan_replay',
                ],
                num_classes: parseInt(document.getElementById('cl-classes').value, 10),
                base_classes: parseInt(document.getElementById('cl-base').value, 10),
                epochs_per_task: parseInt(document.getElementById('cl-epochs').value, 10),
                replay_samples_per_class: parseInt(document.getElementById('cl-replay').value, 10),
                seed: parseInt(document.getElementById('cl-seed').value, 10),
            }),
        });
        st.textContent = 'Experiment complete.';
        await loadContinualObservatory();
    } catch (err) {
        st.textContent = 'Error: ' + err.message;
    } finally {
        btn.disabled = false;
    }
}

async function loadContinualObservatory() {
    const root = document.getElementById('cl-observatory-content');
    const { esc } = SentinelAPI;
    try {
        const data = await SentinelAPI.request('/api/continual/experiments');
        const exps = data.experiments || [];
        if (!exps.length) {
            root.innerHTML = '<div class="card"><div class="card-body"><div class="empty-state">No stored continual-learning experiments yet. Click "Run All 5 Replay Strategies" above to execute and store a genuine benchmark.</div></div></div>';
            return;
        }
        const exp = exps[0];
        const runs = exp.runs || [];
        const colors = {
            noreplay: '#ef4444',
            standard_replay: '#8b5cf6',
            gan_unfiltered: '#f59e0b',
            gan_perbatch: '#0ea5e9',
            gan_perclass: '#10b981',
            transfer_gan_replay: '#38bdf8',
        };

        root.innerHTML = `
            <div class="alert info">Showing stored experiment <b>${esc(exp.name)}</b> (dataset: <span class="mono">${esc(exp.dataset_version)}</span>, seed: <span class="mono">${exp.seed}</span>, tasks: ${exp.num_tasks}, classes: ${exp.num_classes}).</div>
            <div class="grid-2">
                <div class="card">
                    <div class="card-header"><div class="card-title">Task Progression Accuracy (%)</div></div>
                    <div class="card-body"><div style="height:260px;"><canvas id="cl-progression-chart"></canvas></div></div>
                </div>
                <div class="card">
                    <div class="card-header"><div class="card-title">Final Class-Wise Retention (Best Run)</div></div>
                    <div class="card-body"><div style="height:260px;"><canvas id="cl-retention-chart"></canvas></div></div>
                </div>
            </div>
            <div class="card">
                <div class="card-header"><div class="card-title">Replay Strategy Comparison</div></div>
                <div class="table-wrap"><table class="tbl">
                    <thead><tr><th>Strategy</th><th>Replay/Class</th><th>Avg Accuracy</th><th>Final Accuracy</th><th>Forgetting Measure</th><th>Backward Transfer</th><th>Checkpoint</th></tr></thead>
                    <tbody>${runs.map(r => `
                        <tr>
                            <td class="mono"><b>${esc(r.strategy)}</b></td>
                            <td class="mono">${r.replay_samples_per_class}</td>
                            <td class="mono">${r.average_accuracy}%</td>
                            <td class="mono"><b>${r.final_accuracy}%</b></td>
                            <td class="mono" style="color:${r.forgetting_measure > 25 ? 'var(--red)' : 'var(--green)'}">${r.forgetting_measure}%</td>
                            <td class="mono">${r.backward_transfer}%</td>
                            <td class="mono">${esc(r.checkpoint_version)}</td>
                        </tr>
                    `).join('')}</tbody>
                </table></div>
            </div>
        `;

        if (clProgressionChart) clProgressionChart.destroy();
        const progCtx = document.getElementById('cl-progression-chart').getContext('2d');
        const taskLabels = (runs[0]?.per_task_accuracy || []).map(p => 'T' + p.task);
        clProgressionChart = new Chart(progCtx, {
            type: 'line',
            data: {
                labels: taskLabels,
                datasets: runs.map(r => ({
                    label: r.strategy,
                    data: (r.per_task_accuracy || []).map(p => p.accuracy),
                    borderColor: colors[r.strategy] || '#38bdf8',
                    borderWidth: 2,
                    tension: 0.25,
                    pointRadius: 3,
                })),
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: { y: { min: 0, max: 100, ticks: { color: '#9fb0cc' } }, x: { ticks: { color: '#9fb0cc' } } },
                plugins: { legend: { labels: { color: '#9fb0cc' } } },
            },
        });

        const bestRun = [...runs].sort((a, b) => b.final_accuracy - a.final_accuracy)[0];
        const retEntries = Object.entries(bestRun?.class_retention || {});
        if (clRetentionChart) clRetentionChart.destroy();
        clRetentionChart = new Chart(document.getElementById('cl-retention-chart').getContext('2d'), {
            type: 'bar',
            data: {
                labels: retEntries.map(([k]) => k),
                datasets: [{
                    label: `${bestRun?.strategy || ''} Class Retention (%)`,
                    data: retEntries.map(([, v]) => v),
                    backgroundColor: 'rgba(14,165,233,0.75)',
                    borderRadius: 4,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: { y: { min: 0, max: 100, ticks: { color: '#9fb0cc' } }, x: { ticks: { color: '#9fb0cc', maxRotation: 45 } } },
                plugins: { legend: { labels: { color: '#9fb0cc' } } },
            },
        });
    } catch (err) {
        root.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
    }
}

async function trainModel() {
    const btn = document.getElementById('ml-train-btn');
    const st = document.getElementById('ml-train-status');
    const modelType = document.getElementById('ml-model-type')?.value || 'transfer_gan_mlp';
    const transferMode = document.getElementById('ml-transfer-mode')?.value || 'fine_tune';
    const calMethod = modelType === 'transfer_gan_mlp' ? 'temperature_scaling' : document.getElementById('ml-cal').value;
    btn.disabled = true;
    st.textContent = modelType === 'transfer_gan_mlp'
        ? 'Pretraining backbone, transferring head, training GAN memory & calibrating...'
        : 'Training & calibrating RandomForest...';
    try {
        const res = await SentinelAPI.request('/api/ml/train', {
            method: 'POST',
            body: JSON.stringify({
                model_type: modelType,
                transfer_mode: transferMode,
                version_tag: document.getElementById('ml-tag').value.trim() || null,
                n_samples: parseInt(document.getElementById('ml-samples').value, 10),
                calibration_method: calMethod,
                seed: parseInt(document.getElementById('ml-seed').value, 10),
                activate: true,
            }),
        });
        const ganTag = res.gan_memory_enabled ? ' | GAN Memory ON' : '';
        st.textContent = `Trained & activated ${res.version} (${res.model_type}${ganTag}, acc: ${(res.evaluation.accuracy * 100).toFixed(2)}%)`;
        await loadModelLaboratory();
        if (typeof refreshSystemHealth === 'function') refreshSystemHealth();
    } catch (err) {
        st.textContent = 'Error: ' + err.message;
    } finally {
        btn.disabled = false;
    }
}

async function adaptTransferModel() {
    const btn = document.getElementById('ml-adapt-btn');
    const st = document.getElementById('ml-train-status');
    btn.disabled = true;
    st.textContent = 'Adapting active TransferGAN with GAN memory replay & L2-SP...';
    try {
        const res = await SentinelAPI.request('/api/ml/transfer/adapt', {
            method: 'POST',
            body: JSON.stringify({
                transfer_mode: document.getElementById('ml-transfer-mode')?.value || 'fine_tune',
                seed: parseInt(document.getElementById('ml-seed').value, 10) + 57,
                activate: true,
            }),
        });
        st.textContent = `Adapted ${res.version} from ${res.parent_version} (new acc: ${(res.evaluation.accuracy * 100).toFixed(2)}%, prior retention: ${(res.prior_memory_retention_acc * 100).toFixed(2)}%, replay: ${res.gan_replay_samples})`;
        await loadModelLaboratory();
        if (typeof refreshSystemHealth === 'function') refreshSystemHealth();
    } catch (err) {
        st.textContent = 'Error: ' + err.message;
    } finally {
        btn.disabled = false;
    }
}

async function activateModelVersion(version) {
    await SentinelAPI.request(`/api/ml/models/${encodeURIComponent(version)}/activate`, { method: 'POST' });
    await loadModelLaboratory();
    if (typeof refreshSystemHealth === 'function') refreshSystemHealth();
}

async function loadModelLaboratory() {
    const { esc } = SentinelAPI;
    try {
        const [mData, eData] = await Promise.all([
            SentinelAPI.request('/api/ml/models'),
            SentinelAPI.request('/api/ml/evaluations'),
        ]);
        const models = mData.models || [];
        document.getElementById('ml-models-table').innerHTML = models.length ? `
            <table class="tbl">
                <thead><tr><th>Version</th><th>Type</th><th>GAN Memory</th><th>Dataset</th><th>Calibrated</th><th>Accuracy</th><th>Macro-F1</th><th>Status</th><th>Action</th></tr></thead>
                <tbody>${models.map(m => `
                    <tr>
                        <td class="mono">${esc(m.version)}</td>
                        <td>${esc(m.model_type)}</td>
                        <td>${m.metadata?.gan_memory_enabled ? `<span class="badge blue">ON (${esc(m.metadata.transfer_mode || 'gan')})</span>` : '<span class="badge gray">—</span>'}</td>
                        <td class="mono">${esc(m.dataset_version)}</td>
                        <td>${m.is_calibrated ? `<span class="badge green">${esc(m.calibration_method)}</span>` : '<span class="badge gray">No</span>'}</td>
                        <td class="mono">${m.latest_evaluation ? (m.latest_evaluation.accuracy * 100).toFixed(2) + '%' : '—'}</td>
                        <td class="mono">${m.latest_evaluation ? (m.latest_evaluation.f1_macro * 100).toFixed(2) + '%' : '—'}</td>
                        <td>${m.is_active ? '<span class="badge green">Active</span>' : '<span class="badge gray">Inactive</span>'}</td>
                        <td>${m.is_active ? '—' : `<button class="btn btn-sm" onclick="activateModelVersion('${esc(m.version)}')">Activate</button>`}</td>
                    </tr>
                `).join('')}</tbody>
            </table>
        ` : '<div class="empty-state">No trained ML model artifacts registered yet.</div>';

        const evals = eData.evaluations || [];
        document.getElementById('ml-evals-box').innerHTML = evals.length ? evals.slice(0, 5).map(ev => `
            <div style="border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;margin-bottom:10px;background:var(--bg);">
                <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
                    <div><b class="mono">${esc(ev.model_version)}</b> · <span class="badge blue">${esc(ev.run_type)}</span> · <span class="mono">${esc(ev.dataset_version)}</span></div>
                    <div class="mono" style="font-size:0.72rem;color:var(--text3)">n=${ev.sample_count}</div>
                </div>
                <div class="mono" style="font-size:0.75rem;display:flex;gap:14px;flex-wrap:wrap;margin-bottom:8px;">
                    <span>Acc: ${(ev.accuracy * 100).toFixed(2)}%</span>
                    <span>Prec: ${(ev.precision_macro * 100).toFixed(2)}%</span>
                    <span>Rec: ${(ev.recall_macro * 100).toFixed(2)}%</span>
                    <span>Macro-F1: ${(ev.f1_macro * 100).toFixed(2)}%</span>
                    <span>ROC-AUC: ${ev.roc_auc ?? '—'}</span>
                    <span>PR-AUC: ${ev.pr_auc ?? '—'}</span>
                    <span>Brier: ${ev.brier_score ?? '—'}</span>
                    <span>ECE: ${ev.ece ?? '—'}</span>
                    <span>FPR: ${ev.fpr}</span>
                    <span>FNR: ${ev.fnr}</span>
                </div>
                <div style="font-size:0.72rem;color:var(--text2);">Confusion Matrix: <span class="mono">${esc(JSON.stringify(ev.confusion_matrix))}</span></div>
            </div>
        `).join('') : '<div class="empty-state">No evaluation runs recorded yet.</div>';
    } catch (err) {
        document.getElementById('ml-models-table').innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
    }
}

async function loadExperimentHistory() {
    const box = document.getElementById('experiments-history-box');
    const { esc } = SentinelAPI;
    try {
        const data = await SentinelAPI.request('/api/continual/experiments');
        const exps = data.experiments || [];
        if (!exps.length) {
            box.innerHTML = '<div class="empty-state">No experiment runs recorded yet.</div>';
            return;
        }
        box.innerHTML = `
            <div class="table-wrap"><table class="tbl">
                <thead><tr><th>Name</th><th>Dataset</th><th>Seed</th><th>Tasks</th><th>Classes</th><th>Best Strategy</th><th>Best Final Acc</th><th>Created</th></tr></thead>
                <tbody>${exps.map(e => `
                    <tr>
                        <td><b>${esc(e.name)}</b></td>
                        <td class="mono">${esc(e.dataset_version)}</td>
                        <td class="mono">${e.seed}</td>
                        <td class="mono">${e.num_tasks}</td>
                        <td class="mono">${e.num_classes}</td>
                        <td class="mono">${esc(e.summary?.best_strategy || '—')}</td>
                        <td class="mono">${e.summary?.best_final_accuracy ?? '—'}%</td>
                        <td class="mono">${esc((e.created_at || '').slice(0, 19))}</td>
                    </tr>
                `).join('')}</tbody>
            </table></div>
        `;
    } catch (err) {
        box.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
    }
}
