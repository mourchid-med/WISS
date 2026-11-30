const socket = window.__wissSocket || (window.__wissSocket = io());
const RING_CIRCUMFERENCE = 439.8;

const ctx = document.getElementById('trendChart').getContext('2d');
const trendChart = new Chart(ctx, {
    type: 'line',
    data: {
        labels: [],
        datasets: [{
            label: 'Score Moyen',
            data: [],
            borderColor: '#2ee6b8',
            backgroundColor: 'rgba(46, 230, 184, 0.08)',
            fill: true,
            tension: 0.35,
            pointRadius: 0,
            borderWidth: 2,
        }]
    },
    options: {
        responsive: true,
        scales: {
            y: { min: 0, max: 100, grid: { color: '#1a1e26' }, ticks: { color: '#5b6577' } },
            x: { grid: { color: '#1a1e26' }, ticks: { color: '#5b6577' } }
        },
        plugins: { legend: { display: false } }
    }
});

function escapeHtml(str) {
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function logEvent(msg, severity) {
    const feed = document.getElementById('log-feed');
    const time = new Date().toLocaleTimeString();
    const cls = severity === 'CRITICAL' ? 'critical' : (severity === 'WARNING' ? 'warning' : (severity ? 'info' : 'system'));
    const line = document.createElement('span');
    line.className = 'feed-line ' + cls;
    line.textContent = `[${time}] ${msg}`;
    feed.appendChild(line);
    feed.scrollTop = feed.scrollHeight;
}

function setScoreRing(score) {
    const ring = document.getElementById('score-ring');
    const offset = RING_CIRCUMFERENCE * (1 - score / 100);
    ring.style.strokeDashoffset = offset;
    const color = score < 50 ? '#f5455c' : (score < 75 ? '#f0a93e' : '#2ee6b8');
    ring.style.stroke = color;
    document.getElementById('score-val').style.color = color;
    animateNumber(document.getElementById('score-val'), score);
}

function renderNetworkRow(net) {
    const hasAnomaly = net.anomalies && net.anomalies.length > 0;
    const isCritical = net.anomalies && net.anomalies.some(a => a.startsWith('EVIL_TWIN'));
    const isSim = net.anomalies && net.anomalies.some(a => a.includes('SIMULATED_DEMO'));

    const tr = document.createElement('tr');
    if (hasAnomaly) tr.className = isCritical ? 'row-critical' : 'row-warning';

    let statusHtml = '<span class="badge badge-ok">Conforme</span>';
    if (hasAnomaly) {
        statusHtml = `<span class="badge ${isCritical ? 'badge-critical' : 'badge-warning'}">${net.anomalies[0]}</span>`;
    }

    tr.innerHTML = `
        <td><strong>${escapeHtml(net.ssid)}</strong>${isSim ? '<span class="badge badge-sim" style="margin-left:6px;">Simulation</span>' : ''}</td>
        <td>${net.signal_percent}%</td>
        <td class="mono">${net.score}</td>
        <td>${statusHtml}</td>
    `;
    return tr;
}

socket.on('connect', () => logEvent("Connecté au flux d'analyse en direct."));

socket.on('wifi_update', (data) => {
    document.getElementById('sim-banner').style.display = data.simulation_mode ? 'flex' : 'none';

    setScoreRing(data.global_score);
    document.getElementById('score-val').innerText = data.global_score;
    document.getElementById('hero-status').innerHTML =
        `<span class="pulse-dot"></span> ${data.anomalies_count > 0 ? data.anomalies_count + ' anomalie(s) active(s)' : 'Aucune anomalie active'}`;

    animateNumber(document.getElementById('stat-networks'), data.networks_count);
    animateNumber(document.getElementById('stat-anomalies'), data.anomalies_count);
    document.getElementById('scan-time').innerText = data.timestamp;
    document.getElementById('net-count').innerText = data.networks_count;

    const alertBox = document.getElementById('alert-box');
    alertBox.style.display = data.anomalies_count > 0 ? 'flex' : 'none';

    if (data.alerts && data.alerts.length > 0) {
        data.alerts.forEach(a => {
            const isSim = a.type.includes('SIMULATED_DEMO');
            logEvent(`[${a.severity}] ${a.ssid} — ${a.type}${isSim ? ' [Simulation]' : ''}`, a.severity);
        });
    }

    if (data.trends && data.trends.labels.length > 0) {
        trendChart.data.labels = data.trends.labels;
        trendChart.data.datasets[0].data = data.trends.scores;
        const bad = data.anomalies_count > 0;
        trendChart.data.datasets[0].borderColor = bad ? '#f5455c' : '#2ee6b8';
        trendChart.data.datasets[0].backgroundColor = bad ? 'rgba(245,69,92,0.08)' : 'rgba(46,230,184,0.08)';
        trendChart.update();
    }

    const tbody = document.getElementById('network-table-body');
    tbody.innerHTML = '';
    data.networks.slice(0, 8).forEach(net => tbody.appendChild(renderNetworkRow(net)));
    if (data.networks.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4" class="empty-state">Aucun réseau détecté sur ce cycle.</td></tr>';
    }
});

function simulateEvilTwin() {
    const btn = document.getElementById('btn-simulate');
    btn.disabled = true;
    const originalHtml = btn.innerHTML;
    btn.innerHTML = 'Injection en cours...';
    fetch('/api/simulate/evil_twin', { method: 'POST' })
        .then(r => r.json())
        .then(data => {
            logEvent(`[SYSTEM] ${data.message}`);
            setTimeout(() => { btn.disabled = false; btn.innerHTML = originalHtml; }, 6000);
        })
        .catch(() => { btn.disabled = false; btn.innerHTML = originalHtml; });
}

fetch('/api/networks/latest').then(r => r.json()).then(data => {
    document.getElementById('sim-banner').style.display = data.simulation_mode ? 'flex' : 'none';
    if (data.networks_count > 0) {
        setScoreRing(data.global_score);
        document.getElementById('score-val').innerText = data.global_score;
        document.getElementById('stat-networks').innerText = data.networks_count;
        document.getElementById('net-count').innerText = data.networks_count;
        const tbody = document.getElementById('network-table-body');
        tbody.innerHTML = '';
        data.networks.slice(0, 8).forEach(net => tbody.appendChild(renderNetworkRow(net)));
    }
}).catch(() => {});
