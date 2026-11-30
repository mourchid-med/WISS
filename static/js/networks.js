const socket = window.__wissSocket || (window.__wissSocket = io());
let currentNetworks = [];

function escapeHtml(str) {
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function renderTable() {
    const search = document.getElementById('search-input').value.toLowerCase();
    const status = document.getElementById('filter-status').value;
    const tbody = document.getElementById('network-table-body');

    const filtered = currentNetworks.filter(net => {
        const hasAnomaly = net.anomalies && net.anomalies.length > 0;
        if (status === 'anomaly' && !hasAnomaly) return false;
        if (status === 'ok' && hasAnomaly) return false;
        if (search && !(net.ssid.toLowerCase().includes(search) || net.bssid.toLowerCase().includes(search))) return false;
        return true;
    });

    tbody.innerHTML = '';

    if (filtered.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Aucun réseau ne correspond à ces critères.</td></tr>`;
        return;
    }

    filtered.forEach(net => {
        const hasAnomaly = net.anomalies && net.anomalies.length > 0;
        const isCritical = net.anomalies && net.anomalies.some(a => a.startsWith('EVIL_TWIN'));
        const isSim = net.anomalies && net.anomalies.some(a => a.includes('SIMULATED_DEMO'));

        const tr = document.createElement('tr');
        if (hasAnomaly) tr.className = isCritical ? 'row-critical' : 'row-warning';

        const statusHtml = hasAnomaly
            ? net.anomalies.map(a => `<span class="badge ${isCritical ? 'badge-critical' : 'badge-warning'}" style="margin-right:4px;">${a}</span>`).join('')
            : '<span class="badge badge-ok">Conforme</span>';

        tr.innerHTML = `
            <td><strong>${escapeHtml(net.ssid)}</strong>${isSim ? '<span class="badge badge-sim" style="margin-left:6px;">Simulation</span>' : ''}</td>
            <td class="mono">${net.bssid}</td>
            <td>${net.signal_percent}% <span style="color:var(--text-dim);">(${net.signal_dbm} dBm)</span></td>
            <td>${net.akm} / ${net.cipher}</td>
            <td class="mono"><strong>${net.score}</strong></td>
            <td>${statusHtml}</td>
        `;
        tbody.appendChild(tr);
    });
}

function applyFilters() {
    renderTable();
}

function ingest(data) {
    document.getElementById('sim-banner').style.display = data.simulation_mode ? 'flex' : 'none';
    currentNetworks = data.networks || [];
    document.getElementById('net-total-count').innerText = currentNetworks.length;
    renderTable();
}

socket.on('wifi_update', ingest);

fetch('/api/networks/latest').then(r => r.json()).then(ingest).catch(() => {});
