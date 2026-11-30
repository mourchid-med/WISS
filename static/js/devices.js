let currentDevices = [];
let gatewayIp = null;
let trustedMac = null;
let flapWindowSeconds = 60;
let flapThreshold = 2;

function escapeHtml(str) {
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function isLocallyAdministered(mac) {
    // Même règle que core/analysis/mac_analyzer.py (bit U/L du 1er octet).
    // Les smartphones (iOS 14+/Android 10+) utilisent par défaut une MAC
    // aléatoire par réseau pour la confidentialité — ce bit permet de le
    // détecter et de l'expliquer, plutôt que d'afficher un vague "inconnu".
    if (!mac || !mac.includes(':')) return false;
    const firstByte = parseInt(mac.split(':')[0], 16);
    return (firstByte & 0x02) !== 0;
}

function vendorLabel(mac, vendor, pending) {
    if (vendor) return escapeHtml(vendor);
    if (pending) return '<span style="color: var(--text-faint);">Résolution en cours...</span>';
    if (isLocallyAdministered(mac)) {
        return '<span style="color: var(--text-faint); font-style: italic;">MAC aléatoire (confidentialité)</span>';
    }
    return '<span style="color: var(--text-faint);">Fabricant inconnu</span>';
}

function deviceStatus(ip, info) {
    const mac = (info.mac || '').toUpperCase();
    const isGateway = ip === gatewayIp;
    const isSpoofed = isGateway && trustedMac && mac !== trustedMac;

    const nowSeconds = Date.now() / 1000;
    const recentChanges = (info.history || []).filter(h => nowSeconds - (h.timestamp || 0) <= flapWindowSeconds);
    const hasFlapped = !isGateway && recentChanges.length >= flapThreshold;

    if (isSpoofed) return { key: 'anomaly', badge: '<span class="badge badge-critical">Usurpation passerelle</span>', row: 'row-critical' };
    if (hasFlapped) return { key: 'anomaly', badge: '<span class="badge badge-warning">Changement de MAC récent</span>', row: 'row-warning' };
    if (isGateway) return { key: 'ok', badge: '<span class="badge badge-info">Passerelle</span>', row: '' };
    return { key: 'ok', badge: '<span class="badge badge-ok">Conforme</span>', row: '' };
}

function renderTable() {
    const search = document.getElementById('search-input').value.toLowerCase();
    const filter = document.getElementById('filter-status').value;
    const tbody = document.getElementById('devices-table-body');

    const rows = currentDevices.filter(([ip, info]) => {
        const status = deviceStatus(ip, info);
        if (filter !== 'all' && status.key !== filter) return false;
        if (search) {
            const haystack = `${ip} ${info.hostname || ''} ${info.vendor || ''} ${info.mac || ''}`.toLowerCase();
            if (!haystack.includes(search)) return false;
        }
        return true;
    });

    tbody.innerHTML = '';
    if (rows.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-state">Aucun appareil ne correspond à ces critères.</td></tr>';
        return;
    }

    rows.forEach(([ip, info]) => {
        const status = deviceStatus(ip, info);
        const isGateway = ip === gatewayIp;
        const pending = !!info.enrichment_pending;
        let displayName = info.hostname;
        if (!displayName) {
            displayName = isGateway ? 'Passerelle réseau' : (pending ? 'Résolution en cours...' : 'Appareil sans nom résolu');
        }

        const tr = document.createElement('tr');
        if (status.row) tr.className = status.row;
        tr.innerHTML = `
            <td><strong>${escapeHtml(displayName)}</strong></td>
            <td>${vendorLabel(info.mac, info.vendor, pending)}</td>
            <td class="mono">${escapeHtml(ip)}</td>
            <td class="mono">${escapeHtml((info.mac || '').toUpperCase())}</td>
            <td>${info.count ?? 1}</td>
            <td>${status.badge}</td>
        `;
        tbody.appendChild(tr);
    });
}

function applyFilters() { renderTable(); }

function loadDevices() {
    fetch('/api/arp-table')
        .then(r => r.json())
        .then(data => {
            gatewayIp = data.gateway_ip;
            trustedMac = (data.trusted_gateway_mac || '').toUpperCase();
            flapWindowSeconds = data.flap_window_seconds || 60;
            flapThreshold = data.flap_threshold || 2;
            currentDevices = Object.entries(data.table || {});

            document.getElementById('arp-inactive-banner').style.display = data.monitor_active ? 'none' : 'flex';
            document.getElementById('arp-gw-ip').innerText = gatewayIp || 'Non détectée';
            document.getElementById('arp-gw-mac').innerText = trustedMac || 'Apprentissage en cours...';
            animateNumber(document.getElementById('arp-hosts-count'), currentDevices.length);
            animateNumber(document.getElementById('arp-frames-count'), data.frames_seen || 0);

            renderTable();
        })
        .catch(() => {});
}

function triggerSweep() {
    const btn = document.getElementById('sweep-btn');
    const originalHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = 'Sonde en cours...';

    fetch('/api/arp-sweep', { method: 'POST' })
        .then(r => r.json())
        .then(data => {
            if (data.status === 'ok') {
                setTimeout(loadDevices, 3000);
                setTimeout(loadDevices, 6000);
            }
            setTimeout(() => { btn.disabled = false; btn.innerHTML = originalHtml; }, 6000);
        })
        .catch(() => {
            btn.disabled = false;
            btn.innerHTML = originalHtml;
        });
}

loadDevices();
setInterval(loadDevices, 5000);
