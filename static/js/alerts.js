const socket = window.__wissSocket || (window.__wissSocket = io());
let historyData = [];

function escapeHtml(str) {
    return String(str || '').replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function pushLiveLine(time, ssid, type, severity) {
    const feed = document.getElementById('live-feed');
    if (!feed) return;
    
    const cls = severity === 'CRITICAL' ? 'critical' : (severity === 'WARNING' ? 'warning' : 'info');
    const line = document.createElement('span');
    line.className = 'feed-line ' + cls;
    line.textContent = `[${time}] [${severity}] ${ssid} — ${type}`;
    feed.appendChild(line);
    feed.scrollTop = feed.scrollHeight;
}

// Socket IO : Réception des événements en direct
socket.on('wifi_update', (data) => {
    (data.alerts || []).forEach(a => pushLiveLine(a.time || a.timestamp, a.ssid, a.type || a.anomaly_type, a.severity));
    if (data.alerts && data.alerts.length > 0) loadHistory();
});

socket.on('new_alert', (a) => {
    pushLiveLine(a.time || a.timestamp, a.ssid, a.type || a.anomaly_type, a.severity);
    loadHistory();
});

/**
 * Normalise les timestamps (gère "HH:MM:SS" ainsi que "YYYY-MM-DD HH:MM:SS")
 * sans créer de décalage UTC
 */
function parseAlertDate(rawTime) {
    if (!rawTime) return null;
    let str = String(rawTime).trim();
    
    // Si la valeur contient uniquement l'heure HH:MM:SS, on attache la date LOCALE du jour
    if (/^\d{2}:\d{2}:\d{2}$/.test(str)) {
        const now = new Date();
        const year = now.getFullYear();
        const month = String(now.getMonth() + 1).padStart(2, '0');
        const day = String(now.getDate()).padStart(2, '0');
        str = `${year}-${month}-${day}T${str}`;
    } else {
        str = str.replace(' ', 'T');
    }

    const d = new Date(str);
    return isNaN(d.getTime()) ? null : d;
}

/**
 * Filtrage croisé : Sévérité + Période
 */
function getFilteredAlerts() {
    const severitySelect = document.getElementById('filter-severity');
    const periodSelect = document.getElementById('filter-period');

    const selectedSeverity = severitySelect ? severitySelect.value : 'all';
    const selectedPeriod = periodSelect ? periodSelect.value : 'all';

    const now = new Date();

    return historyData.filter(item => {
        // 1. Filtrage par Sévérité
        if (selectedSeverity !== 'all' && item.severity !== selectedSeverity) {
            return false;
        }

        // 2. Filtrage par Période
        if (selectedPeriod === 'all') return true;

        const itemDate = parseAlertDate(item.timestamp || item.time);
        if (!itemDate) return true;

        const diffInMinutes = (now - itemDate) / (1000 * 60);

        // Si l'alerte est dans le futur à cause d'un micro-décalage horloge, on la garde
        if (diffInMinutes < 0) return true; 

        if (selectedPeriod === '15m') return diffInMinutes <= 15;
        if (selectedPeriod === '1h') return diffInMinutes <= 60;
        if (selectedPeriod === '24h') return diffInMinutes <= (24 * 60);
        if (selectedPeriod === 'today') return itemDate.toDateString() === now.toDateString();

        return true;
    });
}

/**
 * Rendu du tableau paginé et mise à jour des compteurs contextuels
 */
function renderHistoryTable() {
    const filtered = getFilteredAlerts();

    // Mettre à jour le badge avec le total des éléments filtrés
    const historyBadge = document.getElementById('history-count-badge');
    if (historyBadge) {
        historyBadge.textContent = `${filtered.length} alerte${filtered.length > 1 ? 's' : ''}`;
    }

    // Normalisation des clés JSON pour le template HTML
    const normalizedData = filtered.map(a => ({
        time: a.time || a.timestamp || '—',
        ssid: escapeHtml(a.ssid),
        type: escapeHtml(a.anomaly_type || a.type),
        severity: a.severity || 'INFO'
    }));

    if (typeof renderPaginatedTable === 'function') {
        renderPaginatedTable(normalizedData);
    }
}

/**
 * Réinitialisation à la première page lors d'un changement de filtre
 */
function applyFilters() {
    if (typeof currentPage !== 'undefined') {
        currentPage = 1;
    }
    renderHistoryTable();
}

function applySeverityFilter() {
    applyFilters();
}

/**
 * Chargement global des alertes depuis le backend Flask
 */
function loadHistory() {
    fetch('/api/alerts')
        .then(r => r.json())
        .then(data => {
            historyData = data || [];
            
            // Mise à jour des cartes de statistiques globales
            const countTotal = document.getElementById('count-total');
            const countCritical = document.getElementById('count-critical');
            const countWarning = document.getElementById('count-warning');

            if (countTotal) countTotal.textContent = historyData.length;
            if (countCritical) countCritical.textContent = historyData.filter(a => a.severity === 'CRITICAL').length;
            if (countWarning) countWarning.textContent = historyData.filter(a => a.severity === 'WARNING').length;

            renderHistoryTable();
        })
        .catch(err => console.error("Erreur lors du chargement des alertes :", err));
}

document.addEventListener('DOMContentLoaded', () => {
    loadHistory();
});