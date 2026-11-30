/**
 * Heatmap rendue localement (dégradés radiaux CSS superposés), sans
 * dépendance à une bibliothèque externe chargée depuis un CDN — une
 * version précédente dépendait de heatmap.js via jsDelivr, qui bloquait
 * silencieusement tout le script si le CDN était inaccessible sur le
 * réseau de l'utilisateur.
 */

const mapWrapper = document.getElementById('mapWrapper');
const tooltip = document.getElementById('radarTooltip');
const statusMsg = document.getElementById('statusMsg');
const uncertaintySvg = document.getElementById('uncertaintyOverlay');
const heatmapContainer = document.getElementById('heatmapContainer');

let mode = 'live';       // 'live' | 'history'
let collecting = false;
let liveTimer = null;

function valueToRgb(value) {
    if (value < 35) return '91,157,255';   // info (faible intensité)
    if (value < 55) return '46,230,184';   // brand (correct)
    if (value < 75) return '240,169,62';   // warning
    return '245,69,92';                    // critical (signal très fort / proche)
}

function renderHeatBlobs(points) {
    heatmapContainer.innerHTML = '';
    points.forEach(p => {
        const size = 90 + (p.value || 50) * 1.7;
        const rgb = valueToRgb(p.value || 50);
        const blob = document.createElement('div');
        blob.style.position = 'absolute';
        blob.style.left = (p.x - size / 2) + 'px';
        blob.style.top = (p.y - size / 2) + 'px';
        blob.style.width = size + 'px';
        blob.style.height = size + 'px';
        blob.style.borderRadius = '50%';
        blob.style.background = `radial-gradient(circle, rgba(${rgb}, 0.5) 0%, rgba(${rgb}, 0.16) 45%, rgba(${rgb}, 0) 72%)`;
        blob.style.mixBlendMode = 'screen';
        blob.style.pointerEvents = 'none';
        heatmapContainer.appendChild(blob);
    });
}

function setMode(newMode) {
    mode = newMode;
    document.getElementById('mode-live').className = 'btn' + (mode === 'live' ? ' is-active' : '');
    document.getElementById('mode-history').className = 'btn' + (mode === 'history' ? ' is-active' : '');

    clearMarkers();
    heatmapContainer.innerHTML = '';

    if (liveTimer) clearInterval(liveTimer);

    if (mode === 'live') {
        fetchLive();
        liveTimer = setInterval(fetchLive, 4000);
    } else {
        fetchHistory();
    }
}

function toggleCollectMode() {
    collecting = !collecting;
    const btn = document.getElementById('mode-collect');
    mapWrapper.classList.toggle('collecting', collecting);
    document.getElementById('collect-label').innerText = collecting ? 'Cliquez sur la carte...' : 'Enregistrer un point';
    btn.className = 'btn' + (collecting ? ' is-active' : ' btn-danger-outline');
}

mapWrapper.addEventListener('click', (e) => {
    if (!collecting) return;
    if (e.target.closest('.anomaly-marker, .laa-marker, .ok-marker')) return;

    const rect = mapWrapper.getBoundingClientRect();
    const x = Math.round(((e.clientX - rect.left) / rect.width) * 800);
    const y = Math.round(((e.clientY - rect.top) / rect.height) * 600);

    statusMsg.innerText = `Scan en cours à (${x}, ${y})...`;

    fetch('/api/heatmap/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ x, y })
    })
    .then(r => r.json())
    .then(data => {
        statusMsg.innerText = data.message || 'Point enregistré.';
        if (mode === 'history') fetchHistory();
    })
    .catch(() => { statusMsg.innerText = "Erreur lors de l'enregistrement du point."; });

    toggleCollectMode();
});

function clearMarkers() {
    document.querySelectorAll('.anomaly-marker, .laa-marker, .ok-marker').forEach(el => el.remove());
    uncertaintySvg.innerHTML = '';
}

function drawUncertainty(x, y, radius, color) {
    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    circle.setAttribute('cx', x);
    circle.setAttribute('cy', y);
    circle.setAttribute('r', radius);
    circle.setAttribute('fill', color);
    circle.setAttribute('fill-opacity', '0.12');
    circle.setAttribute('stroke', color);
    circle.setAttribute('stroke-opacity', '0.4');
    circle.setAttribute('stroke-width', '1');
    uncertaintySvg.appendChild(circle);
}

function addMarker(p) {
    const marker = document.createElement('div');
    marker.className = p.is_anomaly ? 'anomaly-marker' : (p.is_laa ? 'laa-marker' : 'ok-marker');
    marker.style.left = p.x + 'px';
    marker.style.top = p.y + 'px';
    marker.addEventListener('mousemove', (e) => showTooltip(e, p));
    marker.addEventListener('mouseleave', hideTooltip);
    mapWrapper.appendChild(marker);
}

function fetchLive() {
    fetch('/api/heatmap/live-location')
        .then(r => r.json())
        .then(data => {
            document.getElementById('sim-banner').style.display = data.simulation_mode ? 'flex' : 'none';
            clearMarkers();
            const points = data.points || [];

            renderHeatBlobs(points);

            points.forEach(p => {
                drawUncertainty(p.x, p.y, p.uncertainty || 15, p.is_anomaly ? '#f5455c' : (p.is_laa ? '#f0a93e' : '#2ee6b8'));
                addMarker(p);
            });

            statusMsg.innerText = `Radar actualisé — ${points.length} point(s) d'accès localisé(s).`;
        })
        .catch(() => { statusMsg.innerText = 'Erreur de connexion au scanner en direct.'; });
}

function fetchHistory() {
    fetch('/api/heatmap/data')
        .then(r => r.json())
        .then(points => {
            clearMarkers();
            renderHeatBlobs(points || []);
            statusMsg.innerText = `Carte historique chargée — ${(points || []).length} point(s) de mesure enregistré(s).`;
        })
        .catch(() => { statusMsg.innerText = "Erreur lors du chargement de l'historique."; });
}

function showTooltip(e, p) {
    const rect = mapWrapper.getBoundingClientRect();
    tooltip.style.display = 'block';
    tooltip.style.left = (e.clientX - rect.left + 14) + 'px';
    tooltip.style.top = (e.clientY - rect.top - 10) + 'px';
    tooltip.innerHTML = `
        <strong>${p.ssid}</strong><br>
        BSSID: ${p.bssid}<br>
        Distance ≈ ${p.distance} m<br>
        ${p.is_anomaly ? '<span style="color:#f5455c;">Anomalie détectée</span>' : ''}
        ${p.is_laa ? '<span style="color:#f0a93e;">MAC localement administrée</span>' : ''}
    `;
}

function hideTooltip() { tooltip.style.display = 'none'; }

setMode('live');
