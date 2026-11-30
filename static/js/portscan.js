const RING_CIRCUMFERENCE = 439.8;
let pollTimer = null;

function escapeHtml(str) {
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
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

function severityBadge(sev) {
    if (sev === 'CRITICAL') return '<span class="badge badge-critical">Critique</span>';
    if (sev === 'WARNING') return '<span class="badge badge-warning">Attention</span>';
    return '<span class="badge badge-info">Info</span>';
}

function renderFindings(findings) {
    const tbody = document.getElementById('findings-table-body');
    if (!findings || findings.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Aucun port ouvert détecté — bonne posture, ou audit pas encore exécuté.</td></tr>';
        return;
    }
    tbody.innerHTML = '';
    findings.forEach(f => {
        const tr = document.createElement('tr');
        if (f.severity === 'CRITICAL') tr.className = 'row-critical';
        else if (f.severity === 'WARNING') tr.className = 'row-warning';
        const productLabel = f.product ? `${escapeHtml(f.product)} ${escapeHtml(f.version || '')}`.trim() : '<span style="color:var(--text-faint);">Non identifié</span>';
        tr.innerHTML = `
            <td class="mono"><strong>${f.port}</strong>/${escapeHtml(f.protocol)}</td>
            <td>${escapeHtml(f.service)}</td>
            <td>${productLabel}</td>
            <td>${severityBadge(f.severity)}</td>
            <td style="color: var(--text-dim); font-size: 0.82rem;">${escapeHtml(f.reason)}</td>
        `;
        tbody.appendChild(tr);
    });
}

/**
 * NOUVEAU : Rendu dynamique des recommandations globales de durcissement
 */
function renderRecommendations(recommendations) {
    const container = document.getElementById('recommendations-container');
    const list = document.getElementById('recommendations-list');

    // Si le conteneur n'existe pas dans le HTML ou qu'il n'y a pas de recommandations
    if (!container || !list) return;

    if (!recommendations || recommendations.length === 0) {
        container.style.display = 'none';
        return;
    }

    list.innerHTML = recommendations.map(rec => `
        <div style="background: rgba(255, 255, 255, 0.03); border-left: 4px solid #00f2fe; padding: 12px 16px; border-radius: 6px; margin-bottom: 10px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <strong style="color: #fff; font-size: 0.95rem;">${escapeHtml(rec.title)}</strong>
                <span class="badge badge-info" style="font-size: 0.75rem;">${escapeHtml(rec.category)}</span>
            </div>
            <p style="margin: 0; color: var(--text-dim, #a0aec0); font-size: 0.85rem; line-height: 1.4;">${escapeHtml(rec.description)}</p>
        </div>
    `).join('');

    container.style.display = 'block';
}

function applySnapshot(data) {
    document.getElementById('nmap-unavailable-banner').style.display = data.available ? 'none' : 'flex';
    document.getElementById('scan-progress').style.display = data.in_progress ? 'flex' : 'none';

    const btn = document.getElementById('scan-btn');
    btn.disabled = data.in_progress;

    if (data.timestamp) {
        const date = new Date(data.timestamp * 1000);
        document.getElementById('scan-timestamp').innerText = date.toLocaleString('fr-FR');
    }

    if (data.target) {
        document.getElementById('scan-target').innerText = data.target;
    }

    if (data.result) {
        setScoreRing(data.result.posture_score);
        animateNumber(document.getElementById('ports-count'), data.result.open_ports_count);
        animateNumber(document.getElementById('critical-count'), data.result.critical_count);
        document.getElementById('hero-status').innerHTML =
            `<span class="pulse-dot"></span> ${data.result.critical_count > 0 ? data.result.critical_count + ' constat(s) critique(s)' : 'Aucun constat critique'}`;
        renderFindings(data.result.findings);
        
        // Appel du rendu des recommandations reçues depuis l'API Python
        renderRecommendations(data.result.global_recommendations);
    }
}

function loadStatus() {
    fetch('/api/portscan/latest')
        .then(r => r.json())
        .then(data => {
            applySnapshot(data);
            if (data.in_progress && !pollTimer) {
                pollTimer = setInterval(() => {
                    fetch('/api/portscan/latest').then(r => r.json()).then(d => {
                        applySnapshot(d);
                        if (!d.in_progress) {
                            clearInterval(pollTimer);
                            pollTimer = null;
                        }
                    });
                }, 3000);
            }
        })
        .catch(() => {});
}

function runScan() {
    const btn = document.getElementById('scan-btn');
    btn.disabled = true;
    fetch('/api/portscan/run', { method: 'POST' })
        .then(r => r.json())
        .then(() => loadStatus())
        .catch(() => { btn.disabled = false; });
}

loadStatus();