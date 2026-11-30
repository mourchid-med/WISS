const socket = window.__wissSocket || (window.__wissSocket = io());

function escapeHtml(str) {
    return String(str == null ? '' : str)
        .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

let captures = [];

function renderCaptures() {
    const tbody = document.getElementById('honeypot-table-body');
    const countEl = document.getElementById('honeypot-count');
    if (countEl) countEl.textContent = captures.length;
    if (!tbody) return;

    if (captures.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-state">Aucune connexion captée pour le moment...</td></tr>';
        return;
    }

    tbody.innerHTML = captures.slice(0, 300).map(c => {
        const time = (c.timestamp || '').replace('T', ' ');
        return `
            <tr class="arp-row-in">
                <td><code class="mono">${escapeHtml(time)}</code></td>
                <td><code class="mono">${escapeHtml(c.ip)}</code></td>
                <td>${escapeHtml(c.port)}</td>
                <td><span class="badge badge-warning">${escapeHtml(c.method)}</span></td>
                <td><code class="mono">${escapeHtml(c.path)}</code></td>
                <td>${escapeHtml(c.user_agent)}</td>
            </tr>
        `;
    }).join('');
}

async function loadHoneypotData() {
    try {
        const response = await fetch('/api/honeypot/latest');
        const data = await response.json();
        if (data.status !== 'success') return;

        captures = data.captures || [];
        renderCaptures();

        const portsEl = document.getElementById('honeypot-ports');
        if (portsEl) portsEl.textContent = (data.ports || []).join(', ') || '—';

        const statusEl = document.getElementById('honeypot-status');
        if (statusEl) {
            const anyRunning = Object.values(data.running || {}).some(Boolean);
            statusEl.innerHTML = anyRunning
                ? '<span class="badge badge-ok"><span class="pulse-dot"></span> Actif</span>'
                : '<span class="badge badge-warning">Inactif</span>';
        }
    } catch (error) {
        console.error('[Honeypot] Échec du chargement :', error);
    }
}

socket.on('honeypot_capture', (event) => {
    captures.unshift(event);
    if (captures.length > 1000) captures.length = 1000;
    renderCaptures();
});

document.addEventListener('DOMContentLoaded', loadHoneypotData);
