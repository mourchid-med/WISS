/**
 * Widget résumé de la surveillance ARP, affiché sur la page Alertes.
 * Le détail complet des appareils (nom, fabricant, table) vit sur la page
 * dédiée /devices (static/js/devices.js) — pas de duplication ici.
 */

function loadArpSummary() {
    fetch('/api/arp-table')
        .then(r => r.json())
        .then(data => {
            document.getElementById('arp-gw-ip').innerText = data.gateway_ip || 'Non détectée';
            document.getElementById('arp-gw-mac').innerText = (data.trusted_gateway_mac || 'Apprentissage en cours...');
            animateNumber(document.getElementById('arp-hosts-count'), Object.keys(data.table || {}).length);

            const activeBadge = document.getElementById('arp-status-badge');
            const inactiveBadge = document.getElementById('arp-status-badge-inactive');
            if (data.monitor_active) {
                activeBadge.style.display = 'inline-flex';
                inactiveBadge.style.display = 'none';
            } else {
                activeBadge.style.display = 'none';
                inactiveBadge.style.display = 'inline-flex';
                inactiveBadge.innerText = 'Inactive (Scapy indisponible ou droits insuffisants)';
            }
        })
        .catch(() => {});
}

loadArpSummary();
setInterval(loadArpSummary, 5000);
