/**
 * Anime la valeur numérique d'un élément de target actuel vers `target`.
 * Utilisé pour les stat-cards / scores, afin que la plateforme donne une
 * sensation "vivante" plutôt que des chiffres qui sautent instantanément.
 */
function animateNumber(el, target, duration = 500, suffix = '') {
    if (!el) return;
    const start = parseFloat(el.dataset.rawValue || el.innerText) || 0;
    const end = parseFloat(target);
    if (isNaN(end)) { el.innerText = target; return; }
    if (start === end) { el.innerText = end + suffix; el.dataset.rawValue = end; return; }

    const startTime = performance.now();
    el.dataset.rawValue = end;

    function tick(now) {
        const progress = Math.min(1, (now - startTime) / duration);
        const eased = 1 - Math.pow(1 - progress, 3); // ease-out-cubic
        const value = Math.round(start + (end - start) * eased);
        el.innerText = value + suffix;
        if (progress < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
}
