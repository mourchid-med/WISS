(function () {
    const dot = document.getElementById('global-conn-dot');
    const label = document.getElementById('global-conn-label');
    if (!window.io) return;

    const socket = window.__wissSocket || (window.__wissSocket = io());

    socket.on('connect', () => {
        if (dot) dot.classList.remove('critical');
        if (label) label.textContent = 'Connexion en direct';
    });

    socket.on('disconnect', () => {
        if (dot) dot.classList.add('critical');
        if (label) label.textContent = 'Déconnecté du serveur';
    });
})();
