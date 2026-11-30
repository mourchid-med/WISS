/* WISS — interactions des pages d'authentification (login / setup) */
(function () {
    'use strict';

    // --- Bascule visibilité mot de passe ---
    document.querySelectorAll('.input-toggle[data-toggle-for]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var input = document.getElementById(btn.getAttribute('data-toggle-for'));
            if (!input) return;
            var isHidden = input.type === 'password';
            input.type = isHidden ? 'text' : 'password';
            btn.setAttribute('aria-label', isHidden ? 'Masquer le mot de passe' : 'Afficher le mot de passe');
            btn.classList.toggle('is-visible', isHidden);
        });
    });

    // --- Nettoyage auto du champ code 2FA (chiffres + tirets uniquement) ---
    var otp = document.querySelector('.otp-input');
    if (otp) {
        otp.addEventListener('input', function () {
            var v = otp.value.toUpperCase().replace(/[^0-9A-Z-]/g, '');
            otp.value = v;
        });
    }

    // --- Indicateur de robustesse du mot de passe (page setup) ---
    var pwField = document.getElementById('password');
    var strengthBar = document.getElementById('pw-strength');
    if (pwField && strengthBar) {
        var bar = strengthBar.querySelector('span');
        pwField.addEventListener('input', function () {
            var v = pwField.value;
            var score = 0;
            if (v.length >= 8) score++;
            if (v.length >= 12) score++;
            if (/[A-Z]/.test(v) && /[a-z]/.test(v)) score++;
            if (/[0-9]/.test(v)) score++;
            if (/[^A-Za-z0-9]/.test(v)) score++;

            var levels = ['weak', 'weak', 'medium', 'medium', 'strong', 'strong'];
            var widths = [8, 25, 50, 70, 90, 100];
            strengthBar.className = 'pw-strength ' + (v.length ? levels[score] : '');
            bar.style.width = (v.length ? widths[score] : 0) + '%';
        });
    }

    // --- Confirmation de correspondance des mots de passe ---
    var pw = document.getElementById('password');
    var pwConfirm = document.getElementById('confirm_password');
    var hint = document.getElementById('pw-match-hint');
    if (pw && pwConfirm && hint) {
        var checkMatch = function () {
            if (!pwConfirm.value) { hint.textContent = ''; hint.className = 'pw-match-hint'; return; }
            var match = pw.value === pwConfirm.value;
            hint.textContent = match ? 'Les mots de passe correspondent.' : 'Les mots de passe ne correspondent pas.';
            hint.className = 'pw-match-hint ' + (match ? 'ok' : 'bad');
        };
        pw.addEventListener('input', checkMatch);
        pwConfirm.addEventListener('input', checkMatch);
    }
})();

/* Copie d'un élément par id dans le presse-papier (utilisé par setup.html) */
function wissCopy(elementId) {
    var el = document.getElementById(elementId);
    if (!el) return;
    var text = el.textContent.trim();
    navigator.clipboard.writeText(text).then(function () {
        var btn = event.currentTarget;
        var original = btn.innerHTML;
        btn.classList.add('copied');
        setTimeout(function () { btn.classList.remove('copied'); }, 1200);
    });
}
