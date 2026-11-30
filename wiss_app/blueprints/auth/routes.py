from flask import Blueprint, render_template, request, redirect, url_for, session, flash
from wiss_app.services import auth_service
from wiss_app.services.audit_logger import log_security_event

auth_bp = Blueprint('auth', __name__)


@auth_bp.route('/setup', methods=['GET', 'POST'])
def setup():
    if auth_service.is_setup_completed():
        return redirect(url_for('auth.login'))

    if request.method == 'GET':
        secret = auth_service.generate_totp_secret()
        totp_uri = auth_service.generate_totp_uri(secret)
        session['pending_totp_secret'] = secret
        return render_template('setup.html', secret=secret, totp_uri=totp_uri)

    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        secret = session.get('pending_totp_secret')

        if not secret:
            flash("Session expirée pendant la configuration, veuillez réessayer.", "danger")
            return redirect(url_for('auth.setup'))

        if password != confirm_password:
            totp_uri = auth_service.generate_totp_uri(secret)
            flash("Les mots de passe ne correspondent pas.", "danger")
            return render_template('setup.html', secret=secret, totp_uri=totp_uri)

        success, msg, backup_codes = auth_service.setup_admin(password, secret)
        if not success:
            totp_uri = auth_service.generate_totp_uri(secret)
            flash(msg, "danger")
            return render_template('setup.html', secret=secret, totp_uri=totp_uri)

        session.pop('pending_totp_secret', None)
        return render_template('setup_success.html', backup_codes=backup_codes)


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('authenticated'):
        return redirect(url_for('dashboard.index'))

    step = session.get('login_step', 1)
    ip_addr = request.remote_addr or "127.0.0.1"

    if request.method == 'POST':
        action_step = request.form.get('step', '1')

        # --- ÉTAPE 1 : Verification du mot de passe ---
        if action_step == '1':
            password = request.form.get('password', '')
            valid, msg = auth_service.verify_password(password)
            if valid:
                session['login_step'] = 2
                log_security_event("AUTH_PASSWORD_SUCCESS", "Étape 1 du login validée", ip_address=ip_addr)
                return render_template('login.html', step=2)
            else:
                log_security_event("AUTH_PASSWORD_FAILED", f"Échec mot de passe: {msg}", ip_address=ip_addr, level="WARNING")
                flash(msg, "danger")
                return render_template('login.html', step=1)

        # --- ÉTAPE 2 : Verification TOTP / Code de secours ---
        elif action_step == '2':
            if session.get('login_step') != 2:
                flash("Veuillez d'abord entrer votre mot de passe.", "warning")
                return redirect(url_for('auth.login'))

            code = request.form.get('2fa_code', '')
            valid, msg = auth_service.verify_totp_or_backup(code)
            if valid:
                # Régénération d'ID de session (Protection contre la Fixation de Session)
                session.clear()
                session['authenticated'] = True
                session.permanent = True
                
                # Log d'audit de connexion réussie
                log_security_event("AUTH_LOGIN_SUCCESS", "Connexion complète réussie (2FA validé)", ip_address=ip_addr)
                
                flash("Connexion réussie.", "success")
                return redirect(url_for('dashboard.index'))
            else:
                # Log d'audit d'échec 2FA
                log_security_event("AUTH_2FA_FAILED", "Échec du code 2FA / secours", ip_address=ip_addr, level="WARNING")
                flash(msg, "danger")
                return render_template('login.html', step=2)

    return render_template('login.html', step=step)


@auth_bp.route('/logout', methods=['GET', 'POST'])
def logout():
    ip_addr = request.remote_addr or "127.0.0.1"
    log_security_event("AUTH_LOGOUT", "Utilisateur déconnecté", ip_address=ip_addr)
    session.clear()
    flash("Vous avez été déconnecté.", "info")
    return redirect(url_for('auth.login'))