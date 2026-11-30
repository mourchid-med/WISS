"""
wiss_app/blueprints/profile/routes.py — Page de profil administrateur.

Affiche les informations du compte administrateur unique de WISS
(statut 2FA, codes de secours restants, session en cours, activité
récente) ainsi qu'un accès rapide à la déconnexion.
"""

import os
import datetime
from flask import Blueprint, render_template, session, request

from wiss_app.repositories import auth_repository

profile_bp = Blueprint('profile', __name__)

AUDIT_LOG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "logs", "security_audit.log"
)


def _read_recent_events(limit: int = 8):
    """Lit les dernières lignes du journal d'audit (le plus récent en premier)."""
    if not os.path.exists(AUDIT_LOG_PATH):
        return []
    try:
        with open(AUDIT_LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
            lines = [l.strip() for l in f.readlines() if l.strip()]
        return list(reversed(lines[-limit:]))
    except OSError:
        return []


@profile_bp.route('/profile')
def index():
    admin = auth_repository.get_admin()
    backup_codes = auth_repository.get_backup_codes()

    created_at = None
    if admin and admin.get('created_at'):
        raw = admin['created_at']
        try:
            created_at = raw if isinstance(raw, str) else raw.isoformat()
        except Exception:
            created_at = str(raw)

    context = {
        "created_at": created_at,
        "backup_codes_remaining": len(backup_codes),
        "recent_events": _read_recent_events(),
        "ip_address": request.remote_addr or "127.0.0.1",
        "user_agent": request.headers.get("User-Agent", "—"),
        "session_permanent": bool(session.get("permanent")),
    }
    return render_template('profile.html', **context)
