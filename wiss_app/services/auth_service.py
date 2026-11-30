import pyotp
import secrets
import datetime
from typing import Tuple, List, Optional
from werkzeug.security import generate_password_hash, check_password_hash
from wiss_app.repositories import auth_repository

LOCKOUT_THRESHOLD = 5
LOCKOUT_TIME_MINUTES = 5

def is_setup_completed() -> bool:
    return auth_repository.get_admin() is not None

def generate_totp_secret() -> str:
    return pyotp.random_base32()

def generate_totp_uri(secret: str, username: str = "admin@wiss") -> str:
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=username, issuer_name="WISS Realtime Monitor")

def generate_backup_codes() -> Tuple[List[str], List[str]]:
    plain_codes = []
    hashed_codes = []
    for _ in range(8):
        part1 = secrets.token_hex(2).upper()
        part2 = secrets.token_hex(2).upper()
        code = f"{part1}-{part2}"
        plain_codes.append(code)
        hashed_codes.append(generate_password_hash(code))
    return plain_codes, hashed_codes

def setup_admin(password: str, secret: str) -> Tuple[bool, str, List[str]]:
    if len(password) < 8:
        return False, "Le mot de passe doit contenir au moins 8 caractères.", []
    
    password_hash = generate_password_hash(password)
    auth_repository.save_admin(password_hash, secret)
    
    plain_codes, hashed_codes = generate_backup_codes()
    auth_repository.save_backup_codes(hashed_codes)
    
    return True, "Configuration réussie.", plain_codes

def check_lockout() -> Tuple[bool, int]:
    """Vérifie si le compte est actuellement verrouillé. Retourne (is_locked, remaining_seconds)."""
    admin = auth_repository.get_admin()
    if not admin or not admin.get('lockout_until'):
        return False, 0
    
    lockout_until = admin['lockout_until']
    if isinstance(lockout_until, str):
        lockout_until = datetime.datetime.fromisoformat(lockout_until)
        
    now = datetime.datetime.now(datetime.timezone.utc)
    if lockout_until.tzinfo is None:
        lockout_until = lockout_until.replace(tzinfo=datetime.timezone.utc)
        
    if now < lockout_until:
        remaining = int((lockout_until - now).total_seconds())
        return True, remaining
    else:
        auth_repository.update_lockout(0, None)
        return False, 0

def register_failed_attempt() -> Tuple[bool, str]:
    admin = auth_repository.get_admin()
    if not admin:
        return False, "Aucun compte configuré."
    
    attempts = admin.get('failed_attempts', 0) + 1
    if attempts >= LOCKOUT_THRESHOLD:
        lockout_until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=LOCKOUT_TIME_MINUTES)
        auth_repository.update_lockout(attempts, lockout_until)
        return True, f"Trop de tentatives échouées. Compte bloqué pendant {LOCKOUT_TIME_MINUTES} minutes."
    else:
        auth_repository.update_lockout(attempts, None)
        remaining_attempts = LOCKOUT_THRESHOLD - attempts
        return False, f"Identifiants incorrects. {remaining_attempts} tentative(s) restante(s)."

def reset_failed_attempts():
    auth_repository.update_lockout(0, None)

def verify_password(password: str) -> Tuple[bool, str]:
    is_locked, seconds = check_lockout()
    if is_locked:
        minutes = round(seconds / 60)
        return False, f"Compte temporairement bloqué. Réessayez dans {seconds} secondes ({minutes} min)."

    admin = auth_repository.get_admin()
    if not admin or not check_password_hash(admin['password_hash'], password):
        locked, msg = register_failed_attempt()
        return False, msg
        
    return True, "Mot de passe valide."

def verify_totp_or_backup(code: str) -> Tuple[bool, str]:
    is_locked, seconds = check_lockout()
    if is_locked:
        return False, f"Compte bloqué. Réessayez dans {seconds} secondes."

    admin = auth_repository.get_admin()
    if not admin:
        return False, "Configuration manquante."

    code_clean = code.strip().replace(" ", "")
    
    # 1. Essai TOTP
    totp = pyotp.TOTP(admin['totp_secret'])
    if totp.verify(code_clean):
        reset_failed_attempts()
        return True, "2FA validé via TOTP."

    # 2. Essai Code de secours
    backup_codes = auth_repository.get_backup_codes()
    for b_code in backup_codes:
        if check_password_hash(b_code['code_hash'], code_clean):
            auth_repository.mark_backup_code_used(b_code['id'])
            reset_failed_attempts()
            return True, "Connexion réussie via code de secours à usage unique."

    locked, msg = register_failed_attempt()
    return False, f"Code 2FA ou code de secours invalide. {msg}"