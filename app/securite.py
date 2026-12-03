"""Accès à l'interface : réseau local / Tailscale uniquement, mot de passe, session signée."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import time

from .config import Reglages

COOKIE = "sentinelle_session"
DUREE = 12 * 3600

_essais: dict[str, list[float]] = {}


def ip_autorisee(ip: str, r: Reglages) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in r.reseaux_interface)


def _signer(valeur: str, r: Reglages) -> str:
    return hmac.new(f"{r.secret}:{r.mot_de_passe}".encode(), valeur.encode(), hashlib.sha256).hexdigest()


def creer_session(r: Reglages) -> str:
    expire = str(int(time.time()) + DUREE)
    return f"{expire}.{_signer(expire, r)}"


def session_valide(jeton: str | None, r: Reglages) -> bool:
    if not jeton or not r.secret or not r.mot_de_passe or "." not in jeton:
        return False
    expire, sig = jeton.split(".", 1)
    if not expire.isdigit() or int(expire) < time.time():
        return False
    return hmac.compare_digest(_signer(expire, r), sig)


# Étape intermédiaire : mot de passe accepté, code Authenticator attendu (5 minutes au plus).
ETAPE = "sentinelle_etape"
DUREE_ETAPE = 300


def creer_etape(r: Reglages) -> str:
    expire = str(int(time.time()) + DUREE_ETAPE)
    return f"{expire}.{_signer('etape:' + expire, r)}"


def etape_valide(jeton: str | None, r: Reglages) -> bool:
    if not jeton or not r.secret or not r.mot_de_passe or "." not in jeton:
        return False
    expire, sig = jeton.split(".", 1)
    if not expire.isdigit() or int(expire) < time.time():
        return False
    return hmac.compare_digest(_signer("etape:" + expire, r), sig)


def mot_de_passe_ok(saisi: str, r: Reglages) -> bool:
    return bool(r.mot_de_passe) and hmac.compare_digest(saisi.encode(), r.mot_de_passe.encode())


def trop_d_essais(ip: str) -> bool:
    """Plus de 6 échecs dans le dernier quart d'heure pour cette IP (les réussites ne comptent pas)."""
    maintenant = time.time()
    _essais[ip] = [t for t in _essais.get(ip, []) if maintenant - t < 900]
    return len(_essais[ip]) >= 6


def noter_echec(ip: str) -> None:
    _essais.setdefault(ip, []).append(time.time())


# ---------- Jetons des agents (un par site) ----------

def nouveau_jeton() -> tuple[str, str]:
    """(jeton en clair, empreinte à stocker). Le jeton n'est affiché qu'une fois."""
    jeton = secrets.token_urlsafe(32)
    return jeton, hashlib.sha256(jeton.encode()).hexdigest()


def jeton_ok(jeton: str, empreinte: str) -> bool:
    return hmac.compare_digest(hashlib.sha256(jeton.encode()).hexdigest(), empreinte)
