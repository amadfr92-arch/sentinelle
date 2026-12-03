"""Double authentification par code à 6 chiffres (TOTP, RFC 6238), compatible Microsoft/Google Authenticator,
2FAS, Ente Auth, KeePassXC… Bibliothèque standard uniquement.

Réglages en base : 2fa.actif, 2fa.secret, 2fa.attente (secret en cours d'activation), 2fa.secours (empreintes
des codes de secours, usage unique), 2fa.dernier_pas (un code déjà utilisé ne sert pas deux fois).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from urllib.parse import quote

from . import db

PAS = 30
EMETTEUR = "Sentinelle"


def nouveau_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def code(secret: str, pas: int) -> str:
    cle = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    h = hmac.new(cle, struct.pack(">Q", pas), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def pas_valide(secret: str, saisi: str, maintenant: float | None = None) -> int | None:
    """Pas de temps correspondant au code (tolérance ±30 s), ou None."""
    saisi = "".join(c for c in saisi if c.isdigit())
    if len(saisi) != 6:
        return None
    actuel = int((maintenant or time.time()) // PAS)
    for p in (actuel, actuel - 1, actuel + 1):
        if hmac.compare_digest(code(secret, p), saisi):
            return p
    return None


def lien(secret: str, compte: str = "admin") -> str:
    """Adresse otpauth:// : le QR code la contient ; sur téléphone, la toucher ouvre l'application Authenticator."""
    return f"otpauth://totp/{quote(EMETTEUR)}:{quote(compte)}?secret={secret}&issuer={quote(EMETTEUR)}&algorithm=SHA1&digits=6&period={PAS}"


def qr_svg(texte: str) -> str:
    import segno
    return segno.make(texte, error="m").svg_inline(scale=5, dark="#0b1220", light="#ffffff", border=3)


def actif() -> bool:
    return db.reglage("2fa.actif") == "1" and bool(db.reglage("2fa.secret"))


def _empreinte(c: str) -> str:
    return hashlib.sha256(c.replace("-", "").replace(" ", "").lower().encode()).hexdigest()


def nouveaux_codes_secours(n: int = 8) -> list[str]:
    codes = [f"{secrets.randbelow(10**5):05d}-{secrets.randbelow(10**5):05d}" for _ in range(n)]  # chiffres seuls : clavier numérique
    db.ecrire_reglage("2fa.secours", json.dumps([_empreinte(c) for c in codes]))
    return codes


def codes_secours_restants() -> int:
    return len(json.loads(db.reglage("2fa.secours", "[]") or "[]"))


def verifier(saisi: str) -> bool:
    """Code de l'application (une seule utilisation par code) ou code de secours (supprimé après usage)."""
    if not actif():
        return True
    secret = db.reglage("2fa.secret")
    p = pas_valide(secret, saisi)
    if p is not None:
        if p <= int(db.reglage("2fa.dernier_pas", "0") or 0):
            return False  # code déjà utilisé
        db.ecrire_reglage("2fa.dernier_pas", str(p))
        return True
    reste = json.loads(db.reglage("2fa.secours", "[]") or "[]")
    e = _empreinte(saisi)
    if any(hmac.compare_digest(e, x) for x in reste):
        db.ecrire_reglage("2fa.secours", json.dumps([x for x in reste if x != e]))
        return True
    return False


def preparer() -> str:
    s = nouveau_secret()
    db.ecrire_reglage("2fa.attente", s)
    return s


def activer(saisi: str) -> list[str] | None:
    """Active si le code correspond au secret en attente ; renvoie les codes de secours (affichés une fois)."""
    s = db.reglage("2fa.attente")
    p = pas_valide(s, saisi) if s else None
    if p is None:
        return None
    db.ecrire_reglage("2fa.secret", s)
    db.ecrire_reglage("2fa.dernier_pas", str(p))
    db.ecrire_reglage("2fa.attente", "")
    db.ecrire_reglage("2fa.actif", "1")
    return nouveaux_codes_secours()


def desactiver() -> None:
    for cle in ("2fa.actif", "2fa.secret", "2fa.attente", "2fa.secours", "2fa.dernier_pas"):
        db.ecrire_reglage(cle, "")
