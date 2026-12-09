"""Notifications de l'iPhone (Web Push) : l'application installée reçoit les alertes comme une vraie app.

Clés VAPID créées au premier usage dans le dossier de la base (fichier 600). Un abonnement par appareil.
Apple, Google et Mozilla relaient les messages : leur contenu est chiffré de bout en bout (RFC 8291).
"""
from __future__ import annotations

import base64
import json
import logging
import os
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from py_vapid import Vapid01
from pywebpush import WebPushException, webpush

from . import db
from .config import Reglages

log = logging.getLogger("sentinelle.push")
CONTACT = "https://sentinelle.roger-fernandez.fr"  # identifiant demandé par les services de push (pas d'adresse personnelle)

SCHEMA = """
CREATE TABLE IF NOT EXISTS push_abonnements (
  endpoint TEXT PRIMARY KEY, p256dh TEXT NOT NULL, auth TEXT NOT NULL, appareil TEXT NOT NULL DEFAULT '',
  cree_le INTEGER NOT NULL, dernier_envoi INTEGER, echecs INTEGER NOT NULL DEFAULT 0
);
"""


def initialiser() -> None:
    with db.connexion() as c:
        c.executescript(SCHEMA)


def _cle(r: Reglages) -> Vapid01:
    chemin = Path(r.base).parent / "vapid.pem"
    if not chemin.exists():
        v = Vapid01()
        v.generate_keys()
        ancien = os.umask(0o077)
        try:
            v.save_key(str(chemin))
        finally:
            os.umask(ancien)
    return Vapid01.from_file(str(chemin))


def cle_publique(r: Reglages) -> str:
    """Clé publique au format attendu par PushManager.subscribe (base64url, sans « = »)."""
    brute = _cle(r).public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return base64.urlsafe_b64encode(brute).decode().rstrip("=")


def abonner(abonnement: dict, appareil: str = "") -> None:
    cles = abonnement.get("keys") or {}
    endpoint, p256dh, auth = abonnement.get("endpoint"), cles.get("p256dh"), cles.get("auth")
    if not (isinstance(endpoint, str) and endpoint.startswith("https://") and p256dh and auth):
        raise ValueError("abonnement incomplet")
    with db.connexion() as c:
        c.execute("INSERT OR REPLACE INTO push_abonnements (endpoint, p256dh, auth, appareil, cree_le) VALUES (?,?,?,?,?)",
                  (endpoint, p256dh, auth, appareil[:80], int(time.time())))


def desabonner(endpoint: str) -> None:
    with db.connexion() as c:
        c.execute("DELETE FROM push_abonnements WHERE endpoint = ?", (endpoint,))


def abonnements() -> list[dict]:
    with db.connexion() as c:
        return [dict(l) for l in c.execute("SELECT * FROM push_abonnements ORDER BY cree_le DESC")]


def envoyer(texte: str, r: Reglages, url: str = "/alertes") -> int:
    """Envoie à tous les appareils abonnés ; renvoie le nombre d'envois réussis. Les abonnements expirés sont retirés."""
    liste = abonnements()
    if not liste or db.reglage("notif.push.actif", "1") != "1":
        return 0
    lignes = texte.strip().splitlines()
    titre = lignes[0][:80] if lignes else "Sentinelle"
    corps = " ".join(lignes[1:])[:240] if len(lignes) > 1 else ""
    donnees = json.dumps({"titre": titre, "corps": corps, "url": url})
    cle = _cle(r)
    ok = 0
    for a in liste:
        try:
            webpush({"endpoint": a["endpoint"], "keys": {"p256dh": a["p256dh"], "auth": a["auth"]}}, donnees,
                    vapid_private_key=cle, vapid_claims={"sub": CONTACT}, ttl=6 * 3600, timeout=10)
            ok += 1
            with db.connexion() as c:
                c.execute("UPDATE push_abonnements SET dernier_envoi = ?, echecs = 0 WHERE endpoint = ?", (int(time.time()), a["endpoint"]))
        except WebPushException as e:
            code = getattr(e.response, "status_code", None)
            if code in (404, 410):  # l'appareil s'est désabonné ou l'app a été supprimée
                desabonner(a["endpoint"])
            else:
                log.warning("push refusé (%s)", code)
                with db.connexion() as c:
                    c.execute("UPDATE push_abonnements SET echecs = echecs + 1 WHERE endpoint = ?", (a["endpoint"],))
        except Exception:  # noqa: BLE001
            log.exception("push")
    return ok
