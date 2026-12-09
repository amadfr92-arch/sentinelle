"""Surveillance de disponibilité : chaque minute, chaque site est appelé et chronométré.

- en ligne = réponse HTTP 2xx ou 3xx en moins de 15 s ;
- une panne commence après 2 contrôles ratés d'affilée (un raté isolé n'est qu'un « hoquet ») ;
- certificat HTTPS lu toutes les 6 heures pour les adresses en https.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import time
from urllib.parse import urlparse

import httpx

from . import db

log = logging.getLogger("sentinelle.disponibilite")
ENTETES = {"User-Agent": "Sentinelle/1.0 (surveillance de disponibilite)"}


async def controler_un(client: httpx.AsyncClient, url: str) -> tuple[int, int | None, int | None, str | None]:
    debut = time.perf_counter()
    try:
        r = await client.get(url)
        ms = int((time.perf_counter() - debut) * 1000)
        ok = 200 <= r.status_code < 400
        return (1 if ok else 0), r.status_code, ms, None if ok else f"Code HTTP {r.status_code}"
    except httpx.TimeoutException:
        return 0, None, None, "Pas de réponse en 15 s"
    except httpx.ConnectError as e:
        return 0, None, None, f"Connexion impossible ({str(e)[:80]})"
    except Exception as e:  # noqa: BLE001
        return 0, None, None, str(e)[:120] or e.__class__.__name__


def expiration_ssl(url: str) -> int | None:
    u = urlparse(url)
    if u.scheme != "https" or not u.hostname:
        return None
    ctx = ssl.create_default_context()
    with socket.create_connection((u.hostname, u.port or 443), timeout=10) as brut, ctx.wrap_socket(brut, server_hostname=u.hostname) as s:
        cert = s.getpeercert()
    return int(ssl.cert_time_to_seconds(cert["notAfter"])) if cert and "notAfter" in cert else None


async def tour() -> int:
    with db.connexion() as c:
        sites = [dict(l) for l in c.execute("SELECT id, url_controle, ssl_verifie FROM sites WHERE url_controle IS NOT NULL AND url_controle != ''")]
    if not sites:
        return 0
    async with httpx.AsyncClient(timeout=15, follow_redirects=True, headers=ENTETES) as client:
        resultats = await asyncio.gather(*(controler_un(client, s["url_controle"]) for s in sites))
    t = int(time.time())
    with db.connexion() as c:
        c.executemany(
            "INSERT INTO controles (site_id, t, ok, code, duree_ms, erreur) VALUES (?,?,?,?,?,?)",
            [(s["id"], t, *r) for s, r in zip(sites, resultats)],
        )
    for s in sites:
        if (s["ssl_verifie"] or 0) < t - 6 * 3600 and s["url_controle"].startswith("https://"):
            try:
                fin = await asyncio.to_thread(expiration_ssl, s["url_controle"])
            except Exception as e:  # noqa: BLE001
                log.warning("certificat illisible pour %s : %s", s["url_controle"], e)
                fin = None
            with db.connexion() as c:
                c.execute("UPDATE sites SET ssl_expire = ?, ssl_verifie = ? WHERE id = ?", (fin, t, s["id"]))
    return len(sites)


# ---------- Statistiques ----------

def disponibilite(site_id: int, depuis: int) -> tuple[float | None, int]:
    """(% en ligne, nombre de contrôles) depuis l'instant donné."""
    with db.connexion() as c:
        l = c.execute("SELECT COUNT(*) AS n, SUM(ok) AS ok FROM controles WHERE site_id = ? AND t > ?", (site_id, depuis)).fetchone()
    return ((100.0 * l["ok"] / l["n"]) if l["n"] else None), l["n"]


def pannes(site_id: int, depuis: int) -> list[dict]:
    """Pannes (au moins 2 contrôles ratés d'affilée), de la plus récente à la plus ancienne."""
    with db.connexion() as c:
        lignes = c.execute("SELECT t, ok, erreur FROM controles WHERE site_id = ? AND t > ? ORDER BY t", (site_id, depuis)).fetchall()
    resultat, courante = [], None
    for l in lignes:
        if not l["ok"]:
            if courante is None:
                courante = {"debut": l["t"], "fin": None, "nb": 0, "erreur": l["erreur"]}
            courante["nb"] += 1
            courante["dernier"] = l["t"]
        elif courante is not None:
            courante["fin"] = l["t"]
            if courante["nb"] >= 2:
                resultat.append(courante)
            courante = None
    if courante is not None and courante["nb"] >= 2:
        resultat.append(courante)  # panne en cours (fin = None)
    for p in resultat:
        p["duree"] = (p["fin"] or int(time.time())) - p["debut"]
    return list(reversed(resultat))


def etat(site_id: int) -> dict:
    """Statut actuel : en ligne / en panne / inconnu, depuis quand, dernier contrôle."""
    with db.connexion() as c:
        derniers = c.execute("SELECT t, ok, code, duree_ms, erreur FROM controles WHERE site_id = ? ORDER BY t DESC LIMIT 2", (site_id,)).fetchall()
        if not derniers:
            return {"statut": "inconnu", "depuis": None, "dernier": None}
        d = dict(derniers[0])
        en_panne = len(derniers) == 2 and not derniers[0]["ok"] and not derniers[1]["ok"]
        statut = "panne" if en_panne else ("hoquet" if not d["ok"] else "ok")
        bascule = c.execute(
            "SELECT MAX(t) FROM controles WHERE site_id = ? AND ok = ?", (site_id, 1 if statut == "panne" else 0)
        ).fetchone()[0]
        depuis = c.execute("SELECT MIN(t) FROM controles WHERE site_id = ? AND t > ?", (site_id, bascule or 0)).fetchone()[0]
    return {"statut": statut, "depuis": depuis, "dernier": d}


def barres(site_id: int, heures: int = 24) -> list[dict]:
    """Une barre par heure : ok (vert), partiel (orange), panne (rouge), vide (gris)."""
    fin = int(time.time())
    debut = fin - heures * 3600
    with db.connexion() as c:
        lignes = {l["h"]: l for l in c.execute(
            "SELECT (t - ?) / 3600 AS h, COUNT(*) AS n, SUM(ok) AS ok FROM controles WHERE site_id = ? AND t > ? GROUP BY h", (debut, site_id, debut)
        )}
    resultat = []
    for h in range(heures):
        l = lignes.get(h)
        if not l or not l["n"]:
            resultat.append({"etat": "vide", "pct": None, "h": debut + h * 3600})
        else:
            pct = 100.0 * l["ok"] / l["n"]
            resultat.append({"etat": "ok" if pct == 100 else ("partiel" if pct >= 50 else "panne"), "pct": pct, "h": debut + h * 3600})
    return resultat


def temps_reponse(site_id: int, depuis: int, points: int = 48) -> list[tuple[int, float]]:
    """Temps de réponse moyen par tranche (pour le graphique)."""
    tranche = max(60, (int(time.time()) - depuis) // points)
    with db.connexion() as c:
        return [(l["b"] * tranche + depuis, l["ms"]) for l in c.execute(
            "SELECT (t - ?) / ? AS b, AVG(duree_ms) AS ms FROM controles WHERE site_id = ? AND t > ? AND ok = 1 AND duree_ms IS NOT NULL GROUP BY b ORDER BY b",
            (depuis, tranche, site_id, depuis),
        )]


def purger(jours: int = 90) -> int:
    with db.connexion() as c:
        return c.execute("DELETE FROM controles WHERE t < ?", (int(time.time()) - jours * 86400,)).rowcount


def barres_jours(site_id: int, jours: int = 90) -> list[dict]:
    """Une barre par jour (heure locale), pour la page d'état : ok, partiel, panne ou vide."""
    from datetime import datetime, timedelta
    debut_jour = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=jours - 1)
    debut = int(debut_jour.timestamp())
    with db.connexion() as c:
        lignes = c.execute("SELECT t, ok FROM controles WHERE site_id = ? AND t >= ?", (site_id, debut)).fetchall()
    compte: dict[int, list[int]] = {}
    for l in lignes:
        j = (datetime.fromtimestamp(l["t"]).date() - debut_jour.date()).days
        n = compte.setdefault(j, [0, 0])
        n[0] += 1
        n[1] += l["ok"]
    resultat = []
    for j in range(jours):
        jour = debut_jour + timedelta(days=j)
        n, ok = compte.get(j, (0, 0))
        if not n:
            resultat.append({"etat": "vide", "pct": None, "jour": jour})
        else:
            pct = 100.0 * ok / n
            resultat.append({"etat": "ok" if pct >= 99.5 else ("partiel" if pct >= 90 else "panne"), "pct": pct, "jour": jour})
    return resultat
