"""Détection des comportements suspects, lancée chaque minute sur les requêtes récentes.

Règles (seuils volontairement prudents : une alerte se lit, elle ne bloque pas toute seule,
sauf si le blocage automatique d'une règle est activé dans les réglages) :
- scan       : recherche de failles connues (/wp-admin, /.env, /.git, phpMyAdmin…)
- erreurs    : au moins 20 réponses 4xx en 5 minutes
- rafale     : au moins 300 requêtes en 5 minutes
- connexion  : au moins 5 envois sur la page de connexion d'un site en 15 minutes
- limite     : au moins 10 refus « trop de requêtes » (429) en 5 minutes
Les adresses du réseau local et de Tailscale ne déclenchent jamais d'alerte.
"""

from __future__ import annotations

import ipaddress
import re
import time

from . import db, listes, robots
from .config import Reglages

SCANNERS = re.compile(
    r"(wp-(admin|login|content|includes)|xmlrpc\.php|/\.env|/\.git|/\.aws|/\.ssh|phpmyadmin|/pma/|/cgi-bin|/vendor/phpunit|/actuator|/boaform|/HNAP1|"
    r"/administrator/|/owa/|/autodiscover|/solr/|/\.DS_Store|/server-status|/config\.(json|php|yml)|/backup\.(zip|sql|tar)|/shell|eval-stdin)",
    re.I,
)

REGLES = {
    "scan": "Recherche de failles",
    "erreurs": "Erreurs 4xx en série",
    "rafale": "Rafale de requêtes",
    "connexion": "Tentatives de connexion",
    "limite": "Freiné par la limite de requêtes",
}


def _protegee(ip: str, r: Reglages) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(a.version == p.version and a in p for p in r.reseaux_proteges)


def deja_neutralisee(c, ip: str, site_id: int | None) -> bool:
    """Vrai si l'adresse est déjà bloquée (liste noire, plage ou pays bloqué) : l'alerte ne demande alors rien à Roger."""
    if listes.bloquee(ip):
        return True
    pays = c.execute("SELECT pays FROM requetes WHERE ip = ? AND pays IS NOT NULL AND pays != '' ORDER BY t DESC LIMIT 1", (ip,)).fetchone()
    if pays and c.execute("SELECT 1 FROM pays_bloques WHERE code = ? AND (site_id IS NULL OR site_id IS ?)", (pays[0], site_id)).fetchone():
        return True
    return False


def ranger_alertes_neutralisees() -> int:
    """Classe « bloquée » les alertes en attente dont l'adresse est déjà bloquée (à l'ouverture et après chaque blocage)."""
    with db.connexion() as c:
        attente = c.execute("SELECT id, ip, site_id FROM alertes WHERE statut = 'nouvelle'").fetchall()
        ids = [a["id"] for a in attente if deja_neutralisee(c, a["ip"], a["site_id"])]
        c.executemany("UPDATE alertes SET statut = 'bloquee' WHERE id = ?", [(i,) for i in ids])
    return len(ids)


def _signaler(c, site_id: int, ip: str, type_: str, detail: str, nb: int, t: int) -> int | None:
    """Crée l'alerte, ou met à jour celle encore ouverte pour la même IP, le même site et la même règle."""
    ouverte = c.execute(
        "SELECT id FROM alertes WHERE ip = ? AND site_id = ? AND type = ? AND statut = 'nouvelle' AND derniere > ?",
        (ip, site_id, type_, t - 6 * 3600),
    ).fetchone()
    if ouverte:
        c.execute("UPDATE alertes SET nb = MAX(nb, ?), derniere = ?, detail = ? WHERE id = ?", (nb, t, detail[:300], ouverte["id"]))
        return None
    statut = "bloquee" if deja_neutralisee(c, ip, site_id) else "nouvelle"
    cur = c.execute(
        "INSERT INTO alertes (site_id, ip, type, detail, nb, premiere, derniere, statut) VALUES (?,?,?,?,?,?,?,?)",
        (site_id, ip, type_, detail[:300], nb, t, t, statut),
    )
    return int(cur.lastrowid or 0)


def analyser(r: Reglages, maintenant: int | None = None) -> list[tuple[str, int, str]]:
    """Analyse les dernières minutes ; renvoie les nouvelles alertes (type, site, ip)."""
    t = maintenant or int(time.time())
    nouvelles: list[tuple[str, int, str]] = []
    with db.connexion() as c:
        sites = {l["id"]: l for l in c.execute("SELECT id, chemin_connexion FROM sites")}

        # Recherche de failles : on regarde les 2 dernières minutes.
        for l in c.execute("SELECT site_id, ip, uri, COUNT(*) AS n FROM requetes WHERE t > ? GROUP BY site_id, ip, uri", (t - 120,)).fetchall():
            if SCANNERS.search(l["uri"] or "") and not _protegee(l["ip"], r):
                if _signaler(c, l["site_id"], l["ip"], "scan", f"a demandé {l['uri'][:120]}", l["n"], t):
                    nouvelles.append(("scan", l["site_id"], l["ip"]))

        requetes = (
            ("erreurs", "SELECT site_id, ip, COUNT(*) AS n FROM requetes WHERE t > ? AND statut BETWEEN 400 AND 499 AND statut != 429 GROUP BY site_id, ip HAVING n >= 20", 300, "{n} réponses d’erreur en 5 min"),
            ("rafale", "SELECT site_id, ip, COUNT(*) AS n FROM requetes WHERE t > ? GROUP BY site_id, ip HAVING n >= 300", 300, "{n} requêtes en 5 min"),
            ("limite", "SELECT site_id, ip, COUNT(*) AS n FROM requetes WHERE t > ? AND statut = 429 GROUP BY site_id, ip HAVING n >= 10", 300, "{n} refus 429 en 5 min"),
        )
        for type_, sql, fenetre, modele in requetes:
            for l in c.execute(sql, (t - fenetre,)).fetchall():
                if not _protegee(l["ip"], r) and _signaler(c, l["site_id"], l["ip"], type_, modele.format(n=l["n"]), l["n"], t):
                    nouvelles.append((type_, l["site_id"], l["ip"]))

        for site_id, s in sites.items():
            chemin = (s["chemin_connexion"] or "").strip()
            if not chemin:
                continue
            for l in c.execute(
                "SELECT ip, COUNT(*) AS n FROM requetes WHERE site_id = ? AND t > ? AND methode = 'POST' AND (uri = ? OR uri LIKE ?) GROUP BY ip HAVING n >= 5",
                (site_id, t - 900, chemin, chemin + "?%"),
            ).fetchall():
                if not _protegee(l["ip"], r) and _signaler(c, site_id, l["ip"], "connexion", f"{l['n']} envois sur {chemin} en 15 min", l["n"], t):
                    nouvelles.append(("connexion", site_id, l["ip"]))

    # Blocage automatique pour les règles où il est activé (24 h, réversible).
    for type_, site_id, ip in nouvelles:
        if db.reglage(f"auto.{type_}") == "1":
            if robots.robot_de(ip):  # vrai robot de moteur de recherche : jamais bloqué
                continue
            try:
                listes.bloquer_automatiquement(ip, r, REGLES[type_].lower())
            except listes.Refus:
                pass
    return nouvelles


def purger(r: Reglages) -> int:
    limite = int(time.time()) - r.retention_jours * 86400
    with db.connexion() as c:
        n = c.execute("DELETE FROM requetes WHERE t < ?", (limite,)).rowcount
        c.execute("DELETE FROM alertes WHERE derniere < ? AND statut != 'nouvelle'", (limite,))
    return n
