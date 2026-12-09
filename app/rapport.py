"""Rapport mensuel de supervision et de sécurité (page imprimable en PDF, archivée chaque 1er du mois).

Les visites ne sont gardées que 30 jours : le rapport du mois écoulé est donc calculé et ARCHIVÉ le 1er du mois
suivant (table rapports_mensuels), puis relu tel quel ensuite.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta

from . import db, disponibilite, pays as pays_mod

SCHEMA = "CREATE TABLE IF NOT EXISTS rapports_mensuels (mois TEXT PRIMARY KEY, donnees TEXT NOT NULL, cree_le INTEGER NOT NULL);"
MOIS = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"]


def initialiser() -> None:
    with db.connexion() as c:
        c.executescript(SCHEMA)


def bornes(mois: str) -> tuple[int, int]:
    d = datetime.strptime(mois, "%Y-%m")
    f = d.replace(year=d.year + 1, month=1) if d.month == 12 else d.replace(month=d.month + 1)
    return int(d.timestamp()), int(f.timestamp())


def nom_mois(mois: str) -> str:
    d = datetime.strptime(mois, "%Y-%m")
    return f"{MOIS[d.month - 1]} {d.year}"


def calculer(mois: str) -> dict:
    debut, fin = bornes(mois)
    fin_effective = min(fin, int(time.time()))
    with db.connexion() as c:
        un = lambda q, *a: c.execute(q, a).fetchone()  # noqa: E731
        sites = [dict(x) for x in c.execute("SELECT id, nom, url_controle FROM sites ORDER BY nom")]
        v = un("SELECT COUNT(*), COUNT(DISTINCT ip), SUM(statut = 403), SUM(statut >= 500), MIN(t) FROM requetes WHERE t >= ? AND t < ?", debut, fin)
        par_site = {l[0]: l[1] for l in c.execute("SELECT site_id, COUNT(*) FROM requetes WHERE t >= ? AND t < ? GROUP BY site_id", (debut, fin))}
        alertes = [dict(x) for x in c.execute("SELECT type, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM alertes WHERE premiere >= ? AND premiere < ? GROUP BY type ORDER BY n DESC", (debut, fin))]
        blocages = un("SELECT COUNT(*), SUM(source = 'automatique'), SUM(source = 'automatique' AND expire_le IS NULL) FROM liste_noire WHERE cree_le >= ? AND cree_le < ?", debut, fin)
        top_pays = [dict(x) for x in c.execute(
            "SELECT pays AS code, COUNT(*) AS visites, SUM(statut = 403) AS refusees FROM requetes WHERE t >= ? AND t < ? AND pays IS NOT NULL AND pays != '' "
            "GROUP BY pays ORDER BY visites DESC LIMIT 8", (debut, fin))]
        top_ip = [dict(x) for x in c.execute(
            "SELECT ip, MAX(pays) AS pays, COUNT(*) AS n, SUM(statut = 403) AS refusees FROM requetes WHERE t >= ? AND t < ? AND statut >= 400 "
            "GROUP BY ip ORDER BY n DESC LIMIT 8", (debut, fin))]
        cx = un("SELECT SUM(ok = 1), SUM(ok = 0) FROM connexions WHERE t >= ? AND t < ?", debut, fin)
        cx_nouv = un("SELECT COUNT(*) FROM alertes_connexion WHERE t >= ? AND t < ? AND service != 'fichiers' AND compte != '*echecs*'", debut, fin)[0]
        fichiers = un("SELECT COUNT(*) FROM integrite WHERE t >= ? AND t < ?", debut, fin)[0]
    for p in top_pays:
        p["nom"] = pays_mod.nom(p["code"])
    services = []
    for s in sites:
        if not s.get("url_controle"):
            continue
        with db.connexion() as c:
            l = c.execute("SELECT COUNT(*) AS n, SUM(ok) AS ok, AVG(CASE WHEN ok = 1 THEN duree_ms END) AS ms FROM controles WHERE site_id = ? AND t >= ? AND t < ?",
                          (s["id"], debut, fin)).fetchone()
        pannes = [p for p in disponibilite.pannes(s["id"], debut) if p["debut"] < fin]
        services.append({"nom": s["nom"], "pct": (100.0 * l["ok"] / l["n"]) if l["n"] else None, "ms": round(l["ms"]) if l["ms"] else None,
                         "pannes": len(pannes), "indispo_s": sum(p["duree"] for p in pannes), "visites": par_site.get(s["id"], 0)})
    return {
        "mois": mois, "nom": nom_mois(mois), "debut": debut, "fin": fin, "fin_effective": fin_effective, "cree_le": int(time.time()),
        "partiel": fin > time.time(), "donnees_depuis": v[4],
        "visites": v[0] or 0, "ips": v[1] or 0, "refusees": v[2] or 0, "erreurs_serveur": v[3] or 0,
        "alertes": alertes, "alertes_total": sum(a["n"] for a in alertes),
        "blocages": blocages[0] or 0, "blocages_auto": blocages[1] or 0, "definitifs": blocages[2] or 0,
        "top_pays": top_pays, "top_ip": top_ip, "services": services,
        "connexions_ok": cx[0] or 0, "connexions_ko": cx[1] or 0, "connexions_nouvelles": cx_nouv, "fichiers": fichiers,
    }


def obtenir(mois: str) -> dict:
    """Le rapport archivé s'il existe, sinon calculé maintenant."""
    with db.connexion() as c:
        l = c.execute("SELECT donnees FROM rapports_mensuels WHERE mois = ?", (mois,)).fetchone()
    return json.loads(l[0]) if l else calculer(mois)


def archives() -> list[str]:
    with db.connexion() as c:
        return [l[0] for l in c.execute("SELECT mois FROM rapports_mensuels ORDER BY mois DESC")]


def archiver_mois_ecoule() -> str | None:
    """Le 1er du mois (et les jours suivants si Sentinelle était arrêtée) : calcule et garde le rapport du mois écoulé."""
    m = datetime.now()
    precedent = (m.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
    with db.connexion() as c:
        if c.execute("SELECT 1 FROM rapports_mensuels WHERE mois = ?", (precedent,)).fetchone():
            return None
    d = calculer(precedent)
    with db.connexion() as c:
        c.execute("INSERT OR REPLACE INTO rapports_mensuels (mois, donnees, cree_le) VALUES (?,?,?)", (precedent, json.dumps(d), int(time.time())))
    return precedent
