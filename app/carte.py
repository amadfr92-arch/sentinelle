"""Carte du monde des visites et des attaques, par pays (pays vu par Cloudflare : en-tête CF-IPCountry)."""
from __future__ import annotations

import json
import math
import time
from functools import lru_cache
from pathlib import Path

from . import db, pays

ICI = Path(__file__).parent


@lru_cache(maxsize=1)
def _centres() -> dict:
    return json.loads((ICI / "static" / "carte" / "centres.json").read_text())


def donnees(secondes: int = 86400) -> dict:
    """Par pays : visites, visites refusées (403), adresses, alertes ; points à dessiner sur la carte."""
    depuis = int(time.time()) - secondes
    with db.connexion() as c:
        lignes = [dict(l) for l in c.execute(
            "SELECT pays AS code, COUNT(*) AS visites, SUM(CASE WHEN statut = 403 THEN 1 ELSE 0 END) AS refusees, "
            "SUM(CASE WHEN statut >= 400 AND statut != 403 THEN 1 ELSE 0 END) AS erreurs, COUNT(DISTINCT ip) AS ips "
            "FROM requetes WHERE t > ? AND pays IS NOT NULL AND pays != '' AND pays != 'XX' GROUP BY pays", (depuis,))]
        alertes = dict(c.execute(
            "SELECT r.pays, COUNT(DISTINCT a.ip) FROM alertes a JOIN (SELECT ip, MAX(pays) AS pays FROM requetes "
            "WHERE pays IS NOT NULL AND pays != '' GROUP BY ip) r ON r.ip = a.ip WHERE a.derniere > ? GROUP BY r.pays", (depuis,)).fetchall())
        bloques = {l[0] for l in c.execute("SELECT code FROM pays_bloques WHERE site_id IS NULL")}
    centres = _centres()["centres"]
    for l in lignes:
        l["nom"] = pays.nom(l["code"])
        l["alertes"] = alertes.get(l["code"], 0)
        l["menaces"] = l["refusees"] + l["alertes"]
        l["bloque"] = l["code"] in bloques
    lignes.sort(key=lambda l: (-l["visites"], l["code"]))
    max_v = max((l["visites"] for l in lignes), default=1)
    max_m = max((l["menaces"] for l in lignes), default=1) or 1
    points = []
    for l in lignes:
        if l["code"] not in centres:
            continue
        x, y = centres[l["code"]]
        l["intensite"] = round(0.15 + 0.85 * math.sqrt(l["visites"] / max_v), 2)
        points.append({"code": l["code"], "x": x, "y": y, "r": round(2.5 + 11 * math.sqrt(l["visites"] / max_v), 1),
                       "menace": l["menaces"] > 0, "rm": round(3 + 13 * math.sqrt(l["menaces"] / max_m), 1) if l["menaces"] else 0})
    # Les plus menaçants dessinés en dernier (au-dessus).
    points.sort(key=lambda p: (p["menace"], p["rm"]))
    return {"pays": lignes, "points": points, "bloques": sorted(bloques), "total": sum(l["visites"] for l in lignes),
            "menaces": sum(l["menaces"] for l in lignes), "largeur": _centres()["largeur"], "hauteur": _centres()["hauteur"]}
