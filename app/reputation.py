"""Listes de réputation publiques, téléchargées chaque jour et bloquées sur tous les sites.

- Spamhaus DROP : plages volées ou louées par des réseaux criminels (« ne jamais router »).
- abuse.ch Feodo Tracker : serveurs de commande de logiciels malveillants bancaires.
Les adresses protégées (réseau local, Tailscale) et les plages trop larges sont écartées.
Désactivable : réglage « reputation.actif » = 0.
"""

from __future__ import annotations

import json
import logging
import time

import httpx

from . import db, listes
from .config import Reglages

log = logging.getLogger("sentinelle.reputation")
MINIMUM = {"spamhaus": 100, "abusech": 1}  # en dessous : réponse jugée anormale, liste précédente gardée
SOURCES = {
    "spamhaus": "https://www.spamhaus.org/drop/drop_v4.json",
    "abusech": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
}


def analyser(source: str, texte: str) -> list[str]:
    cibles = []
    for ligne in texte.splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#"):
            continue
        if source == "spamhaus":
            try:
                cible = json.loads(ligne).get("cidr")
            except (json.JSONDecodeError, AttributeError):
                continue
        else:
            cible = ligne.split()[0]
        if cible:
            cibles.append(cible)
    return cibles


def mettre_a_jour(r: Reglages) -> dict[str, int]:
    """Télécharge chaque liste ; une liste injoignable ou vide garde son contenu précédent."""
    bilan = {}
    for source, url in SOURCES.items():
        try:
            rep = httpx.get(url, timeout=30, headers={"User-Agent": "Sentinelle/1.0"})
            rep.raise_for_status()
        except httpx.HTTPError as e:
            log.warning("liste %s injoignable : %s", source, e.__class__.__name__)
            continue
        propres = set()
        for cible in analyser(source, rep.text):
            try:
                propres.add(listes.normaliser(cible, r))
            except listes.Refus:
                continue
        if len(propres) < MINIMUM.get(source, 1):  # réponse anormale : on ne vide pas la liste
            log.warning("liste %s : réponse anormale (%s entrées), ignorée", source, len(propres))
            continue
        with db.connexion() as c:
            c.execute("DELETE FROM reputation WHERE source = ?", (source,))
            c.executemany("INSERT OR IGNORE INTO reputation (cible, source) VALUES (?, ?)", [(x, source) for x in sorted(propres)])
        bilan[source] = len(propres)
    db.ecrire_reglage("reputation.maj", str(int(time.time())))
    return bilan


def actif() -> bool:
    return db.reglage("reputation.actif", "1") == "1"


def cibles() -> list[str]:
    if not actif():
        return []
    with db.connexion() as c:
        return [l["cible"] for l in c.execute("SELECT DISTINCT cible FROM reputation ORDER BY cible")]


def resume() -> dict:
    with db.connexion() as c:
        par_source = {l["source"]: l["n"] for l in c.execute("SELECT source, COUNT(*) AS n FROM reputation GROUP BY source")}
    return {"actif": actif(), "sources": par_source, "maj": int(db.reglage("reputation.maj", "0") or 0)}
