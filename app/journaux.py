"""Réception des journaux Nginx envoyés en syslog (UDP).

Chaque site envoie une ligne par requête, au format JSON défini dans nginx/sentinelle.conf,
avec son étiquette (tag) en guise d'identifiant. Exemple de datagramme :
  <190>Nov 30 12:00:00 rayane: {"t":"2026-11-30T12:00:00+01:00","ip":"203.0.113.7",...}
Les lignes d'une source inattendue (IP différente de celle déclarée pour le site) sont ignorées.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from datetime import datetime

from . import db

log = logging.getLogger("sentinelle.journaux")

LIGNE = re.compile(r"^<\d{1,3}>(?:[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}\s)?(?:\S+\s)?([A-Za-z0-9_.-]{1,40}):\s(\{.*\})\s*$", re.S)


def analyser(datagramme: bytes) -> tuple[str, dict] | None:
    """(étiquette du site, champs) ou None si la ligne n'est pas reconnue."""
    try:
        texte = datagramme.decode("utf-8", errors="replace").strip()
    except Exception:
        return None
    m = LIGNE.match(texte)
    if not m:
        return None
    try:
        champs = json.loads(m.group(2))
    except json.JSONDecodeError:
        return None
    if not isinstance(champs, dict) or not champs.get("ip"):
        return None
    return m.group(1), champs


def _horodatage(valeur: object) -> int:
    if isinstance(valeur, str):
        try:
            return int(datetime.fromisoformat(valeur).timestamp())
        except ValueError:
            pass
    return int(time.time())


def _entier(v: object) -> int | None:
    try:
        return int(v)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _reel(v: object) -> float | None:
    try:
        return float(v)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


class Recepteur(asyncio.DatagramProtocol):
    """Récepteur UDP : met les lignes en file, écrites en base par paquets toutes les secondes."""

    def __init__(self) -> None:
        self.file: list[tuple[str, str, dict]] = []
        self.sites: dict[str, tuple[int, str | None]] = {}
        self.sites_lus = 0.0

    def datagram_received(self, data: bytes, adresse: tuple) -> None:  # type: ignore[override]
        r = analyser(data)
        if r and len(self.file) < 50_000:
            self.file.append((adresse[0], r[0], r[1]))

    def _charger_sites(self) -> None:
        if time.time() - self.sites_lus < 10:
            return
        with db.connexion() as c:
            self.sites = {l["cle"]: (l["id"], l["ip_source"]) for l in c.execute("SELECT id, cle, ip_source FROM sites")}
        self.sites_lus = time.time()

    def vider(self) -> int:
        if not self.file:
            return 0
        lot, self.file = self.file, []
        self._charger_sites()
        lignes, derniers = [], {}
        for source, cle, ch in lot:
            site = self.sites.get(cle)
            if not site:
                continue
            site_id, ip_attendue = site
            # Les contrôles de disponibilité de Sentinelle ne sont pas des visites.
            if str(ch.get("ua", "")).startswith("Sentinelle/"):
                continue
            if ip_attendue and source != ip_attendue:
                log.warning("journal refusé : site %s attendu de %s, reçu de %s", cle, ip_attendue, source)
                continue
            t = _horodatage(ch.get("t"))
            derniers[site_id] = max(derniers.get(site_id, 0), t)
            lignes.append((
                site_id, t, str(ch.get("ip"))[:64], str(ch.get("m", ""))[:10], str(ch.get("u", ""))[:2000],
                _entier(ch.get("s")), _entier(ch.get("b")), str(ch.get("ua", ""))[:400], str(ch.get("r", ""))[:500],
                str(ch.get("h", ""))[:200], _reel(ch.get("rt")), (str(ch.get("pays", "")) or None) and str(ch.get("pays"))[:2].upper(),
            ))
        if lignes:
            with db.connexion() as c:
                c.executemany(
                    "INSERT INTO requetes (site_id, t, ip, methode, uri, statut, octets, ua, referer, hote, duree, pays) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    lignes,
                )
                for site_id, t in derniers.items():
                    c.execute("UPDATE sites SET dernier_journal = MAX(COALESCE(dernier_journal, 0), ?) WHERE id = ?", (t, site_id))
        return len(lignes)


async def demarrer(port: int) -> tuple[asyncio.DatagramTransport, Recepteur]:
    boucle = asyncio.get_running_loop()
    transport, protocole = await boucle.create_datagram_endpoint(Recepteur, local_addr=("0.0.0.0", port))
    log.info("réception syslog sur UDP %s", port)
    return transport, protocole  # type: ignore[return-value]
