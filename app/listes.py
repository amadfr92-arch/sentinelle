"""Liste noire commune : IP ou plages bloquées sur tous les sites, ou sur un seul."""

from __future__ import annotations

import ipaddress
import time

from . import db
from .config import Reglages


class Refus(ValueError):
    """Blocage refusé (adresse invalide ou protégée)."""


def normaliser(cible: str, r: Reglages) -> str:
    """IP ou plage CIDR propre ; refuse les adresses protégées (réseau local, Tailscale…)."""
    try:
        reseau = ipaddress.ip_network(cible.strip(), strict=False)
    except ValueError:
        raise Refus(f"« {cible} » n’est ni une adresse IP ni une plage (ex. 203.0.113.7 ou 203.0.113.0/24).") from None
    if (reseau.version == 4 and reseau.prefixlen < 8) or (reseau.version == 6 and reseau.prefixlen < 24):
        raise Refus("Plage trop large : elle bloquerait une partie d’Internet.")
    for p in r.reseaux_proteges:
        if reseau.version == p.version and (reseau.subnet_of(p) or p.subnet_of(reseau)):  # type: ignore[arg-type]
            raise Refus(f"{reseau} touche un réseau protégé ({p}) : réseau local, Tailscale ou machine elle-même. Impossible de le bloquer.")
    return str(reseau.network_address) if reseau.num_addresses == 1 else str(reseau)


def bloquer(cible: str, r: Reglages, site_id: int | None = None, duree_s: int | None = None, note: str = "", source: str = "manuel") -> int:
    propre = normaliser(cible, r)
    maintenant = int(time.time())
    with db.connexion() as c:
        # Un blocage identique déjà actif est prolongé plutôt que dupliqué.
        existant = c.execute(
            "SELECT id FROM liste_noire WHERE cible = ? AND site_id IS ? AND (expire_le IS NULL OR expire_le > ?)",
            (propre, site_id, maintenant),
        ).fetchone()
        expire = maintenant + duree_s if duree_s else None
        if existant:
            c.execute("UPDATE liste_noire SET expire_le = ?, note = COALESCE(NULLIF(?, ''), note) WHERE id = ?", (expire, note, existant["id"]))
            c.execute("UPDATE alertes SET statut = 'bloquee' WHERE ip = ? AND statut = 'nouvelle'", (propre,))
            return int(existant["id"])
        cur = c.execute(
            "INSERT INTO liste_noire (cible, site_id, note, source, cree_le, expire_le) VALUES (?,?,?,?,?,?)",
            (propre, site_id, note[:300], source, maintenant, expire),
        )
        c.execute("UPDATE alertes SET statut = 'bloquee' WHERE ip = ? AND statut = 'nouvelle'", (propre,))
        return int(cur.lastrowid or 0)


def debloquer(entree_id: int) -> None:
    with db.connexion() as c:
        c.execute("DELETE FROM liste_noire WHERE id = ?", (entree_id,))


def actives(site_id: int | None = None) -> list[dict]:
    """Blocages en cours (tous sites + ceux du site demandé)."""
    maintenant = int(time.time())
    with db.connexion() as c:
        if site_id is None:
            lignes = c.execute(
                "SELECT l.*, s.nom AS site_nom FROM liste_noire l LEFT JOIN sites s ON s.id = l.site_id WHERE expire_le IS NULL OR expire_le > ? ORDER BY cree_le DESC",
                (maintenant,),
            ).fetchall()
        else:
            lignes = c.execute(
                "SELECT * FROM liste_noire WHERE (site_id IS NULL OR site_id = ?) AND (expire_le IS NULL OR expire_le > ?) ORDER BY cible",
                (site_id, maintenant),
            ).fetchall()
    return [dict(l) for l in lignes]


def bloquee(ip: str) -> list[dict]:
    """Blocages qui couvrent cette IP (directement ou par une plage)."""
    try:
        adresse = ipaddress.ip_address(ip)
    except ValueError:
        return []
    resultat = []
    for e in actives():
        try:
            if adresse in ipaddress.ip_network(e["cible"], strict=False):
                resultat.append(e)
        except ValueError:
            continue
    return resultat


def pour_nginx(site_id: int) -> str:
    """Fichier inclus par le Nginx du site : une ligne « deny » par blocage actif."""
    lignes = ["# Liste noire Sentinelle : fichier régénéré automatiquement, ne pas modifier.", f"# {time.strftime('%Y-%m-%d %H:%M:%S')}"]
    from . import reputation  # import local : reputation importe ce module

    vues = set()
    cibles = [e["cible"] for e in actives(site_id)]
    rep = reputation.cibles()
    if rep:
        lignes.append(f"# + {len(rep)} adresses des listes de réputation (Spamhaus DROP, abuse.ch)")
    for cible in cibles + rep:
        try:
            ipaddress.ip_network(cible, strict=False)  # deuxième vérification avant d'écrire dans Nginx
        except ValueError:
            continue
        if cible not in vues:
            vues.add(cible)
            lignes.append(f"deny {cible};")
    return "\n".join(lignes) + "\n"


DUREES_RECIDIVE = (24 * 3600, 7 * 86400, None)  # 1re fois 24 h, 2e fois 7 jours, ensuite définitif


def bloquer_automatiquement(ip: str, r: Reglages, motif: str) -> tuple[int, int | None]:
    """Blocage automatique gradué selon les récidives des 90 derniers jours : (id, durée en s ou None)."""
    maintenant = int(time.time())
    with db.connexion() as c:
        l = c.execute("SELECT nb, dernier FROM recidives WHERE ip = ?", (ip,)).fetchone()
        deja = l["nb"] if l and l["dernier"] > maintenant - 90 * 86400 else 0
    duree = DUREES_RECIDIVE[min(deja, len(DUREES_RECIDIVE) - 1)]
    rang = f" (récidive n° {deja})" if deja else ""
    entree = bloquer(ip, r, None, duree, f"Automatique : {motif}{rang}", source="automatique")
    with db.connexion() as c:
        c.execute("INSERT INTO recidives (ip, nb, dernier) VALUES (?, ?, ?) ON CONFLICT(ip) DO UPDATE SET nb = excluded.nb, dernier = excluded.dernier",
                  (ip, deja + 1, maintenant))
    return entree, duree


def purger_expirees() -> int:
    with db.connexion() as c:
        return c.execute("DELETE FROM liste_noire WHERE expire_le IS NOT NULL AND expire_le < ?", (int(time.time()) - 86400,)).rowcount
