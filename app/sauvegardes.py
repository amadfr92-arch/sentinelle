"""Suivi des sauvegardes Proxmox (vzdump) : lu par l'API en lecture seule, sans rien changer à leur configuration.

Pour chaque tâche de sauvegarde, le journal est lu une seule fois (gardé en base) : machine, réussite, taille, durée.
Alertes : une machine qui devrait être sauvegardée chaque nuit et ne l'a pas été depuis 36 h, espace de sauvegarde ≥ 85 %.
"""
from __future__ import annotations

import json
import logging
import re
import time
import urllib.parse
from datetime import datetime

from . import db, serveur
from .config import Reglages

log = logging.getLogger("sentinelle.sauvegardes")
STOCKAGE = "sauvegardes"
SEUIL_PLEIN = 85.0
RETARD_H = 36

SCHEMA = """
CREATE TABLE IF NOT EXISTS sauvegardes_proxmox (
  upid TEXT NOT NULL, vmid INTEGER NOT NULL, debut INTEGER NOT NULL, ok INTEGER NOT NULL, taille TEXT, duree TEXT, erreur TEXT,
  PRIMARY KEY (upid, vmid)
);
CREATE TABLE IF NOT EXISTS sauvegardes_taches_lues (upid TEXT PRIMARY KEY, lue_le INTEGER NOT NULL);
"""


def initialiser() -> None:
    with db.connexion() as c:
        c.executescript(SCHEMA)


def analyser_journal(lignes: list[str]) -> dict[int, dict]:
    """Extrait, machine par machine, le résultat d'une tâche vzdump à partir de son journal."""
    res: dict[int, dict] = {}
    courante = None
    for l in lignes:
        if m := re.search(r"Starting Backup of VM (\d+)", l):
            courante = int(m.group(1))
            res[courante] = {"ok": False, "taille": None, "duree": None, "erreur": None}
        elif courante is not None and (m := re.search(r"archive file size: (.+)$", l)):
            res[courante]["taille"] = m.group(1).strip()
        elif m := re.search(r"Finished Backup of VM (\d+) \(([^)]*)\)", l):
            res.setdefault(int(m.group(1)), {"taille": None, "erreur": None}).update(ok=True, duree=m.group(2))
        elif m := re.search(r"ERROR: Backup of VM (\d+) failed - (.+)$", l):
            res.setdefault(int(m.group(1)), {"taille": None, "duree": None}).update(ok=False, erreur=m.group(2)[:200])
    return res


def relever(r: Reglages, noeud: str = "proxmox") -> None:
    """Lit les tâches vzdump terminées des 8 derniers jours qui n'ont pas encore été analysées."""
    taches = serveur._api(r, f"/nodes/{noeud}/tasks?typefilter=vzdump&limit=200&since={int(time.time()) - 8 * 86400}")
    with db.connexion() as c:
        c.executescript(SCHEMA)
        lues = {l[0] for l in c.execute("SELECT upid FROM sauvegardes_taches_lues")}
    for t in taches:
        if not t.get("endtime") or t["upid"] in lues:
            continue
        journal = serveur._api(r, f"/nodes/{noeud}/tasks/{urllib.parse.quote(t['upid'], safe='')}/log?limit=20000")
        resultats = analyser_journal([x.get("t", "") for x in journal])
        with db.connexion() as c:
            for vmid, x in resultats.items():
                c.execute("INSERT OR REPLACE INTO sauvegardes_proxmox (upid, vmid, debut, ok, taille, duree, erreur) VALUES (?,?,?,?,?,?,?)",
                          (t["upid"], vmid, int(t["starttime"]), 1 if x["ok"] else 0, x["taille"], x["duree"], x["erreur"]))
            c.execute("INSERT OR REPLACE INTO sauvegardes_taches_lues (upid, lue_le) VALUES (?,?)", (t["upid"], int(time.time())))
    stockage = serveur._api(r, f"/nodes/{noeud}/storage/{STOCKAGE}/status")
    taches_plan = serveur._api(r, "/cluster/backup")
    db.ecrire_reglage("sauvegardes.etat", json.dumps({"t": int(time.time()), "utilise": stockage.get("used"), "total": stockage.get("total"),
                                                      "actif": bool(stockage.get("active")), "taches": taches_plan}))


def etat() -> dict | None:
    """Pour l'affichage : espace, tâches planifiées, dernière sauvegarde de chaque machine."""
    try:
        e = json.loads(db.reglage("sauvegardes.etat", "") or "null")
    except ValueError:
        return None
    if not e:
        return None
    with db.connexion() as c:
        c.executescript(SCHEMA)
        dernieres = {l["vmid"]: dict(l) for l in c.execute(
            "SELECT vmid, MAX(debut) AS debut, taille, duree FROM sauvegardes_proxmox WHERE ok = 1 GROUP BY vmid")}
        echecs = {l["vmid"]: dict(l) for l in c.execute(
            "SELECT vmid, MAX(debut) AS debut, erreur FROM sauvegardes_proxmox WHERE ok = 0 GROUP BY vmid")}
    machines = {m["id"]: m for m in (serveur.dernier() or {}).get("machines", [])}
    nuit = attendues_chaque_nuit(e.get("taches") or [], machines)
    lignes = []
    for vmid in sorted(set(machines) | set(dernieres)):
        d, ech = dernieres.get(vmid), echecs.get(vmid)
        echec_recent = bool(ech and (not d or ech["debut"] > d["debut"]))
        lignes.append({"id": vmid, "nom": machines.get(vmid, {}).get("nom", str(vmid)), "derniere": d["debut"] if d else None,
                       "taille": d["taille"] if d else None, "duree": d["duree"] if d else None, "nuit": vmid in nuit,
                       "echec": ech["erreur"] if echec_recent else None,
                       "retard": vmid in nuit and (not d or time.time() - d["debut"] > RETARD_H * 3600)})
    e["machines"] = lignes
    e["pct"] = round(100 * e["utilise"] / e["total"], 1) if e.get("total") else None
    return e


def attendues_chaque_nuit(taches: list[dict], machines: dict) -> set[int]:
    """Machines couvertes par une tâche planifiée tous les jours (pas seulement le dimanche)."""
    nuit: set[int] = set()
    for t in taches:
        if not t.get("enabled", 1) or re.match(r"^(mon|tue|wed|thu|fri|sat|sun)\b", str(t.get("schedule", ""))):
            continue
        if t.get("all"):
            exclues = {int(x) for x in str(t.get("exclude") or "").split(",") if x.strip().isdigit()}
            nuit |= set(machines) - exclues
        else:
            nuit |= {int(x) for x in str(t.get("vmid") or "").split(",") if x.strip().isdigit()}
    return nuit


def alertes() -> list[str]:
    e = etat()
    if not e:
        return []
    messages = []
    jour = datetime.now().strftime("%Y-%m-%d")
    retard = [m for m in e["machines"] if m["retard"]]
    if retard and db.reglage("notif.sauvegardes.retard") != jour:
        db.ecrire_reglage("notif.sauvegardes.retard", jour)
        messages.append("💾 Sauvegardes Proxmox : pas de sauvegarde réussie depuis plus de 36 h pour "
                        + ", ".join(f"{m['id']} {m['nom']}" + (f" ({m['echec']})" if m["echec"] else "") for m in retard)
                        + ".\nVérifiez la tâche « sauvegarde-nuit » dans Proxmox (Centre de données → Sauvegarde).")
    plein = e["pct"] is not None and e["pct"] >= SEUIL_PLEIN
    if plein != (db.reglage("notif.sauvegardes.plein") == "1"):
        db.ecrire_reglage("notif.sauvegardes.plein", "1" if plein else "0")
        messages.append(f"💾 Disque de sauvegarde rempli à {e['pct']} %" + (" : les prochaines sauvegardes risquent d'échouer." if plein else " : de nouveau sous le seuil."))
    return messages
