"""Surveillance du serveur Proxmox par son API, avec un jeton en lecture seule (rôle PVEAuditor).

Chaque minute : mémoire, disque système, stockages, température du processeur, état des VM
et conteneurs. Alerte quand un seuil est franchi, puis quand tout revient à la normale.
"""

from __future__ import annotations

import json
import logging
import time

import httpx

from . import db
from .config import Reglages

log = logging.getLogger("sentinelle.serveur")
SEUIL_DISQUE = 90.0     # %
SEUIL_MEMOIRE = 92.0    # %
SEUIL_TEMPERATURE = 85  # °C (le processeur se protège vers 100 °C)
SEUIL_GPU = 90          # °C (les Quadro P4000 ralentissent à 93 °C, s'arrêtent à 96 °C)
NOMS_GPU = {"hote": "Carte du serveur", "vm": "Carte de la VM de jeux"}
_gpus: dict[str, tuple[float, dict]] = {}


def noter_gpu(texte: str) -> bool:
    """Mesure envoyée par le relais des cartes graphiques (« GPU {json} »)."""
    import json
    try:
        g = json.loads(texte.removeprefix("GPU ").strip())
    except ValueError:
        return False
    if not isinstance(g, dict) or g.get("ou") not in NOMS_GPU:
        return False
    propre = {k: g.get(k) for k in ("ou", "nom", "temp", "charge", "mem", "mem_total", "watts", "watts_max", "ventilo")}
    propre["libelle"] = NOMS_GPU[g["ou"]]
    propre["mem_pct"] = round(100 * g["mem"] / g["mem_total"], 1) if isinstance(g.get("mem"), (int, float)) and g.get("mem_total") else None
    _gpus[g["ou"]] = (time.time(), propre)
    return True


SEUIL_POOL = 85.0       # % d'un espace de stockage des VM (LVM thin) : à 100 %, toutes ses VM se bloquent
SEUIL_POOL_META = 80.0  # % des métadonnées du même espace (même effet)
_materiel: dict[str, tuple[float, list]] = {}


def noter_materiel(texte: str) -> bool:
    """« STOCKAGE [json] » ou « DISQUES [json] » envoyés toutes les 10 min par le relais de l'hôte."""
    import json
    genre, _, corps = texte.partition(" ")
    if genre not in ("STOCKAGE", "DISQUES", "MAJ"):
        return False
    try:
        liste = json.loads(corps)
    except ValueError:
        return False
    if not isinstance(liste, list):
        return False
    if genre == "MAJ":  # relevé quotidien : gardé en base (il doit survivre plus de 30 min et aux redémarrages)
        db.ecrire_reglage("maj.releve", json.dumps({"t": int(time.time()), "machines": [x for x in liste if isinstance(x, dict)]}))
        return True
    _materiel[genre] = (time.time(), [x for x in liste if isinstance(x, dict)])
    if genre == "DISQUES":
        noter_temperatures(_materiel[genre][1])
    return True


def mises_a_jour() -> dict | None:
    """Dernier relevé des mises à jour en attente : {t, machines: [{id, nom, type, total, securite}]}."""
    import json
    try:
        d = json.loads(db.reglage("maj.releve", "") or "null")
    except ValueError:
        return None
    if d:
        d["machines"].sort(key=lambda m: (-m.get("securite", 0), -m.get("total", 0), m.get("id", 0)))
        d["total"] = sum(m.get("total", 0) for m in d["machines"])
        d["securite"] = sum(m.get("securite", 0) for m in d["machines"])
    return d


# ---------- Historique du serveur (processeur, mémoire, température) : une mesure par minute, 7 jours gardés ----------

SCHEMA_MESURES = "CREATE TABLE IF NOT EXISTS mesures_serveur (t INTEGER PRIMARY KEY, cpu REAL, memoire REAL, temperature REAL);"


def noter_mesure(d: dict | None) -> None:
    if not d or d.get("erreur"):
        return
    with db.connexion() as c:
        c.executescript(SCHEMA_MESURES)
        c.execute("INSERT OR REPLACE INTO mesures_serveur (t, cpu, memoire, temperature) VALUES (?,?,?,?)",
                  (d["t"], d.get("cpu"), d.get("memoire"), d.get("temperature")))
        c.execute("DELETE FROM mesures_serveur WHERE t < ?", (d["t"] - 7 * 86400,))


def historique(heures: int = 24, largeur: int = 600, hauteur: int = 130) -> dict:
    """Courbes du processeur, de la mémoire et de la température (moyennes par tranche, ~240 points)."""
    fin = int(time.time())
    debut = fin - heures * 3600
    tranche = max(60, heures * 3600 // 240)
    with db.connexion() as c:
        c.executescript(SCHEMA_MESURES)
        lignes = c.execute("SELECT (t - ?) / ? AS b, AVG(cpu) AS cpu, AVG(memoire) AS memoire, AVG(temperature) AS temperature, "
                           "MAX(cpu) AS cpu_max, MAX(temperature) AS temp_max FROM mesures_serveur WHERE t > ? GROUP BY b ORDER BY b",
                           (debut, tranche, debut)).fetchall()
    sortie = {"heures": heures, "largeur": largeur, "hauteur": hauteur, "n": len(lignes), "debut": debut, "fin": fin}
    for cle, bas, haut in (("cpu", 0, 100), ("memoire", 0, 100), ("temperature", 20, 100)):
        pts = [(l["b"] * tranche, l[cle]) for l in lignes if l[cle] is not None]
        if len(pts) < 2:
            sortie[cle] = None
            continue
        valeurs = [v for _, v in pts]
        if cle == "temperature":  # échelle resserrée autour des valeurs pour voir les variations
            bas, haut = max(0, min(valeurs) - 5), max(valeurs) + 5
        xy = [(round(x / (heures * 3600) * largeur, 1), round(hauteur - (v - bas) / ((haut - bas) or 1) * hauteur, 1)) for x, v in pts]
        trace = "M" + " L".join(f"{x} {y}" for x, y in xy)
        # Pour la lecture au doigt : [x, y, heure, valeur] de chaque point (le maximum de la tranche aussi pour le processeur).
        maxi = {"cpu": "cpu_max", "temperature": "temp_max"}.get(cle)
        lus = [l for l in lignes if l[cle] is not None]
        points = [[x, y, debut + l["b"] * tranche + tranche // 2, round(l[cle], 1)] + ([round(l[maxi], 1)] if maxi and l[maxi] is not None else [])
                  for (x, y), l in zip(xy, lus)]
        sortie[cle] = {"trace": trace, "aire": f"{trace} L{xy[-1][0]} {hauteur} L{xy[0][0]} {hauteur} Z", "points": json.dumps(points, separators=(",", ":")),
                       "min": round(min(valeurs), 1), "max": round(max(valeurs), 1), "moyenne": round(sum(valeurs) / len(valeurs), 1),
                       "dernier": round(valeurs[-1], 1), "bas": round(bas), "haut": round(haut)}
    return sortie


# ---------- Historique des températures des disques (une mesure toutes les 10 min, 7 jours gardés) ----------

SCHEMA_TEMP = """
CREATE TABLE IF NOT EXISTS temperatures_disques (cle TEXT NOT NULL, t INTEGER NOT NULL, temp REAL NOT NULL);
CREATE INDEX IF NOT EXISTS temperatures_disques_cle_t ON temperatures_disques (cle, t);
"""


def cle_disque(dq: dict) -> str:
    """Identifiant stable : numéro de série (les noms sda, sdb… peuvent changer au démarrage)."""
    return str(dq.get("serie") or dq.get("disque") or "?")


def noter_temperatures(disques: list[dict], t: int | None = None) -> None:
    t = t or int(time.time())
    lignes = [(cle_disque(dq), t, float(dq["temp"])) for dq in disques if isinstance(dq.get("temp"), (int, float))]
    with db.connexion() as c:
        c.executescript(SCHEMA_TEMP)
        c.executemany("INSERT INTO temperatures_disques (cle, t, temp) VALUES (?,?,?)", lignes)
        c.execute("DELETE FROM temperatures_disques WHERE t < ?", (t - 7 * 86400,))


_courbes: dict = {"t": 0, "val": {}}


def courbes_temperatures(heures: int = 24, largeur: int = 120, hauteur: int = 30) -> dict[str, dict]:
    """Pour chaque disque : tracé SVG de la température sur les dernières heures, min et max (mis en cache 1 min)."""
    if time.time() - _courbes["t"] < 60:
        return _courbes["val"]
    debut = int(time.time()) - heures * 3600
    with db.connexion() as c:
        c.executescript(SCHEMA_TEMP)
        lignes = c.execute("SELECT cle, t, temp FROM temperatures_disques WHERE t > ? ORDER BY t", (debut,)).fetchall()
    series: dict[str, list] = {}
    for l in lignes:
        series.setdefault(l["cle"], []).append((l["t"], l["temp"]))
    resultat = {}
    for cle, pts in series.items():
        if len(pts) < 2:
            continue
        bas, haut = min(p[1] for p in pts), max(p[1] for p in pts)
        ecart = max(haut - bas, 4)  # au moins 4 °C d'amplitude : un disque stable reste une ligne plate
        milieu = (haut + bas) / 2
        xy = [(round((p[0] - debut) / (heures * 3600) * largeur, 1), round(hauteur - 3 - ((p[1] - (milieu - ecart / 2)) / ecart) * (hauteur - 6), 1)) for p in pts]
        trace = "M" + " L".join(f"{x} {y}" for x, y in xy)
        resultat[cle] = {"trace": trace, "aire": f"{trace} L{xy[-1][0]} {hauteur} L{xy[0][0]} {hauteur} Z", "min": bas, "max": haut,
                         "largeur": largeur, "hauteur": hauteur, "dernier": xy[-1]}
    _courbes.update(t=time.time(), val=resultat)
    return resultat


def materiel(genre: str) -> list[dict]:
    t, liste = _materiel.get(genre, (0, []))
    return liste if time.time() - t < 30 * 60 else []


def probleme_disque(dq: dict) -> str | None:
    """Raison d'inquiétude pour un disque, ou None."""
    if dq.get("sain") is False:
        return "le test de santé SMART échoue"
    if (dq.get("defauts") or 0) > 0:
        return f"{dq['defauts']} secteur(s) défectueux ou erreur(s)"
    if (dq.get("usure") or 0) >= 80:
        return f"usé à {dq['usure']} %"
    # Disque dur à plateaux (ni NVMe ni compteur d'usure de SSD) : il s'use vite au-delà de 55 °C.
    dur = not dq.get("nvme") and dq.get("usure") is None
    if dq.get("temp") is not None and dq["temp"] >= (70 if dq.get("nvme") else 55 if dur else 60):
        return f"trop chaud ({dq['temp']} °C)"
    return None


def gpus() -> list[dict]:
    """Cartes mesurées depuis moins de 30 s (la VM de jeux éteinte disparaît d'elle-même)."""
    return [g for t, g in sorted(_gpus.values(), key=lambda x: x[1]["ou"]) if time.time() - t < 30]
_dernier: dict = {}


def _api(r: Reglages, chemin: str):
    # Certificat auto-signé de Proxmox, sur le réseau local uniquement.
    rep = httpx.get(f"{r.proxmox_url.rstrip('/')}/api2/json{chemin}", headers={"Authorization": f"PVEAPIToken={r.proxmox_jeton}"},
                    timeout=10, verify=False)
    rep.raise_for_status()
    return rep.json()["data"]


def _temperature(capteurs: dict) -> float | None:
    """Température la plus haute du processeur (puce coretemp / k10temp)."""
    meilleure = None
    for puce, valeurs in (capteurs or {}).items():
        if not puce.startswith(("coretemp", "k10temp", "zenpower")) or not isinstance(valeurs, dict):
            continue
        for cle, mesure in valeurs.items():
            if isinstance(mesure, dict):
                for nom, v in mesure.items():
                    if nom.endswith("_input") and isinstance(v, (int, float)):
                        meilleure = v if meilleure is None else max(meilleure, v)
    return meilleure


def releve(r: Reglages) -> dict | None:
    """État actuel du serveur, ou None si l'API n'est pas configurée ou injoignable."""
    if not (r.proxmox_url and r.proxmox_jeton):
        return None
    try:
        ressources = _api(r, "/cluster/resources")
        noeud = next((x for x in ressources if x.get("type") == "node"), None)
        statut = _api(r, f"/nodes/{noeud['node']}/status") if noeud else {}
    except (httpx.HTTPError, KeyError, StopIteration, ValueError) as e:
        log.warning("API Proxmox injoignable : %s", e.__class__.__name__)
        return {"erreur": "API Proxmox injoignable", "t": int(time.time())}
    capteurs = statut.get("sensorsJson")
    if isinstance(capteurs, str):
        import json
        try:
            capteurs = json.loads(capteurs)
        except ValueError:
            capteurs = {}
    mem = statut.get("memory") or {}
    racine = statut.get("rootfs") or {}
    machines = sorted(
        ({"id": int(x["vmid"]), "nom": x.get("name") or str(x["vmid"]), "type": "VM" if x["type"] == "qemu" else "conteneur",
          "statut": x.get("status"), "cpu": round(100 * (x.get("cpu") or 0), 1),
          "memoire": round(100 * (x.get("mem") or 0) / x["maxmem"], 1) if x.get("maxmem") else None}
         for x in ressources if x.get("type") in ("qemu", "lxc")), key=lambda m: m["id"])
    stockages = sorted(({"nom": x["storage"], "pct": round(100 * x["disk"] / x["maxdisk"], 1)}
                 for x in ressources if x.get("type") == "storage" and x.get("status") == "available" and x.get("maxdisk")), key=lambda x: x["nom"])
    if racine.get("total"):
        stockages.insert(0, {"nom": "système (/)", "pct": round(100 * racine["used"] / racine["total"], 1)})
    d = {
        "t": int(time.time()),
        "cpu": round(100 * (statut.get("cpu") or 0), 1),
        "memoire": round(100 * (mem.get("total", 0) - mem.get("available", mem.get("free", 0))) / mem["total"], 1) if mem.get("total") else None,
        "temperature": _temperature(capteurs),
        "uptime": statut.get("uptime"),
        "coeurs": (statut.get("cpuinfo") or {}).get("cpus"),
        "processeur": (statut.get("cpuinfo") or {}).get("model"),
        "mem_utilise": (mem.get("total", 0) - mem.get("available", mem.get("free", 0))) if mem.get("total") else None,
        "mem_total": mem.get("total"),
        "racine_utilise": racine.get("used"),
        "racine_total": racine.get("total"),
        "noeud": noeud.get("node") if noeud else None,
        "gpus": gpus(),
        "pools": materiel("STOCKAGE"),
        "disques_sante": materiel("DISQUES"),
        "courbes_temp": courbes_temperatures(),
        "stockages": stockages,
        "machines": machines,
    }
    _dernier.clear()
    _dernier.update(d)
    return d


def releve_recent(r: Reglages, age_max: float = 1) -> dict | None:
    """Relevé de moins de 1 s (plusieurs onglets ouverts ne multiplient pas les appels à Proxmox)."""
    if _dernier and time.time() - _dernier.get("t_precis", 0) < age_max:
        return dict(_dernier)
    d = releve(r)
    if d is not None and not d.get("erreur"):
        _dernier["t_precis"] = time.time()
    return d


def dernier() -> dict:
    return dict(_dernier)


def _bascule(cle: str, probleme: bool, debut: str, fin: str) -> str | None:
    """Message seulement au changement d'état (problème apparu / disparu)."""
    avant = db.reglage(f"srv.{cle}", "0") == "1"
    if probleme == avant:
        return None
    db.ecrire_reglage(f"srv.{cle}", "1" if probleme else "0")
    return debut if probleme else fin


# Seuils réglables depuis la page Réglages : (libellé, unité, valeur par défaut, minimum, maximum)
SEUILS = {
    "memoire": ("Mémoire du serveur", "%", SEUIL_MEMOIRE, 50, 99),
    "disque": ("Disques du serveur", "%", SEUIL_DISQUE, 50, 99),
    "temperature": ("Température du processeur", "°C", SEUIL_TEMPERATURE, 60, 99),
    "gpu": ("Température des cartes graphiques", "°C", SEUIL_GPU, 60, 99),
    "pool": ("Espace des VM, données", "%", SEUIL_POOL, 50, 99),
    "pool_meta": ("Espace des VM, métadonnées", "%", SEUIL_POOL_META, 50, 99),
}


def seuil(nom: str) -> float:
    _, _, defaut, mini, maxi = SEUILS[nom]
    try:
        v = float(db.reglage(f"seuil.{nom}", "") or defaut)
    except ValueError:
        return float(defaut)
    return min(max(v, mini), maxi)


def enregistrer_seuils(valeurs: dict[str, str]) -> None:
    for nom, (_, _, defaut, mini, maxi) in SEUILS.items():
        try:
            v = min(max(float(str(valeurs.get(nom, "")).replace(",", ".")), mini), maxi)
        except ValueError:
            continue
        db.ecrire_reglage(f"seuil.{nom}", "" if v == defaut else f"{v:g}")


def alertes(d: dict | None) -> list[str]:
    if not d or d.get("erreur"):
        return []
    messages = []
    if d.get("memoire") is not None:
        m = _bascule("memoire", d["memoire"] >= seuil("memoire"), f"🧠 Mémoire du serveur presque pleine : {d['memoire']} %",
                     f"🧠 Mémoire du serveur revenue à la normale ({d['memoire']} %)")
        messages.append(m)
    if d.get("temperature") is not None:
        messages.append(_bascule("temperature", d["temperature"] >= seuil("temperature"),
                                 f"🌡️ Processeur du serveur très chaud : {d['temperature']:.0f} °C",
                                 f"🌡️ Température du processeur revenue à {d['temperature']:.0f} °C"))
    for s in d["stockages"]:
        messages.append(_bascule(f"disque.{s['nom']}", s["pct"] >= seuil("disque"), f"💾 Disque « {s['nom']} » presque plein : {s['pct']} %",
                                 f"💾 Disque « {s['nom']} » : place libérée ({s['pct']} %)"))
    for p in d.get("pools") or []:
        nom = f"{p.get('groupe')}/{p.get('nom')}"
        plein = (p.get("donnees") or 0) >= seuil("pool") or (p.get("meta") or 0) >= seuil("pool_meta")
        messages.append(_bascule(f"pool.{nom}", plein,
            f"💽 Espace des VM « {nom} » presque plein : données {p.get('donnees')} %, métadonnées {p.get('meta')} %. À 100 %, ses VM se bloquent.",
            f"💽 Espace des VM « {nom} » : de nouveau sous les seuils ({p.get('donnees')} %)"))
    for dq in d.get("disques_sante") or []:
        raison = probleme_disque(dq)
        messages.append(_bascule(f"smart.{dq.get('disque')}", raison is not None,
            f"🩺 Disque {dq.get('disque')} ({dq.get('modele')}) : {raison}. Pensez à vérifier la sauvegarde.",
            f"🩺 Disque {dq.get('disque')} : de nouveau normal"))
    for g in d.get("gpus") or []:
        if isinstance(g.get("temp"), (int, float)):
            messages.append(_bascule(f"gpu.{g['ou']}", g["temp"] >= seuil("gpu"), f"🔥 {g['libelle']} très chaude : {g['temp']} °C (charge {g.get('charge')} %)",
                                     f"🔥 {g['libelle']} revenue à {g['temp']} °C"))
    # Redémarrage de l'hôte : sa durée d'allumage repart de zéro (Sentinelle elle-même était alors éteinte).
    up = d.get("uptime")
    if up:
        avant = int(db.reglage("srv.uptime", "0") or 0)
        db.ecrire_reglage("srv.uptime", str(up))
        if avant and up < avant:
            arrets = [m for m in d["machines"] if m["statut"] != "running"]
            messages.append(f"🔁 Le serveur Proxmox a redémarré (allumé depuis {up // 60} min).\n"
                            f"{len(d['machines']) - len(arrets)} machine(s) de nouveau en marche"
                            + (f", arrêtée(s) : {', '.join(m['nom'] for m in arrets)}" if arrets else "") + ".")
    # Machines : alerte quand une machine qui tournait s'arrête, et quand elle redémarre.
    for m in d["machines"]:
        cle = f"machine.{m['id']}"
        avant = db.reglage(cle, "")
        if avant != m["statut"]:
            db.ecrire_reglage(cle, m["statut"] or "")
            if avant == "running" and m["statut"] != "running":
                messages.append(f"⛔ {m['type'].capitalize()} {m['id']} « {m['nom']} » s’est arrêté(e)")
            elif avant and avant != "running" and m["statut"] == "running":
                messages.append(f"▶️ {m['type'].capitalize()} {m['id']} « {m['nom']} » a démarré")
    return [m for m in messages if m]
