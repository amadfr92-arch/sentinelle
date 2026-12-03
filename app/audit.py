"""Audit automatique de chaque nuit (groupe 1) : les contrôles de l'audit manuel, refaits depuis le réseau, sans rien
installer sur les sites. Seuls les CHANGEMENTS par rapport à l'audit précédent sont signalés (problème apparu ou réglé).

Contrôles : en-têtes de sécurité, versions TLS acceptées, fichiers sensibles exposés, ports ouverts, mises à jour en
attente sur l'hôte Proxmox, vulnérabilités connues des dépendances de Sentinelle (base publique OSV).
"""

from __future__ import annotations

import json
import socket
import ssl
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx

from . import db, serveur
from .config import Reglages

ENTETES = {
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}
FICHIERS = ["/.env", "/.git/HEAD", "/.git/config", "/backup.zip", "/backup.sql", "/db.sqlite3", "/dump.sql",
            "/.DS_Store", "/server-status", "/phpinfo.php", "/.htpasswd", "/config.php.bak", "/wp-config.php"]
PORTS = [21, 22, 23, 25, 53, 80, 111, 139, 443, 445, 2375, 3000, 3306, 3389, 5432, 5900, 6379, 8006, 8080, 8443, 9000, 9090, 27017]
UA = {"User-Agent": "Sentinelle/1.0 (audit nocturne)"}
ICI = Path(__file__).resolve().parent.parent


def cibles() -> list[dict]:
    """Sites surveillés (adresse de contrôle) + leur machine (IP source), et Sentinelle elle-même."""
    with db.connexion() as c:
        sites = [dict(l) for l in c.execute("SELECT nom, url_controle, ip_source FROM sites WHERE url_controle IS NOT NULL AND url_controle != ''")]
    adresse = db.reglage("audit.adresse_sentinelle", "https://sentinelle.roger-fernandez.fr/connexion")
    if adresse:
        sites.append({"nom": "Sentinelle", "url_controle": adresse, "ip_source": "192.168.1.21"})
    return sites


def _tls_accepte(hote: str, version: ssl.TLSVersion) -> bool:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ssl.SSLError, ValueError):
        return False
    try:
        with socket.create_connection((hote, 443), timeout=8) as s, ctx.wrap_socket(s, server_hostname=hote):
            return True
    except (OSError, ssl.SSLError):
        return False


def _port_ouvert(ip: str, port: int) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=1.5):
            return True
    except OSError:
        return False


def controler_site(client: httpx.Client, site: dict) -> dict[str, str]:
    """Problèmes d'un site : {clé stable: description lisible}."""
    pb: dict[str, str] = {}
    url = site["url_controle"].rstrip("/") + "/"
    u = urlparse(url)
    try:
        r = client.get(url)
    except httpx.HTTPError as e:
        return {f"{site['nom']}|joignable": f"{site['nom']} : injoignable pour l'audit ({e.__class__.__name__})"}
    for cle, nom in ENTETES.items():
        if cle not in r.headers:
            pb[f"{site['nom']}|entete|{cle}"] = f"{site['nom']} : en-tête {nom} absent"
    if u.scheme == "https":
        if "strict-transport-security" not in r.headers:
            pb[f"{site['nom']}|entete|hsts"] = f"{site['nom']} : en-tête HSTS absent"
        for v, nom in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
            if _tls_accepte(u.hostname, v):
                pb[f"{site['nom']}|tls|{nom}"] = f"{site['nom']} : {nom} (obsolète) encore accepté"
    for chemin in FICHIERS:
        try:
            f = client.get(url.rstrip("/") + chemin)
        except httpx.HTTPError:
            continue
        type_ = f.headers.get("content-type", "")
        # Page « introuvable » servie en 200 (HTML) : pas un vrai fichier exposé.
        if f.status_code == 200 and f.content and not ("text/html" in type_ and b"<html" in f.content[:3000].lower()):
            pb[f"{site['nom']}|fichier|{chemin}"] = f"{site['nom']} : fichier sensible accessible {chemin}"
    return pb


def controler_ports(machines: dict[str, str]) -> dict[str, str]:
    """Ports ouverts par machine (ce n'est pas un problème en soi : c'est le CHANGEMENT qui compte)."""
    ouverts = {}
    for nom, ip in machines.items():
        for p in PORTS:
            if _port_ouvert(ip, p):
                ouverts[f"port|{ip}|{p}"] = f"{nom} ({ip}) : port {p} ouvert"
    return ouverts


def controler_dependances() -> dict[str, str]:
    """Vulnérabilités connues des bibliothèques Python de Sentinelle (base OSV, requête par paquet et version)."""
    pb = {}
    req = ICI / "requirements.txt"
    paquets = [l.strip().split("==") for l in req.read_text().splitlines() if "==" in l and not l.startswith("#")]
    try:
        r = httpx.post("https://api.osv.dev/v1/querybatch", timeout=30, headers=UA, json={"queries": [
            {"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in paquets]})
        r.raise_for_status()
        for (n, v), res in zip(paquets, r.json().get("results", [])):
            for vuln in res.get("vulns") or []:
                pb[f"dep|{n}|{vuln['id']}"] = f"Sentinelle : {n} {v} vulnérable ({vuln['id']})"
    except (httpx.HTTPError, ValueError, KeyError):
        pass
    return pb


def controler_hote(r: Reglages) -> dict[str, str]:
    """Mises à jour en attente sur l'hôte Proxmox (lecture seule par l'API)."""
    if not (r.proxmox_url and r.proxmox_jeton):
        return {}
    try:
        noeud = next(x["node"] for x in serveur._api(r, "/cluster/resources") if x.get("type") == "node")
        maj = serveur._api(r, f"/nodes/{noeud}/apt/update")
    except Exception:  # noqa: BLE001
        return {}
    if not maj:
        return {}
    secu = [p for p in maj if "security" in str(p.get("Origin", "")).lower() or "security" in str(p.get("Section", "")).lower()]
    return {"hote|maj": f"Proxmox : {len(maj)} mise(s) à jour en attente" + (f" dont {len(secu)} de sécurité" if secu else "")}


def lancer(r: Reglages) -> dict:
    """Audit complet ; renvoie {'problemes': {...}, 'ports': {...}, 't': ...} et l'enregistre."""
    problemes: dict[str, str] = {}
    machines: dict[str, str] = {"Proxmox": "192.168.1.14"}
    with httpx.Client(timeout=12, follow_redirects=True, verify=True, headers=UA) as client:
        for s in cibles():
            problemes.update(controler_site(client, s))
            if s.get("ip_source"):
                machines[s["nom"]] = s["ip_source"]
    machines.setdefault("Sentinelle", "192.168.1.21")
    problemes.update(controler_hote(r))
    problemes.update(controler_dependances())
    resultat = {"t": int(time.time()), "problemes": problemes, "ports": controler_ports(machines)}
    return resultat


def comparer(avant: dict | None, apres: dict) -> list[str]:
    """Message(s) : problèmes apparus / réglés, ports ouverts ou fermés depuis l'audit précédent."""
    if not avant:
        n = len(apres["problemes"])
        lignes = [f"🔎 Premier audit automatique : {n} point(s) à surveiller, {len(apres['ports'])} port(s) ouvert(s) relevés."]
        lignes += [f"• {v}" for v in sorted(apres["problemes"].values())[:15]]
        lignes.append("Ensuite, seuls les changements vous seront signalés.")
        return ["\n".join(lignes)]
    lignes = []
    nouveaux = [v for k, v in apres["problemes"].items() if k not in avant["problemes"]]
    regles = [v for k, v in avant["problemes"].items() if k not in apres["problemes"]]
    ports_ouverts = [v for k, v in apres["ports"].items() if k not in avant["ports"]]
    ports_fermes = [v for k, v in avant["ports"].items() if k not in apres["ports"]]
    if nouveaux:
        lignes += ["⚠️ Nouveaux problèmes :"] + [f"• {v}" for v in nouveaux[:15]]
    if ports_ouverts:
        lignes += ["🚪 Ports nouvellement ouverts :"] + [f"• {v}" for v in ports_ouverts[:15]]
    if regles:
        lignes += ["✅ Réglés depuis la dernière fois :"] + [f"• {v}" for v in regles[:15]]
    if ports_fermes:
        lignes += ["🔒 Ports fermés depuis la dernière fois :"] + [f"• {v}" for v in ports_fermes[:15]]
    return ["🔎 Audit automatique de la nuit\n" + "\n".join(lignes)] if lignes else []


def executer(r: Reglages) -> list[str]:
    """Lance l'audit, l'enregistre, renvoie les messages à envoyer (vides si rien n'a changé)."""
    avant = json.loads(db.reglage("audit.dernier", "null") or "null")
    apres = lancer(r)
    db.ecrire_reglage("audit.dernier", json.dumps(apres))
    return comparer(avant, apres)


def du_jour(heure: int = 3, minute: int = 30) -> bool:
    """Vrai une fois par nuit, après l'heure prévue (heure locale du conteneur)."""
    t = time.localtime()
    jour = time.strftime("%Y-%m-%d", t)
    if (t.tm_hour, t.tm_min) < (heure, minute) or db.reglage("audit.jour") == jour:
        return False
    db.ecrire_reglage("audit.jour", jour)
    return True


def resume() -> dict | None:
    return json.loads(db.reglage("audit.dernier", "null") or "null")
