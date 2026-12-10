"""Alertes Telegram : site en panne / revenu, IP bloquées automatiquement, certificat bientôt expiré.

Réglages : SENTINELLE_TELEGRAM_JETON et SENTINELLE_TELEGRAM_CHAT (dans /etc/sentinelle/env).
Sans ces réglages, rien n'est envoyé. Un échec d'envoi n'arrête jamais la surveillance.
"""

from __future__ import annotations

import json
from pathlib import Path
import logging
import time
from datetime import datetime

import httpx

from . import db, disponibilite
from .config import Reglages

log = logging.getLogger("sentinelle.notifications")
SEUIL_SSL = 14 * 86400


def _duree(s: int) -> str:
    if s < 3600:
        return f"{max(1, s // 60)} min"
    if s < 86400:
        return f"{s // 3600} h {(s % 3600) // 60:02d}"
    if s % 86400 == 0:
        return f"{s // 86400} j"
    return f"{s // 86400} j {(s % 86400) // 3600} h"


def _appel(r: Reglages, methode: str, donnees: dict, delai: float = 10) -> httpx.Response:
    return httpx.post(f"https://api.telegram.org/bot{r.telegram_jeton}/{methode}", data=donnees, timeout=delai)


def _page_pour(texte: str) -> str:
    """Page à ouvrir quand on touche la notification sur l'iPhone."""
    t = texte.lower()
    if any(m in t for m in ("serveur", "proxmox", "disque", "mémoire", "processeur", "carte graphique", "espace des vm")):
        return "/serveur"
    if any(m in t for m in ("en panne", "de nouveau en ligne", "certificat", "répond")):
        return "/sites"
    if any(m in t for m in ("connexion", "connecté", "fichier", "intégrité")):
        return "/securite"
    if "sauvegarde" in t:
        return "/reglages#donnees"
    return "/alertes"


# ---------- Mode maintenance : alertes mises en silence pendant que Roger travaille sur le serveur ----------

def maintenance_jusqua() -> int:
    t = int(db.reglage("maintenance.jusqua", "0") or 0)
    return t if t > time.time() else 0


def demarrer_maintenance(minutes: int) -> int:
    fin = int(time.time()) + max(5, min(minutes, 24 * 60)) * 60
    db.ecrire_reglage("maintenance.jusqua", str(fin))
    db.ecrire_reglage("maintenance.silences", "0")
    return fin


def arreter_maintenance() -> None:
    db.ecrire_reglage("maintenance.jusqua", str(int(time.time()) - 1))


def fin_de_maintenance() -> str | None:
    """Message unique à la fin d'une maintenance, avec le nombre d'alertes mises en silence."""
    fin = int(db.reglage("maintenance.jusqua", "0") or 0)
    if not fin or fin > time.time() or db.reglage("maintenance.annoncee") == str(fin):
        return None
    db.ecrire_reglage("maintenance.annoncee", str(fin))
    n = int(db.reglage("maintenance.silences", "0") or 0)
    return ("🛠️ Fin de la maintenance\nLes alertes sont de nouveau envoyées."
            + (f" {n} alerte(s) ont été mises en silence pendant ce temps : voir Alertes et Journal." if n else " Aucune alerte pendant ce temps."))


def envoyer(texte: str, r: Reglages, boutons: list[tuple[str, str]] | None = None) -> bool:
    """Envoie l'alerte en notification sur les iPhone abonnés et sur Telegram (selon les réglages).
    En maintenance, rien n'est envoyé (seulement compté), sauf les messages de maintenance eux-mêmes."""
    if maintenance_jusqua() and not texte.startswith("🛠️"):
        db.ecrire_reglage("maintenance.silences", str(int(db.reglage("maintenance.silences", "0") or 0) + 1))
        log.info("maintenance : alerte mise en silence")
        return False
    pousse = 0
    try:
        from . import push
        pousse = push.envoyer(texte, r, _page_pour(texte))
    except Exception:  # noqa: BLE001
        log.exception("notification de l'iPhone")
    if db.reglage("notif.telegram.actif", "1") != "1":
        return pousse > 0
    return envoyer_telegram(texte, r, boutons) or pousse > 0


def envoyer_telegram(texte: str, r: Reglages, boutons: list[tuple[str, str]] | None = None) -> bool:
    """Message Telegram ; boutons = [(libellé, action)], un par ligne, sous le message."""
    if not (r.telegram_jeton and r.telegram_chat):
        return False
    donnees = {"chat_id": r.telegram_chat, "text": texte, "disable_web_page_preview": "true"}
    if boutons:
        donnees["reply_markup"] = json.dumps({"inline_keyboard": [[{"text": t, "callback_data": a}] for t, a in boutons]})
    try:
        rep = _appel(r, "sendMessage", donnees)
        if rep.status_code != 200:
            log.warning("Telegram a refusé l'envoi (code %s)", rep.status_code)
        return rep.status_code == 200
    except httpx.HTTPError as e:
        log.warning("Telegram injoignable : %s", e.__class__.__name__)
        return False


def disponibilites(r: Reglages, maintenant: int | None = None) -> list[str]:
    """Messages de changement d'état (panne / retour) et de certificat proche de l'expiration."""
    t = maintenant or int(time.time())
    messages = []
    with db.connexion() as c:
        sites = [dict(l) for l in c.execute("SELECT id, nom, url_controle, ssl_expire FROM sites WHERE url_controle IS NOT NULL AND url_controle != ''")]
    for s in sites:
        e = disponibilite.etat(s["id"])
        avant = db.reglage(f"notif.etat.{s['id']}", "ok")
        if e["statut"] == "panne" and not avant.startswith("panne"):
            d = e.get("dernier") or {}
            messages.append(f"🔴 {s['nom']} est EN PANNE\n{s['url_controle']}\n{d.get('erreur') or 'Pas de réponse'}")
            db.ecrire_reglage(f"notif.etat.{s['id']}", f"panne:{e['depuis'] or t}")
        elif e["statut"] == "ok" and avant.startswith("panne"):
            debut = int(avant.split(":", 1)[1]) if ":" in avant else t
            messages.append(f"🟢 {s['nom']} est de nouveau en ligne\nPanne de {_duree(t - debut)}")
            db.ecrire_reglage(f"notif.etat.{s['id']}", "ok")
        fin = s["ssl_expire"]
        if fin and fin - t < SEUIL_SSL and db.reglage(f"notif.ssl.{s['id']}") != datetime.fromtimestamp(t).strftime("%Y-%m-%d"):
            reste = (fin - t) // 86400
            messages.append(f"🔒 Certificat HTTPS de {s['nom']} : {'EXPIRÉ' if fin < t else f'expire dans {reste} jour(s)'}\n({datetime.fromtimestamp(fin):%d/%m/%Y})")
            db.ecrire_reglage(f"notif.ssl.{s['id']}", datetime.fromtimestamp(t).strftime("%Y-%m-%d"))
    return messages


def blocages() -> list[tuple[str, list[tuple[str, str]]]]:
    """Un message regroupant les IP bloquées automatiquement depuis le dernier envoi."""
    with db.connexion() as c:
        dernier = c.execute("SELECT COALESCE(MAX(id), 0) FROM liste_noire").fetchone()[0]
    depuis = int(db.reglage("notif.blocages", str(dernier)))  # premier passage : on part de maintenant
    with db.connexion() as c:
        lignes = [dict(l) for l in c.execute(
            """SELECT b.id, b.cible, b.note, b.expire_le, b.cree_le,
                      (SELECT pays FROM requetes WHERE ip = b.cible AND pays IS NOT NULL AND pays != '' ORDER BY t DESC LIMIT 1) AS pays,
                      (SELECT s.nom FROM alertes a JOIN sites s ON s.id = a.site_id WHERE a.ip = b.cible ORDER BY a.derniere DESC LIMIT 1) AS site
               FROM liste_noire b WHERE b.source = 'automatique' AND b.id > ? AND b.id <= ? ORDER BY b.id""", (depuis, dernier))]
    db.ecrire_reglage("notif.blocages", str(dernier))
    if not lignes:
        return []
    def duree(l: dict) -> str:
        return "définitivement" if not l["expire_le"] else _duree(l["expire_le"] - l["cree_le"])
    detail = [f"• {l['cible']}{' (' + l['pays'] + ')' if l['pays'] else ''} — {l['site'] or 'site ?'} — {(l['note'] or '').replace('Automatique : ', '')} — {duree(l)}"
              for l in lignes[:10]]
    if len(lignes) > 10:
        detail.append(f"… et {len(lignes) - 10} autre(s), à voir dans Sentinelle")
    titre = f"🛡️ {len(lignes)} IP bloquée{'s' if len(lignes) > 1 else ''} automatiquement (tous les sites)"
    boutons = [(f"Débloquer {l['cible']}", f"debloquer:{l['id']}") for l in lignes[:10]]
    return [(titre + "\n" + "\n".join(detail), boutons)]


# ---------- Boutons : réponses reçues de Telegram ----------

def traiter_reponses(r: Reglages, decalage: int, attente: int = 50) -> int:
    """Attend les clics sur les boutons (appel long) ; renvoie le nouveau décalage.
    Seuls les clics venant de la discussion configurée sont acceptés."""
    from . import listes

    rep = _appel(r, "getUpdates", {"offset": decalage, "timeout": attente, "allowed_updates": json.dumps(["callback_query"])}, attente + 10)
    for maj in rep.json().get("result", []):
        decalage = max(decalage, maj["update_id"] + 1)
        q = maj.get("callback_query")
        if not q:
            continue
        auteur = str((q.get("message") or {}).get("chat", {}).get("id", ""))
        reponse = "Action refusée."
        if auteur == str(r.telegram_chat) and str(q.get("data", "")).startswith("connu:"):
            from . import connexions
            entree = str(q["data"]).split(":", 1)[1]
            quoi = connexions.marquer_connu(int(entree)) if entree.isdigit() else None
            reponse = f"✅ Noté : {quoi} ne sera plus signalé." if quoi else "Alerte introuvable."
        elif auteur == str(r.telegram_chat) and str(q.get("data", "")).startswith("fichiers:"):
            from . import connexions
            entree = str(q["data"]).split(":", 1)[1]
            quoi = connexions.confirmer_integrite(int(entree)) if entree.isdigit() else None
            reponse = f"✅ Noté : changement voulu sur {quoi}." if quoi else "Alerte introuvable."
        elif auteur == str(r.telegram_chat) and str(q.get("data", "")).startswith("debloquer:"):
            entree = str(q["data"]).split(":", 1)[1]
            if entree.isdigit():
                with db.connexion() as c:
                    l = c.execute("SELECT cible FROM liste_noire WHERE id = ?", (int(entree),)).fetchone()
                if l:
                    listes.debloquer(int(entree))
                    with db.connexion() as c:
                        c.execute("DELETE FROM recidives WHERE ip = ?", (l["cible"],))  # débloquée à la main = pardonnée
                    reponse = f"✅ {l['cible']} débloquée (appliqué en moins d’une minute)"
                    envoyer_telegram(reponse, r)
                else:
                    reponse = "Déjà débloquée."
        _appel(r, "answerCallbackQuery", {"callback_query_id": q["id"], "text": reponse[:190]})
    return decalage


# ---------- Résumé du matin ----------

def resume(r: Reglages, maintenant: int | None = None) -> str:
    from . import reputation, serveur

    t = maintenant or int(time.time())
    hier = t - 86400
    lignes = [f"☀️ Résumé Sentinelle du {datetime.fromtimestamp(t):%d/%m/%Y}"]
    with db.connexion() as c:
        sites = [dict(l) for l in c.execute("SELECT id, nom FROM sites ORDER BY nom")]
        visites = c.execute("SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM requetes WHERE t > ?", (hier,)).fetchone()
        auto = c.execute("SELECT COUNT(*) FROM liste_noire WHERE source = 'automatique' AND cree_le > ?", (hier,)).fetchone()[0]
        alertes = c.execute("SELECT COUNT(*) FROM alertes WHERE premiere > ?", (hier,)).fetchone()[0]
        pays = c.execute("""SELECT r.pays, COUNT(DISTINCT r.ip) AS n FROM alertes a JOIN requetes r ON r.ip = a.ip
                            WHERE a.premiere > ? AND r.pays IS NOT NULL AND r.pays != '' GROUP BY r.pays ORDER BY n DESC LIMIT 3""", (hier,)).fetchall()
    lignes.append("")
    for s in sites:
        pct, n = disponibilite.disponibilite(s["id"], hier)
        e = disponibilite.etat(s["id"])["statut"]
        icone = {"ok": "🟢", "panne": "🔴", "hoquet": "🟠"}.get(e, "⚪")
        lignes.append(f"{icone} {s['nom']} : {f'{pct:.2f} %' if pct is not None else 'pas de contrôle'} de disponibilité sur 24 h")
    lignes += ["", f"👀 {visites['n']} requêtes de {visites['ips']} adresses IP",
               f"🚨 {alertes} alerte(s), 🛡️ {auto} IP bloquée(s) automatiquement"]
    if pays:
        lignes.append("Pays des attaques : " + ", ".join(f"{p['pays']} ({p['n']})" for p in pays))
    rep = reputation.resume()
    if rep["actif"] and rep["sources"]:
        lignes.append(f"📋 Listes de réputation : {sum(rep['sources'].values())} plages bloquées par avance")
    d = serveur.dernier()
    if d and not d.get("erreur"):
        pleins = ", ".join(f"{s['nom']} {s['pct']:.0f} %" for s in d["stockages"])
        temp = f", processeur {d['temperature']:.0f} °C" if d.get("temperature") is not None else ""
        lignes += ["", f"🖥️ Serveur : mémoire {d['memoire']} %{temp}", f"💾 {pleins}"]
        arretees = [m for m in d["machines"] if m["statut"] != "running"]
        lignes.append(f"▶️ {len(d['machines']) - len(arretees)} machine(s) en marche, {len(arretees)} arrêtée(s)")
    maj = serveur.mises_a_jour()
    if maj and maj["total"] and t - maj["t"] < 2 * 86400:
        avec = [m for m in maj["machines"] if m.get("total")]
        lignes.append(f"📦 {maj['total']} mise(s) à jour en attente" + (f", dont {maj['securite']} de sécurité" if maj["securite"] else "")
                      + " : " + ", ".join(f"{m['nom']} ({m['total']})" for m in avec[:5]))
    return "\n".join(lignes)


def resume_a_envoyer(r: Reglages, heure: int = 7) -> str | None:
    """Le résumé, une fois par jour, à partir de l'heure donnée (heure locale du conteneur)."""
    maintenant = datetime.now()
    jour = maintenant.strftime("%Y-%m-%d")
    if db.reglage("notif.resume.actif", "1") != "1" or maintenant.hour < heure or db.reglage("notif.resume") == jour:
        return None
    db.ecrire_reglage("notif.resume", jour)
    return resume(r)


# ---------- Rapport de sécurité de la semaine (groupe 4) ----------

def rapport_semaine(r: Reglages, maintenant: int | None = None) -> str:
    from . import audit, connexions as cx, serveur

    t = maintenant or int(time.time())
    debut = t - 7 * 86400
    l = [f"📊 Rapport de sécurité de la semaine ({datetime.fromtimestamp(debut):%d/%m} → {datetime.fromtimestamp(t):%d/%m})", ""]
    with db.connexion() as c:
        sites = [dict(x) for x in c.execute("SELECT id, nom FROM sites ORDER BY nom")]
        visites = c.execute("SELECT COUNT(*), COUNT(DISTINCT ip) FROM requetes WHERE t > ?", (debut,)).fetchone()
        alertes = c.execute("SELECT COUNT(*) FROM alertes WHERE premiere > ?", (debut,)).fetchone()[0]
        auto = c.execute("SELECT COUNT(*) FROM liste_noire WHERE source = 'automatique' AND cree_le > ?", (debut,)).fetchone()[0]
        recid = c.execute("SELECT COUNT(*) FROM liste_noire WHERE source = 'automatique' AND cree_le > ? AND expire_le IS NULL", (debut,)).fetchone()[0]
        pays = c.execute("""SELECT r.pays, COUNT(DISTINCT a.ip) AS n FROM alertes a JOIN requetes r ON r.ip = a.ip
                            WHERE a.premiere > ? AND r.pays IS NOT NULL AND r.pays != '' GROUP BY r.pays ORDER BY n DESC LIMIT 3""", (debut,)).fetchall()
        cx_ok = c.execute("SELECT COUNT(*) FROM connexions WHERE ok = 1 AND t > ?", (debut,)).fetchone()[0]
        cx_ko = c.execute("SELECT COUNT(*) FROM connexions WHERE ok = 0 AND t > ?", (debut,)).fetchone()[0]
        nouveaux = c.execute("SELECT COUNT(*) FROM alertes_connexion WHERE t > ? AND service != 'fichiers' AND compte != '*echecs*'", (debut,)).fetchone()[0]
        rafales = c.execute("SELECT COUNT(*) FROM alertes_connexion WHERE t > ? AND compte = '*echecs*'", (debut,)).fetchone()[0]
        fichiers = c.execute("SELECT COUNT(*), SUM(confirme = 0) FROM integrite WHERE t > ?", (debut,)).fetchone()
    l.append("🌐 Sites")
    for s in sites:
        pct, _ = disponibilite.disponibilite(s["id"], debut)
        pannes = disponibilite.pannes(s["id"], debut)
        l.append(f"• {s['nom']} : {f'{pct:.2f} %' if pct is not None else '—'}" + (f", {len(pannes)} panne(s)" if pannes else ", aucune panne"))
    l += ["", "🛡️ Attaques",
          f"• {visites[0]} requêtes de {visites[1]} adresses IP",
          f"• {alertes} comportement(s) suspect(s), {auto} IP bloquée(s) automatiquement" + (f" dont {recid} définitivement (récidive)" if recid else "")]
    if pays:
        l.append("• Pays des attaques : " + ", ".join(f"{p[0]} ({p[1]})" for p in pays))
    l += ["", "🔑 Connexions",
          f"• {cx_ok} réussie(s), {cx_ko} échec(s)",
          f"• {nouveaux} depuis une nouvelle adresse" + (f", {rafales} rafale(s) d'échecs" if rafales else "")]
    l += ["", "📝 Fichiers sensibles",
          f"• {fichiers[0] or 0} changement(s)" + (f", dont {fichiers[1]} non confirmé(s) (« C'est moi » pas encore appuyé)" if fichiers[1] else "")]
    a = audit.resume()
    if a:
        l += ["", "🔎 Audit", f"• {len(a['problemes'])} point(s) ouvert(s), {len(a['ports'])} port(s) ouvert(s)"]
        l += [f"  – {v}" for v in sorted(a["problemes"].values())[:6]]
    d = serveur.dernier()
    if d and not d.get("erreur"):
        plein = max(d["stockages"], key=lambda x: x["pct"]) if d["stockages"] else None
        l += ["", "🖥️ Serveur", f"• mémoire {d['memoire']} %, allumé depuis {d['uptime'] // 86400} j"
              + (f", disque le plus rempli : {plein['nom']} {plein['pct']:.0f} %" if plein else "")]
    return "\n".join(l)


def rapport_a_envoyer(r: Reglages, jour_semaine: int = 6, heure: int = 7) -> str | None:
    """Le rapport, une fois par semaine (dimanche par défaut, après l'heure donnée)."""
    m = datetime.now()
    cle = m.strftime("%G-%V")
    if db.reglage("notif.rapport.actif", "1") != "1" or m.weekday() != jour_semaine or m.hour < heure or db.reglage("notif.rapport") == cle:
        return None
    db.ecrire_reglage("notif.rapport", cle)
    return rapport_semaine(r)


# ---------- Sauvegarde nocturne (faite par l'hôte Proxmox, voir deploy/hote/) ----------

def derniere_sauvegarde(r: Reglages) -> dict | None:
    """Lue dans le fichier que le script de l'hôte dépose après chaque sauvegarde réussie."""
    try:
        t, taille, *ou = (Path(r.base).parent / "derniere-sauvegarde").read_text().split()
        return {"t": int(t), "taille": int(taille), "ou": ou[0] if ou else ""}
    except (OSError, ValueError):
        return None


def sauvegarde_en_retard(r: Reglages) -> str | None:
    """Une alerte par jour si la dernière sauvegarde a plus de 36 h."""
    d = derniere_sauvegarde(r)
    if not d or time.time() - d["t"] < 36 * 3600:
        return None
    jour = datetime.now().strftime("%Y-%m-%d")
    if db.reglage("notif.sauvegarde") == jour:
        return None
    db.ecrire_reglage("notif.sauvegarde", jour)
    return (f"💾 Pas de sauvegarde de Sentinelle depuis le {datetime.fromtimestamp(d['t']):%d/%m à %H:%M}.\n"
            "Vérifiez sur l'hôte : systemctl status sauvegarde-sentinelle")
