"""Sentinelle : tableau de bord de sécurité pour plusieurs sites web.

Reçoit les journaux Nginx de chaque site (syslog), détecte les comportements suspects,
tient une liste noire commune que l'agent de chaque site récupère chaque minute.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
import unicodedata
from contextlib import asynccontextmanager, suppress
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlencode

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from markupsafe import Markup
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import audit, connexions, db, interface, detection, disponibilite, journaux, carte, listes, navigateurs, notifications, push, rapport, sauvegardes, pays, reputation, securite, serveur, totp
from .config import reglages

log = logging.getLogger("sentinelle")
ICI = Path(__file__).parent
R = reglages()
db.initialiser(R.base)
gabarits = Jinja2Templates(directory=ICI / "gabarits")
CLE_SITE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,30}$")


# ---------- Tâches de fond ----------

@asynccontextmanager
async def cycle(app: FastAPI):
    transport, recepteur = await journaux.demarrer(R.port_syslog)
    app.state.recepteur = recepteur
    connexions.initialiser()
    push.initialiser()
    rapport.initialiser()
    sauvegardes.initialiser()
    await asyncio.to_thread(detection.ranger_alertes_neutralisees)
    boucle = asyncio.get_running_loop()
    transport_cx, recepteur_cx = await boucle.create_datagram_endpoint(lambda: connexions.Recepteur(R.sources_connexions), local_addr=("0.0.0.0", R.port_connexions))

    async def ecrire():
        while True:
            await asyncio.sleep(1)
            try:
                await asyncio.to_thread(recepteur.vider)
                await asyncio.to_thread(recepteur_cx.vider)
                for texte, boutons in await asyncio.to_thread(connexions.a_envoyer):
                    await asyncio.to_thread(notifications.envoyer, texte, R, boutons)
            except Exception:  # noqa: BLE001
                log.exception("écriture des journaux")

    # Retour après une coupure : Sentinelle note un battement chaque minute ; un trou de plus de 3 min = elle était arrêtée.
    dernier = int(db.reglage("sentinelle.battement", "0") or 0)
    if dernier and time.time() - dernier > 180:
        debut = datetime.fromtimestamp(dernier).strftime("%d/%m %H:%M")
        await asyncio.to_thread(notifications.envoyer,
            f"⚡ Sentinelle a été coupée de {debut} à {datetime.now():%H:%M} ({duree(int(time.time()) - dernier)}).\n"
            "Pendant ce temps, rien n'a été surveillé (pannes, attaques, connexions).", R)

    async def surveiller():
        tour = 0
        while True:
            await asyncio.sleep(60)
            try:
                await asyncio.to_thread(db.ecrire_reglage, "sentinelle.battement", str(int(time.time())))
                await asyncio.to_thread(detection.analyser, R)
                await asyncio.to_thread(detection.ranger_alertes_neutralisees)
                for texte, boutons in await asyncio.to_thread(notifications.blocages):
                    await asyncio.to_thread(notifications.envoyer, texte, R, boutons)
                # Serveur Proxmox : relevé et alertes.
                releve_srv = await asyncio.to_thread(serveur.releve, R)
                await asyncio.to_thread(serveur.noter_mesure, releve_srv)
                for m in await asyncio.to_thread(serveur.alertes, releve_srv):
                    await asyncio.to_thread(notifications.envoyer, m, R)
                fin_maint = await asyncio.to_thread(notifications.fin_de_maintenance)
                if fin_maint:
                    await asyncio.to_thread(notifications.envoyer, fin_maint, R)
                archive = await asyncio.to_thread(rapport.archiver_mois_ecoule)
                if archive:
                    await asyncio.to_thread(notifications.envoyer, f"📄 Rapport de {rapport.nom_mois(archive)} prêt\nSupervision et sécurité du mois, à enregistrer en PDF depuis Sentinelle (Menu → Rapport mensuel).", R)
                retard = await asyncio.to_thread(notifications.sauvegarde_en_retard, R)
                if retard:
                    await asyncio.to_thread(notifications.envoyer, retard, R)
                resume = await asyncio.to_thread(notifications.resume_a_envoyer, R)
                if resume:
                    await asyncio.to_thread(notifications.envoyer, resume, R)
                rapport_hebdo = await asyncio.to_thread(notifications.rapport_a_envoyer, R)
                if rapport_hebdo:
                    await asyncio.to_thread(notifications.envoyer, rapport_hebdo, R)
                # Audit automatique : une fois par nuit (3 h 30), seuls les changements sont signalés.
                if await asyncio.to_thread(audit.du_jour):
                    for m in await asyncio.to_thread(audit.executer, R):
                        await asyncio.to_thread(notifications.envoyer, m, R)
                # Listes de réputation : une fois par jour.
                if int(db.reglage("reputation.maj", "0") or 0) < time.time() - 86400:
                    await asyncio.to_thread(reputation.mettre_a_jour, R)
                tour += 1
                if tour % 10 == 1:  # sauvegardes Proxmox : relevé toutes les 10 min (le 1er tour aussi)
                    try:
                        await asyncio.to_thread(sauvegardes.relever, R)
                        for m in await asyncio.to_thread(sauvegardes.alertes):
                            await asyncio.to_thread(notifications.envoyer, m, R)
                    except Exception:  # noqa: BLE001
                        log.warning("relevé des sauvegardes Proxmox impossible", exc_info=True)
                if tour % 60 == 0:  # chaque heure
                    await asyncio.to_thread(detection.purger, R)
                    await asyncio.to_thread(listes.purger_expirees)
                    await asyncio.to_thread(connexions.purger)
            except Exception:  # noqa: BLE001
                log.exception("détection")

    async def controler_sites():
        tour = 0
        while True:
            try:
                await disponibilite.tour()
                for m in await asyncio.to_thread(notifications.disponibilites, R):
                    await asyncio.to_thread(notifications.envoyer, m, R)
                tour += 1
                if tour % 360 == 0:  # toutes les 6 heures
                    await asyncio.to_thread(disponibilite.purger)
            except Exception:  # noqa: BLE001
                log.exception("surveillance de disponibilité")
            await asyncio.sleep(60)

    async def ecouter_telegram():
        """Clics sur les boutons « Débloquer » des alertes Telegram (appel long, sortant uniquement)."""
        decalage = 0
        while True:
            if not (R.telegram_jeton and R.telegram_chat):
                await asyncio.sleep(3600)
                continue
            try:
                decalage = await asyncio.to_thread(notifications.traiter_reponses, R, decalage)
            except Exception:  # noqa: BLE001
                log.warning("Telegram : réponses illisibles, nouvel essai dans 30 s")
                await asyncio.sleep(30)

    taches = [asyncio.create_task(f()) for f in (ecrire, surveiller, controler_sites, ecouter_telegram)]
    yield
    for t in taches:
        t.cancel()
        with suppress(asyncio.CancelledError):
            await t
    recepteur.vider()
    transport.close()
    transport_cx.close()


app = FastAPI(title="Sentinelle", lifespan=cycle, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=ICI / "static"), name="static")


@app.middleware("http")
async def garde(request: Request, suite):
    """L'interface n'est ouverte qu'au réseau local et à Tailscale ; les agents passent par leur jeton."""
    ip = request.client.host if request.client else ""
    chemin = request.url.path
    if chemin.startswith("/api/agent/") or chemin == "/sante":
        return await suite(request)
    if not securite.ip_autorisee(ip, R):
        return PlainTextResponse("Accès réservé au réseau local.", status_code=403)
    if chemin.startswith("/static/") or chemin in ("/connexion", "/connexion/code", "/manifest.webmanifest", "/sw.js", "/statut"):
        return await suite(request)
    if not securite.session_valide(request.cookies.get(securite.COOKIE), R):
        return RedirectResponse(f"/connexion?suite={quote(str(request.url.path))}", status_code=303)
    if request.method == "POST":
        origine = request.headers.get("origin")
        if origine and origine.split("://", 1)[-1] != request.headers.get("host"):
            return PlainTextResponse("Origine refusée.", status_code=403)
    reponse = await suite(request)
    reponse.headers["Cache-Control"] = "no-store"
    return reponse


@app.middleware("http")
async def entetes(request: Request, suite):
    reponse = await suite(request)
    reponse.headers.setdefault("X-Content-Type-Options", "nosniff")
    reponse.headers.setdefault("X-Frame-Options", "DENY")
    reponse.headers.setdefault("Referrer-Policy", "same-origin")
    return reponse


# ---------- Aides d'affichage ----------

def quand(t: int | None) -> str:
    if not t:
        return "jamais"
    ecart = int(time.time()) - t
    if ecart < 60:
        return "à l’instant"
    if ecart < 3600:
        return f"il y a {ecart // 60} min"
    if ecart < 86400:
        return f"il y a {ecart // 3600} h"
    return datetime.fromtimestamp(t).strftime("%d/%m/%Y %H:%M")


def date_heure(t: int | None) -> str:
    return datetime.fromtimestamp(t).strftime("%d/%m %H:%M:%S") if t else "—"


DRAPEAUX = {p.stem for p in (ICI / "static" / "drapeaux").glob("*.svg")}


def drapeau(pays: str | None) -> str:
    """Petit drapeau en image (hébergée localement, identique sur Windows, Mac et iPhone) ; emoji en secours."""
    if not pays or len(pays) != 2 or not pays.isalpha() or pays.upper() in ("XX", "T1"):
        return ""
    code = pays.lower()
    if code in DRAPEAUX:
        return Markup(f'<img class="drapeau" src="/static/drapeaux/{code}.svg" alt="" title="{code.upper()}" width="20" height="15" loading="lazy">')
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in pays.upper())


def duree(secondes: int | None) -> str:
    """« 5 j 14 h 5 min », « 12 min », « 40 s »."""
    if secondes is None:
        return "—"
    s = int(secondes)
    if s < 60:
        return f"{s} s"
    j, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m = s // 60
    morceaux = [f"{j} j" if j else "", f"{h} h" if h else "", f"{m} min" if m and not j else ""]
    return " ".join(x for x in morceaux if x) or "0 min"


def pct(valeur: float | None, decimales: int = 2) -> str:
    if valeur is None:
        return "—"
    if valeur >= 100:
        return "100 %"
    return f"{valeur:.{decimales}f}".replace(".", ",") + " %"


def courbe(points: list[tuple[int, float]], debut: int, fin: int, largeur: int = 900, hauteur: int = 180) -> dict:
    """Tracé SVG du temps de réponse : ligne, aire, graduations."""
    if not points:
        return {"ligne": "", "aire": "", "graduations": [], "max": 0}
    haut = max(ms for _, ms in points)
    pas = next((p for p in (50, 100, 200, 250, 500, 1000, 2000, 5000) if haut / p <= 4), 10000)
    plafond = max(pas, (int(haut // pas) + 1) * pas)
    g, d, h, b = 46, 8, 10, 22
    def xy(t, ms):
        x = g + (t - debut) / max(1, fin - debut) * (largeur - g - d)
        y = h + (1 - ms / plafond) * (hauteur - h - b)
        return f"{x:.1f},{y:.1f}"
    ligne = "M" + " L".join(xy(t, ms) for t, ms in points)
    aire = ligne + f" L{xy(points[-1][0], 0)} L{xy(points[0][0], 0)} Z"
    graduations = [{"y": h + (1 - v / plafond) * (hauteur - h - b), "texte": f"{v} ms"} for v in range(0, plafond + 1, pas)]
    return {"ligne": ligne, "aire": aire, "graduations": graduations, "max": round(haut), "largeur": largeur, "hauteur": hauteur, "gauche": g}


gabarits.env.filters["jour"] = lambda t: datetime.fromtimestamp(t).strftime("%d/%m/%Y") if t else ""
gabarits.env.filters["duree"] = duree
gabarits.env.filters["date_courte"] = lambda t: datetime.fromtimestamp(t).strftime("%d/%m/%Y") if t else "—"
gabarits.env.filters["pct"] = pct
gabarits.env.globals["courbe"] = courbe
gabarits.env.filters["quand"] = quand
gabarits.env.filters["dh"] = date_heure
gabarits.env.filters["heure"] = lambda t: datetime.fromtimestamp(t).strftime("%H:%M:%S") if t else ""
gabarits.env.filters["drapeau"] = drapeau
gabarits.env.globals["REGLES"] = detection.REGLES


def volume(n: int | float | None) -> str:
    """Volume en unités décimales, comme les fabricants de disques (1 To = 10^12 octets)."""
    if not n:
        return "—"
    return f"{n / 1e12:.1f} To".replace(".", ",") if n >= 1e12 else f"{n / 1e9:.0f} Go"


def octets(n: int | float | None) -> str:
    if not n:
        return "—"
    for unite in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024 or unite == "To":
            return f"{n:.0f} {unite}" if unite in ("o", "Ko") else f"{n:.1f} {unite}".replace(".", ",")
        n /= 1024
    return "—"


gabarits.env.filters["octets"] = octets
gabarits.env.filters["volume"] = volume
gabarits.env.filters["heure_courte"] = lambda t: datetime.fromtimestamp(t).strftime("%H:%M") if t else ""
gabarits.env.globals["probleme_disque"] = serveur.probleme_disque
import math as _math  # noqa: E402
gabarits.env.globals.update(cos=_math.cos, sin=_math.sin)
gabarits.env.filters["zip_list"] = lambda a, b, c: [(x, y, z) for x, y, z in zip(list(a), list(b), c)]
# Version de la feuille de style (date de modification) : le navigateur recharge le CSS après chaque mise à jour.
VERSION = str(int(time.time()))  # change à chaque redémarrage, donc à chaque mise en ligne : l'appli se recharge seule
gabarits.env.globals["VERSION"] = VERSION
gabarits.env.globals["version_css"] = lambda: int((ICI / "static" / "sentinelle.css").stat().st_mtime)
# Présentation seulement : niveau visuel de chaque règle de détection (aucun effet sur la détection).
gabarits.env.globals["GRAVITE"] = {"connexion": "elevee", "scan": "elevee", "rafale": "moyenne", "erreurs": "faible", "limite": "faible"}
gabarits.env.globals["GRAVITE_NOM"] = {"elevee": "Élevée", "moyenne": "Moyenne", "faible": "Faible"}


def page(request: Request, nom: str, **ctx) -> HTMLResponse:
    with db.connexion() as c:
        nb_alertes = c.execute("SELECT COUNT(*) FROM alertes WHERE statut = 'nouvelle'").fetchone()[0]
        surveilles = [dict(l) for l in c.execute("SELECT id, nom FROM sites WHERE url_controle IS NOT NULL ORDER BY nom")]
    for s_ in surveilles:
        s_["statut"] = disponibilite.etat(s_["id"])["statut"]
    alerte_globale = any(s_["statut"] == "panne" for s_ in surveilles)
    return gabarits.TemplateResponse(request, nom, {"nb_alertes": nb_alertes, "chemin": request.url.path, "now_ts": int(time.time()),
                                                    "maintenance": notifications.maintenance_jusqua(),
                                                    "apparence": interface.apparence(),
                                                    "alerte_globale": alerte_globale, "nav_sites": surveilles, "navs": interface.NAVS, "pilules": interface.PILULES, **ctx})


def retour(request: Request, defaut: str = "/") -> str:
    r = request.query_params.get("retour") or defaut
    return r if r.startswith("/") and not r.startswith("//") else defaut


def sites_liste() -> list[dict]:
    with db.connexion() as c:
        return [dict(l) for l in c.execute("SELECT * FROM sites ORDER BY nom")]


# ---------- Connexion ----------

@app.get("/manifest.webmanifest")
def manifeste():
    """Manifeste de l'application installable (icône sur l'écran d'accueil, ouverture en plein écran)."""
    return Response((ICI / "static" / "appli" / "manifest.webmanifest").read_bytes(), media_type="application/manifest+json")


@app.get("/connexion", response_class=HTMLResponse)
def connexion_page(request: Request, suite: str = "/"):
    return gabarits.TemplateResponse(request, "connexion.html", {"suite": suite, "erreur": None, "configure": bool(R.mot_de_passe and R.secret)})


@app.post("/connexion")
def connexion(request: Request, mot_de_passe: str = Form(""), suite: str = Form("/")):
    ip = request.client.host if request.client else ""
    if securite.trop_d_essais(ip):
        erreur = "Trop d’essais. Réessayez dans un quart d’heure."
    elif securite.mot_de_passe_ok(mot_de_passe, R):
        if totp.actif():  # 2e étape : code de l'application Authenticator
            rep = gabarits.TemplateResponse(request, "connexion.html", {"suite": suite, "erreur": None, "configure": True, "etape": "code"})
            rep.set_cookie(securite.ETAPE, securite.creer_etape(R), max_age=securite.DUREE_ETAPE, httponly=True, samesite="strict", secure=R.https)
            return rep
        connexions.enregistrer("sentinelle", "sentinelle", True, "admin", ip, "par mot de passe")
        return _ouvrir_session(suite)
    else:
        securite.noter_echec(ip)
        connexions.enregistrer("sentinelle", "sentinelle", False, "admin", ip, "mot de passe faux")
        time.sleep(0.8)
        erreur = "Mot de passe incorrect."
    return gabarits.TemplateResponse(request, "connexion.html", {"suite": suite, "erreur": erreur, "configure": True}, status_code=401)


def _ouvrir_session(suite: str) -> RedirectResponse:
    cible = suite if suite.startswith("/") and not suite.startswith("//") and not suite.startswith("/connexion") else "/"
    rep = RedirectResponse(cible, status_code=303)
    rep.set_cookie(securite.COOKIE, securite.creer_session(R), max_age=securite.DUREE, httponly=True, samesite="strict", secure=R.https)
    rep.delete_cookie(securite.ETAPE)
    return rep


@app.post("/connexion/code")
def connexion_code(request: Request, code: str = Form(""), suite: str = Form("/")):
    ip = request.client.host if request.client else ""
    if not securite.etape_valide(request.cookies.get(securite.ETAPE), R):
        return RedirectResponse("/connexion", status_code=303)  # mot de passe à retaper (étape expirée)
    if securite.trop_d_essais(ip):
        erreur = "Trop d’essais. Réessayez dans un quart d’heure."
    elif totp.verifier(code):
        connexions.enregistrer("sentinelle", "sentinelle", True, "admin", ip, "avec Authenticator")
        return _ouvrir_session(suite)
    else:
        securite.noter_echec(ip)
        connexions.enregistrer("sentinelle", "sentinelle", False, "admin", ip, "code Authenticator faux")
        time.sleep(0.8)
        erreur = "Code incorrect ou déjà utilisé. Attendez le code suivant de l’application."
    return gabarits.TemplateResponse(request, "connexion.html", {"suite": suite, "erreur": erreur, "configure": True, "etape": "code"}, status_code=401)


# ---------- Sécurité du compte (Authenticator) ----------

@app.get("/securite", response_class=HTMLResponse)
def page_securite(request: Request):
    attente = db.reglage("2fa.attente")
    ctx = {"audit": audit.resume(), "connexions_recentes": connexions.recentes(25), "deux_fa": totp.actif(), "restants": totp.codes_secours_restants(), "codes": None, "erreur": None, "attente": None}
    if attente and not ctx["deux_fa"]:
        ctx["attente"] = {"secret": attente, "lien": totp.lien(attente), "qr": Markup(totp.qr_svg(totp.lien(attente)))}
    return page(request, "securite.html", **ctx)


# ---------- Page d'état (sans connexion : aucune adresse IP ni URL interne, seulement l'état des services) ----------

@app.get("/statut", response_class=HTMLResponse)
def page_statut(request: Request):
    t = int(time.time())
    services = []
    for s in sites_liste():
        if not s.get("url_controle"):
            continue
        e = disponibilite.etat(s["id"])
        pct30, _ = disponibilite.disponibilite(s["id"], t - 30 * 86400)
        pct90, _ = disponibilite.disponibilite(s["id"], t - 90 * 86400)
        rt = disponibilite.temps_reponse(s["id"], t - 86400, points=1)
        services.append({"nom": s["nom"], "etat": e["statut"], "depuis": e["depuis"], "pct30": pct30, "pct90": pct90,
                         "ms": round(rt[0][1]) if rt and rt[0][1] else None, "jours": disponibilite.barres_jours(s["id"], 90),
                         "pannes": [p for p in disponibilite.pannes(s["id"], t - 14 * 86400)]})
    en_panne = [s for s in services if s["etat"] == "panne"]
    incidents = sorted(((s["nom"], p) for s in services for p in s["pannes"]), key=lambda x: -x[1]["debut"])
    return gabarits.TemplateResponse(request, "statut.html", {"services": services, "en_panne": en_panne, "incidents": incidents,
                                                             "maintenant": t})


# ---------- Rapport mensuel (imprimable en PDF) ----------

@app.get("/rapport", response_class=HTMLResponse)
def page_rapport(request: Request, mois: str = ""):
    if not re.fullmatch(r"\d{4}-\d{2}", mois or ""):
        mois = datetime.now().strftime("%Y-%m")
    try:
        d = rapport.obtenir(mois)
    except ValueError:
        return RedirectResponse("/rapport", status_code=303)
    courant = datetime.now().strftime("%Y-%m")
    choix = sorted(set(rapport.archives()) | {courant}, reverse=True)
    return page(request, "rapport.html", r=d, choix=choix)


# ---------- Carte du monde ----------

@app.get("/carte", response_class=HTMLResponse)
def page_carte(request: Request, periode: str = "7j"):
    periode = periode if periode in PERIODES else "7j"
    return page(request, "carte.html", d=carte.donnees(PERIODES[periode][1]), periode=periode, periodes=PERIODES)


# ---------- Recherche globale ----------

PAGES_RECHERCHE = [  # (nom, adresse, icône, mots-clés)
    ("Vue d’ensemble", "/", "vue", "accueil tableau bord widgets"), ("Sites", "/sites", "sites", "disponibilite certificat temps reponse"),
    ("Serveur", "/serveur", "serveur", "proxmox processeur memoire disque temperature gpu carte graphique vm conteneur smart"),
    ("Journal", "/journal", "journal", "visites requetes historique"), ("Alertes", "/alertes", "alertes", "notifications suspect"),
    ("Carte du monde", "/carte", "sites", "pays attaques monde origine"),
    ("Rapport mensuel", "/rapport", "liste", "pdf rapport mois bilan imprimer"),
    ("Liste noire", "/liste-noire", "noire", "bloquer blocage pays reputation spamhaus"),
    ("Connexion et Authenticator", "/securite", "cadenas", "2fa totp codes secours connexions audit mot de passe"),
    ("Réglages", "/reglages", "reglages", "parametres preferences"), ("Apparence", "/reglages#apparence", "vue", "theme clair sombre couleur fond"),
    ("Notifications Telegram", "/reglages#notifications", "cloche", "telegram resume rapport test"),
    ("Seuils d’alerte", "/reglages#seuils", "thermo", "seuil temperature memoire disque"),
    ("Blocage automatique", "/reglages#blocage", "noire", "automatique recidive"),
]


def _sans_accents(t: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", t.lower()) if unicodedata.category(c) != "Mn")


def rechercher(q: str) -> dict:
    q = q.strip()[:80]
    res: dict = {"q": q, "pages": [], "ips": [], "sites": [], "pays": [], "alertes": [], "chemins": [], "total": 0}
    if not q:
        return res
    n = _sans_accents(q)
    res["pages"] = [p for p in PAGES_RECHERCHE if n in _sans_accents(p[0]) or any(m.startswith(n) for m in p[3].split())][:4]
    depuis = int(time.time()) - 30 * 86400
    with db.connexion() as c:
        if re.fullmatch(r"[0-9a-fA-F.:]{2,45}", q) and not re.fullmatch(r"[a-fA-F]+", q):
            res["ips"] = [dict(l) for l in c.execute(
                "SELECT ip, COUNT(*) AS nb, MAX(t) AS derniere, MAX(pays) AS pays FROM requetes WHERE ip LIKE ? AND t > ? "
                "GROUP BY ip ORDER BY derniere DESC LIMIT 6", (q + "%", depuis))]
        motif = f"%{q}%"
        res["sites"] = [dict(l) for l in c.execute("SELECT id, nom, url_controle FROM sites WHERE nom LIKE ? OR url_controle LIKE ? ORDER BY nom LIMIT 5", (motif, motif))]
        res["alertes"] = [dict(l) for l in c.execute(
            "SELECT a.id, a.ip, a.type, a.detail, a.derniere, a.statut, s.nom AS site_nom FROM alertes a LEFT JOIN sites s ON s.id = a.site_id "
            "WHERE a.ip LIKE ? OR a.detail LIKE ? ORDER BY a.derniere DESC LIMIT 5", (q + "%", motif))]
        if q.startswith("/") and len(q) > 1:
            res["chemins"] = [dict(l) for l in c.execute(
                "SELECT uri, COUNT(*) AS nb FROM requetes WHERE uri LIKE ? AND t > ? GROUP BY uri ORDER BY nb DESC LIMIT 5", (q + "%", int(time.time()) - 7 * 86400))]
    codes = [k for k, v in pays.NOMS.items() if _sans_accents(v).startswith(n) or (len(q) == 2 and k == q.upper())]
    res["pays"] = [{"code": k, "nom": pays.NOMS[k]} for k in codes[:4]]
    res["total"] = sum(len(v) for k, v in res.items() if isinstance(v, list))
    return res


@app.get("/recherche", response_class=HTMLResponse)
def recherche(request: Request, q: str = "", partiel: int = 0):
    res = rechercher(q)
    return page(request, "_recherche_resultats.html" if partiel else "recherche.html", r=res)


# ---------- Mode maintenance ----------

@app.post("/maintenance")
def maintenance(request: Request, minutes: int = Form(0)):
    if minutes > 0:
        fin = notifications.demarrer_maintenance(minutes)
        notifications.envoyer(f"🛠️ Maintenance jusqu’à {datetime.fromtimestamp(fin):%H:%M}\nLes alertes sont mises en silence pendant ce temps.", R)
    else:
        notifications.arreter_maintenance()
    return RedirectResponse(retour(request, "/"), status_code=303)


# ---------- Notifications de l'iPhone (Web Push) ----------

@app.get("/sw.js")
def service_worker():
    return FileResponse(ICI / "static" / "sw.js", media_type="text/javascript",
                        headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"})


@app.post("/push/abonner")
async def push_abonner(request: Request):
    try:
        corps = await request.json()
        push.abonner(corps.get("abonnement") or {}, str(corps.get("appareil") or ""))
    except (ValueError, AttributeError):
        return JSONResponse({"ok": False}, status_code=400)
    return {"ok": True}


@app.post("/push/desabonner")
async def push_desabonner(request: Request):
    try:
        push.desabonner(str((await request.json()).get("endpoint") or ""))
    except ValueError:
        return JSONResponse({"ok": False}, status_code=400)
    return {"ok": True}


@app.post("/push/test")
def push_test():
    n = push.envoyer("✅ Sentinelle\nLes alertes arriveront ici, comme celle-ci.", R, "/reglages#notifications")
    return {"ok": n > 0, "envoyes": n}


@app.post("/push/oublier")
def push_oublier(endpoint: str = Form(...)):
    push.desabonner(endpoint)
    return RedirectResponse("/reglages?ok=appareil-push#notifications", status_code=303)


# ---------- Réglages ----------

@app.get("/reglages", response_class=HTMLResponse)
def page_reglages(request: Request, ok: str = ""):
    with db.connexion() as c:
        nb_requetes = c.execute("SELECT COUNT(*) FROM requetes").fetchone()[0]
        plus_ancienne = c.execute("SELECT MIN(t) FROM requetes").fetchone()[0]
    taille = sum(p.stat().st_size for p in Path(R.base).parent.glob(Path(R.base).name + "*") if p.is_file())
    messages = {"apparence": "Apparence enregistrée.", "notifications": "Notifications enregistrées.", "seuils": "Seuils enregistrés.",
                "test": "Message de test envoyé sur Telegram.", "test-echec": "Telegram n’a pas accepté le message : vérifiez le jeton et le chat.",
                "appareil": "Appareil oublié : la prochaine connexion depuis cette adresse sera de nouveau signalée.",
                "appareil-push": "Cet appareil ne recevra plus les notifications."}
    return page(request, "reglages.html", ok=messages.get(ok), themes=interface.THEMES, fonds=interface.FONDS, accents=interface.ACCENTS,
                flous=interface.FLOUS, telegram=bool(R.telegram_jeton and R.telegram_chat),
                resume_actif=db.reglage("notif.resume.actif", "1") == "1", rapport_actif=db.reglage("notif.rapport.actif", "1") == "1",
                seuils=[(k, *v, serveur.seuil(k)) for k, v in serveur.SEUILS.items()], deux_fa=totp.actif(),
                restants=totp.codes_secours_restants(), appareils=connexions.appareils(), proxmox=bool(R.proxmox_url and R.proxmox_jeton),
                nb_requetes=nb_requetes, plus_ancienne=plus_ancienne, taille_base=taille, retention=R.retention_jours,
                auto={k: db.reglage(f"auto.{k}") == "1" for k in detection.REGLES}, sauvegarde=notifications.derniere_sauvegarde(R),
                push_cle=push.cle_publique(R), push_appareils=push.abonnements(),
                telegram_actif=db.reglage("notif.telegram.actif", "1") == "1", push_actif=db.reglage("notif.push.actif", "1") == "1")


@app.post("/reglages/apparence")
def reglages_apparence(theme: str = Form(""), fond: str = Form(""), accent: str = Form(""), flou: str = Form(""),
                       nav_tel: str = Form(""), nav_ordi: str = Form(""), pilule: str = Form(""), pilule_perso: str = Form("")):
    interface.enregistrer_apparence(fond, accent, flou, theme, nav_tel, nav_ordi, pilule, pilule_perso)
    return RedirectResponse("/reglages?ok=apparence#apparence", status_code=303)


@app.post("/reglages/notifications")
def reglages_notifications(resume: str = Form(""), rapport: str = Form(""), telegram: str = Form(""), iphone: str = Form("")):
    db.ecrire_reglage("notif.telegram.actif", "1" if telegram else "0")
    db.ecrire_reglage("notif.push.actif", "1" if iphone else "0")
    db.ecrire_reglage("notif.resume.actif", "1" if resume else "0")
    db.ecrire_reglage("notif.rapport.actif", "1" if rapport else "0")
    return RedirectResponse("/reglages?ok=notifications#notifications", status_code=303)


@app.post("/reglages/telegram-test")
def reglages_telegram_test():
    envoye = notifications.envoyer_telegram("✅ Sentinelle : message de test. Les alertes arriveront ici.", R)
    return RedirectResponse(f"/reglages?ok={'test' if envoye else 'test-echec'}#notifications", status_code=303)


@app.post("/reglages/seuils")
async def reglages_seuils(request: Request):
    formulaire = await request.form()
    serveur.enregistrer_seuils({k: str(formulaire.get(k, "")) for k in serveur.SEUILS})
    return RedirectResponse("/reglages?ok=seuils#seuils", status_code=303)


@app.post("/reglages/appareil/oublier")
def reglages_oublier(machine: str = Form(...), service: str = Form(...), compte: str = Form(...), ip: str = Form(...)):
    connexions.oublier_appareil(machine, service, compte, ip)
    return RedirectResponse("/reglages?ok=appareil#securite", status_code=303)


# ---------- Personnalisation de l'interface (mode édition) ----------

@app.post("/interface/disposition")
async def interface_disposition(request: Request):
    try:
        corps = await request.json()
        d = interface.enregistrer_disposition(str(corps.get("format")), corps.get("widgets"))
    except (ValueError, AttributeError):
        return JSONResponse({"ok": False}, status_code=400)
    return {"ok": True, "widgets": d}


@app.post("/interface/apparence")
def interface_apparence(fond: str = Form(""), accent: str = Form(""), flou: str = Form(""), theme: str = Form("")):
    return {"ok": True, "apparence": interface.enregistrer_apparence(fond, accent, flou, theme)}


@app.post("/interface/fond")
async def interface_fond(image: UploadFile = File(...)):
    try:
        nom = interface.enregistrer_fond(await image.read(interface.TAILLE_MAX + 1))
    except ValueError as e:
        return JSONResponse({"ok": False, "erreur": str(e)}, status_code=400)
    return {"ok": True, "image": nom}


@app.post("/interface/reinitialiser")
def interface_reinitialiser():
    interface.reinitialiser()
    return RedirectResponse("/", status_code=303)


@app.get("/fond/{nom}")
def fond_image(nom: str):
    p = interface.chemin_fond(nom)
    if not p:
        return PlainTextResponse("Introuvable.", status_code=404)
    return FileResponse(p, headers={"Cache-Control": "private, max-age=86400"})


@app.post("/audit/lancer")
async def audit_lancer():
    """Lance l'audit tout de suite (en arrière-plan) ; le résultat arrive sur Telegram et sur cette page."""
    async def tache():
        for m in await asyncio.to_thread(audit.executer, R):
            await asyncio.to_thread(notifications.envoyer, m, R)
    asyncio.get_running_loop().create_task(tache())
    return RedirectResponse("/securite?audit=lance#audit", status_code=303)


@app.post("/securite/preparer")
def securite_preparer():
    if not totp.actif():
        totp.preparer()
    return RedirectResponse("/securite", status_code=303)


@app.post("/securite/activer", response_class=HTMLResponse)
def securite_activer(request: Request, code: str = Form("")):
    codes = totp.activer(code)
    if codes is None:
        attente = db.reglage("2fa.attente")
        return page(request, "securite.html", deux_fa=False, restants=0, codes=None, erreur="Code incorrect : vérifiez l’heure du téléphone et tapez le code affiché maintenant.",
                    attente={"secret": attente, "lien": totp.lien(attente), "qr": Markup(totp.qr_svg(totp.lien(attente)))} if attente else None)
    return page(request, "securite.html", deux_fa=True, restants=len(codes), codes=codes, erreur=None, attente=None)


@app.post("/securite/secours", response_class=HTMLResponse)
def securite_secours(request: Request, code: str = Form("")):
    if not totp.actif() or not totp.verifier(code):
        return page(request, "securite.html", deux_fa=totp.actif(), restants=totp.codes_secours_restants(), codes=None, attente=None, erreur="Code incorrect.")
    codes = totp.nouveaux_codes_secours()
    return page(request, "securite.html", deux_fa=True, restants=len(codes), codes=codes, erreur=None, attente=None)


@app.post("/securite/desactiver", response_class=HTMLResponse)
def securite_desactiver(request: Request, code: str = Form("")):
    if totp.actif() and not totp.verifier(code):
        return page(request, "securite.html", deux_fa=True, restants=totp.codes_secours_restants(), codes=None, attente=None, erreur="Code incorrect : la double authentification reste active.")
    totp.desactiver()
    return RedirectResponse("/securite", status_code=303)


@app.post("/deconnexion")
def deconnexion():
    rep = RedirectResponse("/connexion", status_code=303)
    rep.delete_cookie(securite.COOKIE)
    return rep


# ---------- Vue d'ensemble ----------

@app.get("/", response_class=HTMLResponse)
def accueil(request: Request):
    maintenant = int(time.time())
    debut = maintenant - 86400
    with db.connexion() as c:
        sites = []
        for s in c.execute("SELECT * FROM sites ORDER BY nom").fetchall():
            st = c.execute(
                """SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS ips,
                          SUM(statut BETWEEN 400 AND 499) AS e4, SUM(statut >= 500) AS e5, SUM(statut = 403) AS refus
                   FROM requetes WHERE site_id = ? AND t > ?""",
                (s["id"], debut),
            ).fetchone()
            heures = [0] * 24
            for l in c.execute("SELECT (t - ?) / 3600 AS h, COUNT(*) AS n FROM requetes WHERE site_id = ? AND t > ? GROUP BY h", (debut, s["id"], debut)):
                if 0 <= l["h"] < 24:
                    heures[int(l["h"])] = l["n"]
            sites.append({**dict(s), **{k: st[k] or 0 for k in ("n", "ips", "e4", "e5", "refus")}, "heures": heures})
        alertes = [dict(l) for l in c.execute(
            "SELECT a.*, s.nom AS site_nom FROM alertes a LEFT JOIN sites s ON s.id = a.site_id WHERE statut = 'nouvelle' ORDER BY derniere DESC LIMIT 8"
        )]
        top = [dict(l) for l in c.execute(
            """SELECT ip, COUNT(*) AS n, COUNT(DISTINCT site_id) AS nsites, SUM(statut BETWEEN 400 AND 499) AS e4, MAX(pays) AS pays, MAX(t) AS dernier
               FROM requetes WHERE t > ? GROUP BY ip ORDER BY n DESC LIMIT 12""",
            (debut,),
        )]
    for s in sites:  # hors de la connexion ci-dessus
        s["dispo24"], s["nb_controles"] = disponibilite.disponibilite(s["id"], debut)
        s["etat"] = disponibilite.etat(s["id"])
        s["barres"] = disponibilite.barres(s["id"], 24)
    bloquees = {e["cible"] for e in listes.actives()}
    resume = {
        "en_ligne": sum(1 for s in sites if s["etat"]["statut"] == "ok"),
        "en_panne": sum(1 for s in sites if s["etat"]["statut"] == "panne"),
        "requetes": sum(s["n"] for s in sites),
        "bloquees": len(bloquees),
    }
    # Widgets de la vue d'ensemble (lecture seule, mêmes données que les autres pages).
    with db.connexion() as c:
        blocages_jour = [dict(l) for l in c.execute(
            "SELECT cible, note, source, cree_le, expire_le FROM liste_noire WHERE cree_le > ? ORDER BY cree_le DESC LIMIT 5", (debut,))]
        nb_blocages_jour = c.execute("SELECT COUNT(*) FROM liste_noire WHERE cree_le > ?", (debut,)).fetchone()[0]
        importantes = c.execute("SELECT COUNT(*) FROM alertes WHERE statut = 'nouvelle' AND type IN ('scan', 'connexion')").fetchone()[0]
        recentes = [dict(l) for l in c.execute(
            "SELECT r.t, r.ip, r.methode, r.uri, r.statut, r.pays, s.nom AS site_nom FROM requetes r JOIN sites s ON s.id = r.site_id ORDER BY r.t DESC LIMIT 8")]
    # Séries heure par heure (24 dernières heures) pour les graphiques de la Vue d'ensemble — données réelles.
    def par_heure(sql: str, debut_serie: int) -> list[float]:
        v = [0.0] * 24
        with db.connexion() as c:
            for l in c.execute(sql, (debut_serie, debut_serie, debut_serie + 86400)):
                if l[0] is not None and 0 <= int(l[0]) < 24:
                    v[int(l[0])] = float(l[1] or 0)
        return v
    series = {
        "trafic": par_heure("SELECT (t - ?) / 3600, COUNT(*) FROM requetes WHERE t > ? AND t <= ? GROUP BY 1", debut),
        "trafic_hier": par_heure("SELECT (t - ?) / 3600, COUNT(*) FROM requetes WHERE t > ? AND t <= ? GROUP BY 1", debut - 86400),
        "temps": par_heure("SELECT (t - ?) / 3600, AVG(duree_ms) FROM controles WHERE ok = 1 AND t > ? AND t <= ? GROUP BY 1", debut),
        "alertes": par_heure("SELECT (premiere - ?) / 3600, COUNT(*) FROM alertes WHERE premiere > ? AND premiere <= ? GROUP BY 1", debut),
        "debut": debut,
    }
    with db.connexion() as c:
        pays_visites = [dict(l) for l in c.execute(
            "SELECT pays, COUNT(DISTINCT ip) AS ips FROM requetes WHERE t > ? AND pays IS NOT NULL AND pays != '' GROUP BY pays ORDER BY ips DESC LIMIT 5", (debut,))]
    temps = [s["etat"]["dernier"]["duree_ms"] for s in sites if s["etat"].get("dernier") and s["etat"]["dernier"].get("duree_ms")]
    dispos = [s["dispo24"] for s in sites if s["dispo24"] is not None]
    resume.update({
        "temps_moyen": round(sum(temps) / len(temps)) if temps else None,
        "dispo_globale": sum(dispos) / len(dispos) if dispos else None,
        "blocages_jour": nb_blocages_jour,
        "importantes": importantes,
        "pays_bloques": len(pays.liste()),
        "reputation": sum(reputation.resume()["sources"].values()),
    })
    # Carte de chaleur : requêtes suspectes (erreurs 4xx/5xx = scans/attaques) par jour de semaine et par heure, sur 30 jours.
    jours_ch = ["Lun", "Mar", "Mer", "Jeu", "Ven", "Sam", "Dim"]
    grille_ch = [[0] * 24 for _ in range(7)]
    with db.connexion() as c:
        for l in c.execute(
            "SELECT CAST(strftime('%w', t, 'unixepoch', 'localtime') AS INTEGER) AS j, "
            "CAST(strftime('%H', t, 'unixepoch', 'localtime') AS INTEGER) AS h, COUNT(*) AS n "
            "FROM requetes WHERE t > ? AND statut >= 400 GROUP BY j, h", (maintenant - 30 * 86400,)):
            if l["j"] is None or l["h"] is None:
                continue
            grille_ch[(l["j"] + 6) % 7][l["h"]] += l["n"]
    chaleur = {"jours": jours_ch, "grille": grille_ch,
               "max": max((max(r) for r in grille_ch), default=0),
               "total": sum(sum(r) for r in grille_ch)}
    dispositions = {f: interface.disposition(f) for f in interface.FORMATS}
    return page(request, "accueil.html", sites=sites, alertes=alertes, top=top, bloquees=bloquees, resume=resume, chaleur=chaleur,
                dispositions=dispositions, catalogue=interface.WIDGETS, fonds=interface.FONDS, accents=interface.ACCENTS,
                flous=interface.FLOUS, audit_dernier=audit.resume(), connexions_recentes=connexions.recentes(6),
                series=series, pays_visites=pays_visites, carte_jour=carte.donnees(86400), themes=interface.THEMES,
                srv=serveur.releve_recent(R), blocages_jour=blocages_jour, recentes=recentes,
                seuils=(serveur.seuil("memoire"), serveur.seuil("disque"), serveur.seuil("temperature")))


# ---------- Détail d'un site ----------

@app.get("/site/{site_id}", response_class=HTMLResponse)
def detail_site(request: Request, site_id: int, periode: str = "24h"):
    maintenant = int(time.time())
    with db.connexion() as c:
        s = c.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
        if not s:
            return page(request, "message.html", titre="Site introuvable", texte="Ce site n’existe pas (ou plus).")
        s = dict(s)
        trafic = dict(c.execute(
            """SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS ips, SUM(statut BETWEEN 400 AND 499) AS e4, SUM(statut >= 500) AS e5, SUM(statut = 403) AS refus
               FROM requetes WHERE site_id = ? AND t > ?""", (site_id, maintenant - 86400)).fetchone())
        pages = [dict(l) for l in c.execute(
            "SELECT uri, COUNT(*) AS n FROM requetes WHERE site_id = ? AND t > ? AND statut < 400 GROUP BY uri ORDER BY n DESC LIMIT 8", (site_id, maintenant - 86400))]
        pays = [dict(l) for l in c.execute(
            "SELECT pays, COUNT(DISTINCT ip) AS ips FROM requetes WHERE site_id = ? AND t > ? AND pays IS NOT NULL GROUP BY pays ORDER BY ips DESC LIMIT 6", (site_id, maintenant - 86400))]
        alertes = [dict(l) for l in c.execute(
            "SELECT * FROM alertes WHERE site_id = ? ORDER BY derniere DESC LIMIT 6", (site_id,))]
    secondes = {"24h": 86400, "7j": 7 * 86400, "30j": 30 * 86400}.get(periode, 86400)
    stats = {cle: disponibilite.disponibilite(site_id, maintenant - d) for cle, d in (("24h", 86400), ("7j", 7 * 86400), ("30j", 30 * 86400), ("90j", 90 * 86400))}
    pannes = {cle: [p for p in disponibilite.pannes(site_id, maintenant - d)] for cle, d in (("24h", 86400), ("7j", 7 * 86400), ("30j", 30 * 86400), ("90j", 90 * 86400))}
    courbe = disponibilite.temps_reponse(site_id, maintenant - secondes)
    return page(request, "site.html", s=s, etat=disponibilite.etat(site_id), barres=disponibilite.barres(site_id, 24), stats=stats, pannes=pannes,
                courbe_points=courbe, periode=periode, trafic={k: v or 0 for k, v in trafic.items()}, pages_vues=pages, pays=pays, alertes=alertes,
                debut_courbe=maintenant - secondes, fin_courbe=maintenant)


# ---------- Journal ----------

def jour_lisible(t: int) -> str:
    j = datetime.fromtimestamp(t).date()
    aujourdhui = datetime.now().date()
    ecart = (aujourdhui - j).days
    if ecart == 0:
        return "Aujourd’hui"
    if ecart == 1:
        return "Hier"
    jours = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]
    mois = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"]
    return f"{jours[j.weekday()].capitalize()} {j.day} {mois[j.month - 1]}"


# Genres du journal : (libellé, condition SQL). « bloquees » est calculé à part (adresses de la liste noire).
GENRES_JOURNAL = {
    "tout": ("Tout", "1 = 1"),
    "visites": ("Visites", "r.statut < 400"),
    "refusees": ("Refusées", "r.statut = 403"),
    "erreurs": ("Erreurs", "r.statut >= 400 AND r.statut < 500 AND r.statut != 403"),
    "pannes": ("Pannes", "r.statut >= 500"),
    "bloquees": ("Bloquées", None),
}
PERIODES = {"1h": ("1 h", 3600), "24h": ("24 h", 86400), "7j": ("7 jours", 7 * 86400), "30j": ("30 jours", 30 * 86400)}


@app.get("/journal", response_class=HTMLResponse)
def journal(request: Request, genre: str = "tout", site: str = "", ip: str = "", chemin: str = "", pays: str = "", periode: str = "24h",
            page_n: int = 1, statut: str = ""):
    genre = {"4": "erreurs", "403": "refusees", "5": "pannes", "2": "visites", "3": "visites"}.get(statut, genre)  # anciens liens
    genre = genre if genre in GENRES_JOURNAL else "tout"
    periode = periode if periode in PERIODES else "24h"
    conditions, valeurs = ["r.t > ?"], [int(time.time()) - PERIODES[periode][1]]
    if site.isdigit():
        conditions.append("r.site_id = ?")
        valeurs.append(int(site))
    if ip.strip():
        conditions.append("r.ip = ?")
        valeurs.append(ip.strip())
    if chemin.strip():
        conditions.append("r.uri LIKE ?")
        valeurs.append(f"%{chemin.strip()}%")
    if len(pays.strip()) == 2:
        conditions.append("r.pays = ?")
        valeurs.append(pays.strip().upper())
    bloquees = sorted({e["cible"] for e in listes.actives()})
    ips_bloquees = [b for b in bloquees if "/" not in b] or [""]
    marques = ",".join("?" * len(ips_bloquees))
    base_where = " AND ".join(conditions)
    genre_sql = f"r.ip IN ({marques})" if genre == "bloquees" else GENRES_JOURNAL[genre][1]
    genre_val = ips_bloquees if genre == "bloquees" else []
    where = f"{base_where} AND {genre_sql}"
    par_page = 120
    page_n = max(1, page_n)
    with db.connexion() as c:
        sommes = ", ".join(f"SUM(CASE WHEN {w} THEN 1 ELSE 0 END)" for k, (_, w) in GENRES_JOURNAL.items() if w)
        ligne = c.execute(f"SELECT {sommes}, SUM(CASE WHEN r.ip IN ({marques}) THEN 1 ELSE 0 END) FROM requetes r WHERE {base_where}",
                          [*ips_bloquees, *valeurs]).fetchone()
        comptes = dict(zip(list(GENRES_JOURNAL), [v or 0 for v in ligne]))
        lignes = [dict(l) for l in c.execute(
            f"SELECT r.*, s.nom AS site_nom FROM requetes r JOIN sites s ON s.id = r.site_id WHERE {where} ORDER BY r.t DESC, r.id DESC LIMIT ? OFFSET ?",
            [*valeurs, *genre_val, par_page + 1, (page_n - 1) * par_page],
        )]
    suite = len(lignes) > par_page
    lignes = lignes[:par_page]
    groupes: list[tuple[str, list[dict]]] = []
    for l in lignes:
        l["nav"], l["nav_genre"] = navigateurs.resume(l.get("ua"))
        j = jour_lisible(l["t"])
        if not groupes or groupes[-1][0] != j:
            groupes.append((j, []))
        groupes[-1][1].append(l)
    filtres = {"genre": genre, "site": site, "ip": ip, "chemin": chemin, "pays": pays, "periode": periode}
    lien = lambda **k: "/journal?" + urlencode({kk: vv for kk, vv in {**filtres, **k}.items() if vv})  # noqa: E731
    avances = bool(site or ip.strip() or chemin.strip() or pays.strip())
    return page(request, "journal.html", groupes=groupes, comptes=comptes, genres=GENRES_JOURNAL, periodes=PERIODES, filtres=filtres,
                sites=sites_liste(), page_n=page_n, suite=suite, lien=lien, avances=avances, bloquees=set(bloquees))


# ---------- Fiche d'une IP ----------

@app.get("/ip/{ip}", response_class=HTMLResponse)
def fiche_ip(request: Request, ip: str):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return page(request, "message.html", titre="Adresse invalide", texte=f"« {ip} » n’est pas une adresse IP.")
    with db.connexion() as c:
        resume = dict(c.execute("SELECT COUNT(*) AS n, MIN(t) AS premiere, MAX(t) AS derniere, MAX(pays) AS pays FROM requetes WHERE ip = ?", (ip,)).fetchone())
        par_site = [dict(l) for l in c.execute(
            "SELECT s.nom, COUNT(*) AS n, SUM(statut BETWEEN 400 AND 499) AS e4, MAX(r.t) AS dernier FROM requetes r JOIN sites s ON s.id = r.site_id WHERE ip = ? GROUP BY s.id ORDER BY n DESC",
            (ip,),
        )]
        recentes = [dict(l) for l in c.execute(
            "SELECT r.*, s.nom AS site_nom FROM requetes r JOIN sites s ON s.id = r.site_id WHERE ip = ? ORDER BY t DESC LIMIT 60", (ip,)
        )]
        alertes = [dict(l) for l in c.execute(
            "SELECT a.*, s.nom AS site_nom FROM alertes a LEFT JOIN sites s ON s.id = a.site_id WHERE ip = ? ORDER BY derniere DESC LIMIT 20", (ip,)
        )]
    protegee = any(ipaddress.ip_address(ip) in n for n in R.reseaux_proteges if n.version == ipaddress.ip_address(ip).version)
    return page(request, "ip.html", ip=ip, resume=resume, par_site=par_site, recentes=recentes, alertes=alertes,
                blocages=listes.bloquee(ip), sites=sites_liste(), protegee=protegee)


# ---------- Bloquer / débloquer ----------

DUREES = {"1h": 3600, "24h": 86400, "7j": 7 * 86400, "30j": 30 * 86400, "definitif": None}


@app.post("/bloquer")
def bloquer(request: Request, cible: str = Form(...), duree: str = Form("24h"), site_id: str = Form(""), note: str = Form("")):
    try:
        listes.bloquer(cible, R, int(site_id) if site_id.isdigit() else None, DUREES.get(duree, 86400), note.strip())
    except listes.Refus as e:
        return page(request, "message.html", titre="Blocage refusé", texte=str(e), retour=retour(request))
    return RedirectResponse(retour(request, "/liste-noire"), status_code=303)


@app.post("/liste-noire/{entree}/supprimer")
def debloquer(request: Request, entree: int):
    listes.debloquer(entree)
    return RedirectResponse(retour(request, "/liste-noire"), status_code=303)


@app.get("/liste-noire", response_class=HTMLResponse)
def liste_noire(request: Request):
    return page(request, "liste_noire.html", entrees=listes.actives(), sites=sites_liste(), maintenant=int(time.time()),
                pays_bloques=pays.liste(), pays_stats=pays.statistiques(), pays_noms=sorted(pays.NOMS.items(), key=lambda x: x[1]),
                pays_sensibles=pays.SENSIBLES, rep=reputation.resume())


@app.post("/reputation")
def reglage_reputation(actif: str = Form("0")):
    db.ecrire_reglage("reputation.actif", "1" if actif == "1" else "0")
    return RedirectResponse("/liste-noire#reputation", status_code=303)


@app.get("/serveur", response_class=HTMLResponse)
def page_serveur(request: Request, partiel: int = 0, historique: str = "24h"):
    d = serveur.releve_recent(R) or None
    ctx = {"d": d, "seuils": (serveur.seuil("memoire"), serveur.seuil("disque"), serveur.seuil("temperature"))}
    if partiel == 2:  # widget serveur de la vue d'ensemble
        return gabarits.TemplateResponse(request, "_serveur_widget.html", {**ctx, "srv": d})
    if partiel:  # seulement la partie mesurée, pour l'actualisation en direct
        return gabarits.TemplateResponse(request, "_serveur_vivant.html", ctx)
    heures = 168 if historique == "7j" else 24
    return page(request, "serveur.html", hist=serveur.historique(heures), historique=historique, maj=serveur.mises_a_jour(),
                sauv=sauvegardes.etat(), **ctx)


@app.post("/pays/bloquer")
def bloquer_pays(request: Request, code: str = Form(""), site_id: str = Form(""), note: str = Form(""), confirme: str = Form("")):
    try:
        pays.bloquer(code, int(site_id) if site_id.isdigit() else None, note.strip(), confirme == "oui")
    except pays.Refus as e:
        return page(request, "message.html", titre="Blocage refusé", texte=str(e), retour="/liste-noire")
    return RedirectResponse("/liste-noire#pays", status_code=303)


@app.post("/pays/{entree}/supprimer")
def debloquer_pays(entree: int):
    pays.debloquer(entree)
    return RedirectResponse("/liste-noire#pays", status_code=303)


# ---------- Alertes ----------

FILTRES_ALERTES = {
    "nouvelles": ("En attente", "a.statut = 'nouvelle'"),
    "importantes": ("Importantes", "a.statut = 'nouvelle' AND a.type IN ('scan', 'connexion')"),
    "bloquees": ("Bloquées", "a.statut = 'bloquee'"),
    "lues": ("Lues", "a.statut = 'ignoree'"),
    "toutes": ("Toutes", "1 = 1"),
}


@app.get("/alertes", response_class=HTMLResponse)
def alertes(request: Request, voir: str = "nouvelles"):
    voir = voir if voir in FILTRES_ALERTES else "nouvelles"
    with db.connexion() as c:
        lignes = [dict(l) for l in c.execute(
            "SELECT a.*, s.nom AS site_nom, (SELECT pays FROM requetes r WHERE r.ip = a.ip AND pays IS NOT NULL AND pays != '' ORDER BY r.t DESC LIMIT 1) AS pays "
            f"FROM alertes a LEFT JOIN sites s ON s.id = a.site_id WHERE {FILTRES_ALERTES[voir][1]} ORDER BY a.derniere DESC LIMIT 300")]
        comptes = {k: c.execute(f"SELECT COUNT(*) FROM alertes a WHERE {w}").fetchone()[0] for k, (_, w) in FILTRES_ALERTES.items()}
    groupes: list[tuple[str, list[dict]]] = []
    for l in lignes:
        j = jour_lisible(l["derniere"])
        if not groupes or groupes[-1][0] != j:
            groupes.append((j, []))
        groupes[-1][1].append(l)
    auto = {k: db.reglage(f"auto.{k}") == "1" for k in detection.REGLES}
    return page(request, "alertes.html", lignes=lignes, groupes=groupes, voir=voir, filtres=FILTRES_ALERTES, comptes=comptes, auto=auto,
                bloquees={e["cible"] for e in listes.actives()})


@app.post("/alertes/{alerte}/ignorer")
def ignorer(request: Request, alerte: int):
    with db.connexion() as c:
        c.execute("UPDATE alertes SET statut = 'ignoree' WHERE id = ?", (alerte,))
    return RedirectResponse(retour(request, "/alertes"), status_code=303)


@app.post("/alertes/tout-ignorer")
def tout_ignorer():
    with db.connexion() as c:
        c.execute("UPDATE alertes SET statut = 'ignoree' WHERE statut = 'nouvelle'")
    return RedirectResponse("/alertes", status_code=303)


# ---------- Actions rapides des alertes (gestes du téléphone et bandeau « Annuler ») : réponses JSON ----------

@app.post("/api/ui/alertes/{alerte}/lu")
def ui_alerte_lue(alerte: int):
    with db.connexion() as c:
        l = c.execute("SELECT statut FROM alertes WHERE id = ?", (alerte,)).fetchone()
        if not l:
            return JSONResponse({"ok": False}, status_code=404)
        c.execute("UPDATE alertes SET statut = 'ignoree' WHERE id = ?", (alerte,))
    return {"ok": True, "ancien": l["statut"]}


@app.post("/api/ui/alertes/restaurer")
async def ui_alertes_restaurer(request: Request):
    """Annuler : remet des alertes dans l'état donné ({"ids": [...], "statut": "nouvelle"})."""
    corps = await request.json()
    statut = corps.get("statut") if corps.get("statut") in ("nouvelle", "ignoree", "bloquee") else "nouvelle"
    ids = [int(i) for i in corps.get("ids") or [] if str(i).isdigit()][:2000]
    with db.connexion() as c:
        c.executemany("UPDATE alertes SET statut = ? WHERE id = ?", [(statut, i) for i in ids])
    return {"ok": True, "n": len(ids)}


@app.post("/api/ui/alertes/tout-lu")
def ui_tout_lu():
    with db.connexion() as c:
        ids = [l[0] for l in c.execute("SELECT id FROM alertes WHERE statut = 'nouvelle'")]
        c.execute("UPDATE alertes SET statut = 'ignoree' WHERE statut = 'nouvelle'")
    return {"ok": True, "ids": ids}


@app.post("/api/ui/alertes/{alerte}/bloquer")
def ui_alerte_bloquer(alerte: int):
    """Bloque l'adresse de l'alerte 7 jours ; renvoie de quoi annuler (entrée de liste noire, alertes changées)."""
    with db.connexion() as c:
        a = c.execute("SELECT ip, type, detail FROM alertes WHERE id = ?", (alerte,)).fetchone()
        if not a:
            return JSONResponse({"ok": False}, status_code=404)
        avant = [l[0] for l in c.execute("SELECT id FROM alertes WHERE ip = ? AND statut = 'nouvelle'", (a["ip"],))]
    try:
        entree = listes.bloquer(a["ip"], R, None, 7 * 86400, f"{detection.REGLES.get(a['type'], a['type'])} : {a['detail']}"[:300])
    except listes.Refus as e:
        return JSONResponse({"ok": False, "erreur": str(e)}, status_code=400)
    with db.connexion() as c:
        c.execute("UPDATE alertes SET statut = 'bloquee' WHERE id = ?", (alerte,))
    return {"ok": True, "ip": a["ip"], "entree": entree, "alertes": sorted(set(avant) | {alerte})}


@app.post("/api/ui/annuler-blocage")
async def ui_annuler_blocage(request: Request):
    corps = await request.json()
    entree = int(corps.get("entree") or 0)
    ids = [int(i) for i in corps.get("alertes") or [] if str(i).isdigit()][:2000]
    if entree:
        listes.debloquer(entree)
    with db.connexion() as c:
        c.executemany("UPDATE alertes SET statut = 'nouvelle' WHERE id = ? AND statut = 'bloquee'", [(i,) for i in ids])
    return {"ok": True}


@app.post("/alertes/automatique")
async def automatique(request: Request):
    donnees = await request.form()
    for k in detection.REGLES:
        db.ecrire_reglage(f"auto.{k}", "1" if donnees.get(k) == "1" else "0")
    return RedirectResponse(retour(request, "/alertes"), status_code=303)


# ---------- Sites ----------

@app.get("/sites", response_class=HTMLResponse)
def sites(request: Request):
    return page(request, "sites.html", sites=_avec_etat(sites_liste()), nouveau=None)


def _avec_etat(sites: list[dict]) -> list[dict]:
    """Ajoute l'état et la disponibilité 24 h à chaque site (pour les tuiles)."""
    debut = int(time.time()) - 86400
    for s in sites:
        s["etat"] = disponibilite.etat(s["id"])
        s["dispo24"] = disponibilite.disponibilite(s["id"], debut)[0]
    return sites


def url_propre(url: str) -> str | None:
    url = url.strip()
    if not url:
        return None
    return url[:300] if re.match(r"^https?://[^\s/$.?#].[^\s]*$", url) else None


@app.post("/sites", response_class=HTMLResponse)
def ajouter_site(request: Request, nom: str = Form(...), cle: str = Form(...), ip_source: str = Form(""), chemin_connexion: str = Form(""), url_controle: str = Form("")):
    cle = cle.strip().lower()
    erreur = None
    if not CLE_SITE.match(cle):
        erreur = "Identifiant : lettres minuscules, chiffres, tirets (2 à 31 caractères)."
    ip_source = ip_source.strip()
    if ip_source:
        try:
            ipaddress.ip_address(ip_source)
        except ValueError:
            erreur = "Adresse IP du site invalide."
    if erreur:
        return page(request, "sites.html", sites=_avec_etat(sites_liste()), nouveau=None, erreur=erreur)
    jeton, empreinte = securite.nouveau_jeton()
    try:
        with db.connexion() as c:
            c.execute(
                "INSERT INTO sites (cle, nom, ip_source, chemin_connexion, jeton_hash, cree_le, url_controle) VALUES (?,?,?,?,?,?,?)",
                (cle, nom.strip()[:80] or cle, ip_source or None, chemin_connexion.strip()[:100] or None, empreinte, int(time.time()), url_propre(url_controle)),
            )
    except Exception:  # noqa: BLE001
        return page(request, "sites.html", sites=_avec_etat(sites_liste()), nouveau=None, erreur="Cet identifiant est déjà utilisé.")
    return page(request, "sites.html", sites=_avec_etat(sites_liste()), nouveau={"cle": cle, "jeton": jeton, "hote": request.headers.get("host", "")})


@app.post("/sites/{site}/modifier")
def modifier_site(site: int, nom: str = Form(...), ip_source: str = Form(""), chemin_connexion: str = Form(""), url_controle: str = Form("")):
    ip_source = ip_source.strip()
    if ip_source:
        try:
            ipaddress.ip_address(ip_source)
        except ValueError:
            ip_source = ""
    with db.connexion() as c:
        c.execute("UPDATE sites SET nom = ?, ip_source = ?, chemin_connexion = ?, url_controle = ?, ssl_verifie = NULL WHERE id = ?",
                  (nom.strip()[:80], ip_source or None, chemin_connexion.strip()[:100] or None, url_propre(url_controle), site))
    return RedirectResponse("/sites", status_code=303)


@app.post("/sites/{site}/jeton", response_class=HTMLResponse)
def nouveau_jeton(request: Request, site: int):
    jeton, empreinte = securite.nouveau_jeton()
    with db.connexion() as c:
        c.execute("UPDATE sites SET jeton_hash = ? WHERE id = ?", (empreinte, site))
        cle = c.execute("SELECT cle FROM sites WHERE id = ?", (site,)).fetchone()["cle"]
    return page(request, "sites.html", sites=_avec_etat(sites_liste()), nouveau={"cle": cle, "jeton": jeton, "hote": request.headers.get("host", ""), "renouvele": True})


@app.post("/sites/{site}/supprimer")
def supprimer_site(site: int):
    with db.connexion() as c:
        c.execute("DELETE FROM sites WHERE id = ?", (site,))
    return RedirectResponse("/sites", status_code=303)


# ---------- API des agents ----------

def _site_agent(request: Request) -> int | PlainTextResponse:
    """Identifie l'agent : « Authorization: Bearer <cle>:<jeton> »."""
    entete = request.headers.get("authorization", "")
    if not entete.startswith("Bearer ") or ":" not in entete:
        return PlainTextResponse("Jeton manquant.", status_code=401)
    cle, jeton = entete[7:].split(":", 1)
    with db.connexion() as c:
        s = c.execute("SELECT id, jeton_hash FROM sites WHERE cle = ?", (cle,)).fetchone()
        if not s or not securite.jeton_ok(jeton, s["jeton_hash"]):
            return PlainTextResponse("Jeton refusé.", status_code=403)
        c.execute("UPDATE sites SET derniere_synchro = ? WHERE id = ?", (int(time.time()), s["id"]))
    return s["id"]


@app.get("/api/agent/liste-noire")
def api_liste_noire(request: Request):
    s = _site_agent(request)
    if not isinstance(s, int):
        return s
    return Response(listes.pour_nginx(s), media_type="text/plain; charset=utf-8")


@app.get("/api/agent/pays")
def api_pays(request: Request):
    s = _site_agent(request)
    if not isinstance(s, int):
        return s
    return Response(pays.pour_nginx(s), media_type="text/plain; charset=utf-8")


@app.exception_handler(404)
async def introuvable(request: Request, exc):
    """Page introuvable : vraie page illustrée pour une personne connectée, texte court sinon."""
    if securite.session_valide(request.cookies.get(securite.COOKIE), R) and request.method == "GET":
        rep = page(request, "introuvable.html")
        rep.status_code = 404
        return rep
    return PlainTextResponse("Introuvable.", status_code=404)


@app.get("/sante")
def sante():
    return {"ok": True, "version": VERSION}
