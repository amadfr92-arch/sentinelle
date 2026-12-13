import json
import time

import pytest
from fastapi.testclient import TestClient

from app import db, detection, journaux, listes, securite
from app.config import reglages
from app.main import app

R = reglages()


def creer_site(cle="rayane", ip="192.168.1.20", connexion="/atelier-rf"):
    jeton, empreinte = securite.nouveau_jeton()
    with db.connexion() as c:
        c.execute("INSERT INTO sites (cle, nom, ip_source, chemin_connexion, jeton_hash, cree_le) VALUES (?,?,?,?,?,?)",
                  (cle, cle.title(), ip, connexion, empreinte, int(time.time())))
        sid = c.execute("SELECT id FROM sites WHERE cle = ?", (cle,)).fetchone()[0]
    return sid, jeton


def ligne(tag, **champs):
    base = {"t": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()), "ip": "203.0.113.7", "m": "GET", "u": "/", "s": 200, "b": 10, "r": "", "ua": "test", "h": "x", "rt": 0.01, "pays": "FR"}
    base.update(champs)
    return f"<190>Nov 30 12:00:00 {tag}: {json.dumps(base)}".encode()


# ---------- Lecture des journaux ----------

def test_analyse_ligne_nginx():
    tag, ch = journaux.analyser(ligne("rayane", u="/moto?x=1", s=404))
    assert tag == "rayane" and ch["u"] == "/moto?x=1" and ch["s"] == 404


@pytest.mark.parametrize("brut", [b"", b"bonjour", b"<190>Nov 30 12:00:00 rayane: pas du json", b'<190>rayane: {"sans":"ip"}'])
def test_lignes_invalides_ignorees(brut):
    assert journaux.analyser(brut) is None


def test_reception_controle_la_source(vide):
    sid, _ = creer_site()
    r = journaux.Recepteur()
    r.datagram_received(ligne("rayane"), ("192.168.1.20", 1))       # bonne source
    r.datagram_received(ligne("rayane"), ("192.168.1.99", 1))       # source inattendue : refusée
    r.datagram_received(ligne("inconnu"), ("192.168.1.20", 1))      # site inconnu : ignoré
    assert r.vider() == 1
    with db.connexion() as c:
        assert c.execute("SELECT COUNT(*) FROM requetes").fetchone()[0] == 1
        assert c.execute("SELECT dernier_journal FROM sites WHERE id = ?", (sid,)).fetchone()[0] is not None


# ---------- Liste noire ----------

@pytest.mark.parametrize("cible", ["192.168.1.12", "192.168.0.0/16", "100.77.68.101", "127.0.0.1", "10.0.0.5", "0.0.0.0/0", "::1"])
def test_reseaux_proteges_jamais_bloques(vide, cible):
    with pytest.raises(listes.Refus):
        listes.bloquer(cible, R)


def test_bloquer_et_fichier_nginx(vide):
    sid, _ = creer_site()
    autre, _ = creer_site("portfolio", "192.168.1.8")
    listes.bloquer("203.0.113.7", R)
    listes.bloquer("198.51.100.0/24", R, site_id=sid, duree_s=3600)
    listes.bloquer("203.0.113.7", R)  # doublon : prolongé, pas dupliqué
    assert len(listes.actives()) == 2
    f = listes.pour_nginx(sid)
    assert "deny 203.0.113.7;" in f and "deny 198.51.100.0/24;" in f
    assert "198.51.100.0/24" not in listes.pour_nginx(autre)  # blocage propre à un site
    assert listes.bloquee("198.51.100.42")


def test_adresse_invalide_refusee(vide):
    with pytest.raises(listes.Refus):
        listes.bloquer("pas une ip; allow all", R)


def test_blocage_expire(vide):
    sid, _ = creer_site()
    i = listes.bloquer("203.0.113.9", R, duree_s=60)
    with db.connexion() as c:
        c.execute("UPDATE liste_noire SET expire_le = ? WHERE id = ?", (int(time.time()) - 5, i))
    assert "203.0.113.9" not in listes.pour_nginx(sid)


# ---------- Détection ----------

def inserer(sid, ip, n, **kw):
    t = int(time.time())
    with db.connexion() as c:
        c.executemany("INSERT INTO requetes (site_id, t, ip, methode, uri, statut) VALUES (?,?,?,?,?,?)",
                      [(sid, t, ip, kw.get("m", "GET"), kw.get("u", "/"), kw.get("s", 200))] * n)


def test_detection_scan_et_erreurs(vide):
    sid, _ = creer_site()
    inserer(sid, "203.0.113.7", 1, u="/wp-login.php", s=404)
    inserer(sid, "198.51.100.3", 25, u="/inexistant", s=404)
    inserer(sid, "192.168.1.30", 50, u="/.env", s=404)   # réseau local : jamais d'alerte
    types = {(t, ip) for t, _, ip in detection.analyser(R)}
    assert ("scan", "203.0.113.7") in types and ("erreurs", "198.51.100.3") in types
    assert not any(ip == "192.168.1.30" for _, ip in types)
    assert detection.analyser(R) == []  # pas de doublon tant que l'alerte est ouverte


def test_detection_connexion(vide):
    sid, _ = creer_site()
    inserer(sid, "203.0.113.20", 6, m="POST", u="/atelier-rf")
    assert ("connexion", sid, "203.0.113.20") in detection.analyser(R)


def test_blocage_automatique(vide):
    sid, _ = creer_site()
    db.ecrire_reglage("auto.scan", "1")
    inserer(sid, "203.0.113.66", 1, u="/.git/config", s=404)
    detection.analyser(R)
    assert listes.bloquee("203.0.113.66")


# ---------- API des agents ----------

def test_api_agent(vide):
    sid, jeton = creer_site()
    listes.bloquer("203.0.113.7", R)
    with TestClient(app, client=("203.0.113.200", 1)) as c:   # l'agent peut venir d'ailleurs : seul le jeton compte
        assert c.get("/api/agent/liste-noire").status_code == 401
        assert c.get("/api/agent/liste-noire", headers={"Authorization": "Bearer rayane:faux"}).status_code == 403
        r = c.get("/api/agent/liste-noire", headers={"Authorization": f"Bearer rayane:{jeton}"})
        assert r.status_code == 200 and "deny 203.0.113.7;" in r.text


# ---------- Interface ----------

def test_interface_reservee_au_reseau_local(vide):
    with TestClient(app, client=("203.0.113.5", 1)) as c:
        assert c.get("/").status_code == 403
        assert c.get("/connexion").status_code == 403


def test_connexion_obligatoire(client):
    r = client.get("/journal", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/connexion")
    assert client.post("/connexion", data={"mot_de_passe": "faux"}).status_code == 401


def test_pages(connecte):
    creer_site()
    for chemin in ("/", "/journal", "/alertes", "/liste-noire", "/sites", "/ip/203.0.113.7", "/journal?statut=4&periode=7j"):
        r = connecte.get(chemin)
        assert r.status_code == 200, chemin


def test_bloquer_depuis_l_interface(connecte):
    creer_site()
    r = connecte.post("/bloquer", data={"cible": "203.0.113.77", "duree": "7j", "site_id": "", "note": "test"}, follow_redirects=False)
    assert r.status_code == 303 and listes.bloquee("203.0.113.77")
    r = connecte.post("/bloquer", data={"cible": "192.168.1.12", "duree": "7j"})
    assert "réseau protégé" in r.text


def test_ajout_site_affiche_le_jeton_une_fois(connecte):
    r = connecte.post("/sites", data={"nom": "Portfolio", "cle": "portfolio", "ip_source": "192.168.1.8", "chemin_connexion": ""})
    assert "SENTINELLE_JETON=" in r.text
    assert "SENTINELLE_JETON=" not in connecte.get("/sites").text


def test_les_connexions_reussies_ne_bloquent_pas(client):
    for _ in range(10):
        r = client.post("/connexion", data={"mot_de_passe": "mot-de-passe-de-test", "suite": "/"}, follow_redirects=False)
        assert r.status_code == 303


def test_trop_d_echecs_bloque(vide):
    with TestClient(app, client=("192.168.1.77", 1)) as c:
        for _ in range(6):
            c.post("/connexion", data={"mot_de_passe": "faux"})
        r = c.post("/connexion", data={"mot_de_passe": "mot-de-passe-de-test"})
        assert "Trop d" in r.text


# ---------- Disponibilité ----------

from app import disponibilite  # noqa: E402


def controles(sid, suite, pas=60):
    """suite : liste de 1/0 du plus ancien au plus récent."""
    t0 = int(time.time()) - pas * len(suite)
    with db.connexion() as c:
        c.executemany("INSERT INTO controles (site_id, t, ok, code, duree_ms, erreur) VALUES (?,?,?,?,?,?)",
                      [(sid, t0 + i * pas, ok, 200 if ok else 502, 120 if ok else None, None if ok else "Code HTTP 502") for i, ok in enumerate(suite)])


def test_panne_et_hoquet(vide):
    sid, _ = creer_site()
    controles(sid, [1, 1, 0, 1, 1, 0, 0, 0, 1, 1])   # un hoquet isolé, puis une panne de 3 contrôles
    p = disponibilite.pannes(sid, 0)
    assert len(p) == 1 and p[0]["nb"] == 3 and p[0]["fin"] is not None
    pct, n = disponibilite.disponibilite(sid, 0)
    assert n == 10 and round(pct) == 60
    assert disponibilite.etat(sid)["statut"] == "ok"


def test_panne_en_cours(vide):
    sid, _ = creer_site()
    controles(sid, [1, 1, 0, 0])
    assert disponibilite.etat(sid)["statut"] == "panne"
    assert disponibilite.pannes(sid, 0)[0]["fin"] is None
    b = disponibilite.barres(sid, 24)
    assert len(b) == 24 and b[-1]["etat"] in ("panne", "partiel")


def test_controle_reel(vide):
    import asyncio
    import http.server
    import threading

    import httpx

    class Gestion(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/" else 500)
            self.end_headers()

        def log_message(self, *a):
            pass

    serveur = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gestion)
    threading.Thread(target=serveur.serve_forever, daemon=True).start()
    port = serveur.server_address[1]

    async def essai(url):
        async with httpx.AsyncClient(timeout=5) as c:
            return await disponibilite.controler_un(c, url)

    try:
        assert asyncio.run(essai(f"http://127.0.0.1:{port}/"))[0] == 1
        assert asyncio.run(essai(f"http://127.0.0.1:{port}/erreur"))[:2] == (0, 500)
    finally:
        serveur.shutdown()
    assert asyncio.run(essai(f"http://127.0.0.1:{port}/"))[0] == 0   # serveur arrêté : en panne


def test_page_site(connecte):
    sid, _ = creer_site()
    controles(sid, [1] * 30 + [0, 0])
    r = connecte.get(f"/site/{sid}")
    assert r.status_code == 200 and "En panne" in r.text


def test_controles_de_sentinelle_ignores(vide):
    creer_site()
    r = journaux.Recepteur()
    r.datagram_received(ligne("rayane", ua="Sentinelle/1.0 (surveillance de disponibilite)"), ("192.168.1.20", 1))
    r.datagram_received(ligne("rayane", ua="Mozilla/5.0"), ("192.168.1.20", 1))
    assert r.vider() == 1


def test_pays_bloquer_et_api(connecte):
    client = connecte
    from app import pays
    import pytest as _p
    with _p.raises(pays.Refus):
        pays.bloquer("FR")
    pays.bloquer("FR", confirme=True)
    pays.bloquer("cn")
    pays.bloquer("CN")  # doublon ignoré
    assert [p["code"] for p in pays.liste()] == ["CN", "FR"]
    texte = pays.pour_nginx(1)
    assert "CN 1;" in texte and "FR 1;" in texte
    import re
    assert all(re.fullmatch(r"(#.*|[A-Z]{2} 1;)?", l) for l in texte.splitlines())
    r = client.get("/liste-noire")
    assert r.status_code == 200 and "Bloquer le pays" in r.text
    for p in pays.liste():
        pays.debloquer(p["id"])
    assert pays.liste() == []


def test_notifications_panne_retour_blocages(vide):
    import time as _t
    from app import notifications, listes
    from app.config import reglages
    r = reglages()
    t = int(_t.time())
    with db.connexion() as c:
        c.execute("INSERT INTO sites (cle, nom, jeton_hash, cree_le, url_controle, ssl_expire) VALUES ('x','Site X','h',?, 'https://x.test/', ?)", (t, t + 5 * 86400))
        sid = c.execute("SELECT id FROM sites WHERE cle='x'").fetchone()[0]
        for dt, ok in ((-180, 1), (-120, 0), (-60, 0)):
            c.execute("INSERT INTO controles (site_id, t, ok, erreur) VALUES (?,?,?,?)", (sid, t + dt, ok, None if ok else "Pas de réponse en 15 s"))
    m = notifications.disponibilites(r, t)
    assert any("EN PANNE" in x for x in m) and any("Certificat" in x for x in m)
    assert notifications.disponibilites(r, t) == []  # pas de répétition
    with db.connexion() as c:
        c.execute("INSERT INTO controles (site_id, t, ok) VALUES (?,?,1)", (sid, t + 1))
    m = notifications.disponibilites(r, t + 2)
    assert len(m) == 1 and "de nouveau en ligne" in m[0]
    notifications.blocages()  # point de départ
    listes.bloquer("203.0.113.9", r, None, 86400, "Automatique : recherche de failles", source="automatique")
    m = notifications.blocages()
    assert len(m) == 1 and "203.0.113.9" in m[0][0] and "recherche de failles" in m[0][0]
    assert notifications.blocages() == []
    assert notifications.envoyer("x", r) is False  # pas de Telegram configuré en test


def test_recidive_gradue(vide):
    from app.config import reglages
    r = reglages()
    durees = []
    for _ in range(3):
        entree, duree = listes.bloquer_automatiquement("198.51.100.7", r, "recherche de failles")
        durees.append(duree)
        listes.debloquer(entree)
    assert durees == [86400, 7 * 86400, None]


def test_reputation_et_nginx(vide, monkeypatch):
    from app import reputation
    from app.config import reglages
    import httpx as _h
    texte = {"spamhaus": "\n".join('{"cidr":"%d.%d.0.0/16"}' % (11 + i // 200, i % 200) for i in range(150)) + '\n{"cidr":"192.168.0.0/16"}\n{"type":"metadata"}',
             "abusech": "# commentaire\n" + "\n".join(f"203.0.113.{i}" for i in range(1, 15))}
    class Rep:
        def __init__(self, t): self.text = t
        def raise_for_status(self): pass
    monkeypatch.setattr(_h, "get", lambda url, **k: Rep(texte["spamhaus" if "spamhaus" in url else "abusech"]))
    bilan = reputation.mettre_a_jour(reglages())
    assert bilan == {"spamhaus": 150, "abusech": 14}  # 192.168.0.0/16 protégé, écarté
    with db.connexion() as c:
        c.execute("INSERT INTO sites (cle, nom, jeton_hash, cree_le) VALUES ('s','S','h',0)")
    conf = listes.pour_nginx(1)
    assert "deny 11.0.0.0/16;" in conf and "deny 203.0.113.5;" in conf and "192.168" not in conf
    db.ecrire_reglage("reputation.actif", "0")
    assert "11.0.0.0/16" not in listes.pour_nginx(1)


def test_faux_googlebot_non_reconnu(monkeypatch):
    from app import robots
    import socket
    monkeypatch.setattr(socket, "gethostbyaddr", lambda ip: ("crawl-66-249-66-1.googlebot.com", [], [ip]))
    monkeypatch.setattr(socket, "gethostbyname_ex", lambda h: (h, [], ["66.249.66.1"]))
    assert robots.verifier("66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1)") == "google"
    monkeypatch.setattr(socket, "gethostbyaddr", lambda ip: ("vps.exemple.ru", [], [ip]))
    assert robots.verifier("203.0.113.66", "Mozilla/5.0 (compatible; Googlebot/2.1)") is None
    assert robots.verifier("203.0.113.67", "curl/8") is None


def test_serveur_alertes(vide):
    from app import serveur
    d = {"memoire": 50.0, "temperature": 40.0, "stockages": [{"nom": "local-lvm", "pct": 20.0}],
         "machines": [{"id": 103, "nom": "komentrip", "type": "conteneur", "statut": "running"}]}
    assert serveur.alertes(d) == []
    d["stockages"][0]["pct"] = 95.0
    d["machines"][0]["statut"] = "stopped"
    m = serveur.alertes(d)
    assert any("presque plein" in x for x in m) and any("s’est arrêté" in x for x in m)
    assert serveur.alertes(d) == []
    d["stockages"][0]["pct"] = 50.0
    assert any("place libérée" in x for x in serveur.alertes(d))
    assert serveur._temperature({"coretemp-isa-0000": {"Core 0": {"temp2_input": 61.0}}, "nouveau": {"temp1": {"temp1_input": 90.0}}}) == 61.0


def test_resume_et_boutons(connecte):
    from app import notifications
    from app.config import reglages
    r = reglages()
    texte = notifications.resume(r)
    assert texte.startswith("☀️ Résumé Sentinelle")
    notifications.blocages()
    listes.bloquer_automatiquement("198.51.100.8", r, "recherche de failles")
    (msg, boutons), = notifications.blocages()
    assert boutons[0][0] == "Débloquer 198.51.100.8" and boutons[0][1].startswith("debloquer:")
    assert connecte.get("/serveur").status_code == 200
    assert "Listes de réputation" in connecte.get("/liste-noire").text


def test_serveur_partiel(connecte):
    r = connecte.get("/serveur?partiel=1")
    assert r.status_code == 200 and "<html" not in r.text


def test_totp_rfc6238():
    from app import totp
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.code(secret, 59 // 30) == "287082"          # vecteur de test RFC 6238 (8 chiffres : 94287082)
    assert totp.code(secret, 1111111109 // 30) == "081804"


def test_double_authentification(client):
    from app import totp
    import re
    r = client.post("/connexion", data={"mot_de_passe": "mot-de-passe-de-test", "suite": "/"}, follow_redirects=False)
    assert r.status_code == 303  # pas encore activée : mot de passe seul
    client.post("/securite/preparer")
    page = client.get("/securite").text
    assert "<svg" in page and "otpauth://totp/Sentinelle" in page
    secret = db.reglage("2fa.attente")
    pas = int(time.time() // 30)
    assert client.post("/securite/activer", data={"code": "000000" if totp.code(secret, pas) != "000000" else "111111"}).status_code == 200
    assert not totp.actif()
    r = client.post("/securite/activer", data={"code": totp.code(secret, pas)})
    codes = re.findall(r"<code>(\d{5}-\d{5})</code>", r.text)
    assert totp.actif() and len(codes) == 8
    client.post("/deconnexion")
    # Mot de passe seul : il faut maintenant le code.
    r = client.post("/connexion", data={"mot_de_passe": "mot-de-passe-de-test", "suite": "/sites"}, follow_redirects=False)
    assert r.status_code == 200 and "/connexion/code" in r.text
    assert client.get("/", follow_redirects=False).status_code == 303   # pas encore connecté
    r = client.post("/connexion/code", data={"code": totp.code(secret, pas), "suite": "/sites"}, follow_redirects=False)
    assert r.status_code == 401  # code déjà utilisé à l'activation : refusé
    r = client.post("/connexion/code", data={"code": codes[0].replace("-", ""), "suite": "/sites"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/sites"
    assert totp.codes_secours_restants() == 7
    client.post("/deconnexion")
    client.post("/connexion", data={"mot_de_passe": "mot-de-passe-de-test", "suite": "/"})
    assert client.post("/connexion/code", data={"code": codes[0], "suite": "/"}, follow_redirects=False).status_code == 401  # secours à usage unique
    # Sans passer par le mot de passe, l'étape code est refusée.
    client.cookies.clear()
    assert client.post("/connexion/code", data={"code": codes[1]}, follow_redirects=False).headers["location"] == "/connexion"
    totp.desactiver()
    from app import securite
    securite._essais.clear()


def test_manifeste(client):
    r = client.get("/manifest.webmanifest")
    assert r.status_code == 200 and r.json()["display"] == "standalone"
    assert client.get("/static/appli/icone-180.png").status_code == 200


def test_alertes_connexion(vide):
    from app import connexions
    assert connexions.analyser("sshd[1]: Accepted publickey for root from 192.168.1.12 port 5 ssh2: ED25519") == ("ssh", True, "root", "192.168.1.12", "par publickey")
    assert connexions.analyser("sshd[2]: Failed password for invalid user admin from 203.0.113.5 port 4 ssh2")[:4] == ("ssh", False, "admin", "203.0.113.5")
    assert connexions.analyser('::ffff:192.168.1.50 - - [01/12/2026:09:23:40 +0100] "POST /api2/extjs/access/ticket HTTP/1.1" 200 790')[:4] == ("proxmox", True, "interface web", "192.168.1.50")
    assert connexions.analyser('::ffff:192.168.1.50 - - [01/12/2026:09:23:40 +0100] "POST /api2/extjs/access/ticket HTTP/1.1" 401 0') is None
    assert connexions.analyser("pvedaemon[4]: authentication failure; rhost=::ffff:203.0.113.9 user=root@pam msg=x")[:4] == ("proxmox", False, "root@pam", "203.0.113.9")
    assert connexions.analyser("cron[5]: session opened") is None
    connexions.enregistrer("proxmox", "ssh", True, "root", "192.168.1.12", "par publickey")
    connexions.enregistrer("proxmox", "ssh", True, "root", "192.168.1.12", "par publickey")  # même heure : pas de 2e alerte
    (texte, boutons), = connexions.a_envoyer()
    assert "Première fois" in texte and boutons[0][1].startswith("connu:")
    assert "root depuis 192.168.1.12" in connexions.marquer_connu(int(boutons[0][1].split(":")[1]))
    connexions.enregistrer("proxmox", "ssh", True, "root", "192.168.1.12")
    assert connexions.a_envoyer() == []  # adresse connue : silence
    for _ in range(5):
        connexions.enregistrer("portfolio", "ssh", False, "admin", "203.0.113.7")
    (texte, boutons), = connexions.a_envoyer()
    assert "5 échecs" in texte and boutons == []
    connexions.enregistrer("portfolio", "ssh", False, "admin", "203.0.113.7")
    assert connexions.a_envoyer() == []  # au plus une alerte par heure et par adresse
    r = connexions.Recepteur({"192.168.1.14"})
    r.datagram_received(b"proxmox|sshd[9]: Accepted password for roger from 192.168.1.50 port 1 ssh2", ("192.168.1.14", 1))
    r.datagram_received(b"proxmox|sshd[9]: Accepted password for pirate from 192.168.1.66 port 1 ssh2", ("192.168.1.99", 1))
    assert r.vider() == 1 and len(connexions.a_envoyer()) == 1


def test_connexion_sentinelle_signalee(client):
    from app import connexions
    client.post("/connexion", data={"mot_de_passe": "faux", "suite": "/"})
    client.post("/connexion", data={"mot_de_passe": "mot-de-passe-de-test", "suite": "/"})
    lignes = connexions.recentes()
    assert [l["ok"] for l in lignes][:2] == [1, 0] and lignes[0]["machine"] == "sentinelle"
    assert any("Sentinelle" in t for t, _ in connexions.a_envoyer())
    from app import securite
    securite._essais.clear()


def test_integrite(vide):
    from app import connexions
    r = connexions.Recepteur({"192.168.1.8"})
    r.datagram_received("portfolio|INTEGRITE 1 1 0 :: ~ /var/www/portfolio/index.html;+ /root/.ssh/authorized_keys".encode(), ("192.168.1.8", 1))
    assert r.vider() == 1
    (texte, boutons), = connexions.a_envoyer()
    assert "portfolio" in texte and "modifié : /var/www/portfolio/index.html" in texte and "ajouté : /root/.ssh/authorized_keys" in texte
    assert boutons[0][1].startswith("fichiers:")
    assert connexions.confirmer_integrite(int(boutons[0][1].split(":")[1])) == "portfolio"
    assert connexions.enregistrer_integrite("x", "INTEGRITE pas bon") is False


def test_audit_comparaison():
    from app import audit
    a = {"t": 1, "problemes": {"x|entete|csp": "Site X : en-tête CSP absent"}, "ports": {"port|1.2.3.4|22": "X : port 22 ouvert"}}
    assert "Premier audit" in audit.comparer(None, a)[0]
    assert audit.comparer(a, a) == []  # rien n'a changé : silence
    b = {"t": 2, "problemes": {"x|fichier|/.env": "Site X : fichier sensible accessible /.env"}, "ports": {"port|1.2.3.4|3306": "X : port 3306 ouvert"}}
    m = audit.comparer(a, b)[0]
    assert "/.env" in m and "3306" in m and "Réglés" in m and "port 22" in m


def test_rapport_semaine(connecte):
    from app import notifications
    from app.config import reglages
    texte = notifications.rapport_semaine(reglages())
    assert texte.startswith("📊 Rapport de sécurité") and "Connexions" in texte and "Fichiers sensibles" in texte


def test_redemarrage_hote(vide):
    from app import serveur
    d = {"memoire": 50.0, "temperature": 40.0, "stockages": [], "uptime": 900000,
         "machines": [{"id": 109, "nom": "sentinelle", "type": "conteneur", "statut": "running"}]}
    serveur.alertes(d)
    d["uptime"] = 120
    assert any("a redémarré" in m for m in serveur.alertes(d))
    assert not any("a redémarré" in m for m in serveur.alertes(d))


def test_mode_edition(connecte):
    from app import interface
    r = connecte.post("/interface/disposition", json={"format": "mobile", "widgets": [
        {"id": "serveur", "taille": "xl"}, {"id": "horloge", "taille": "s"}, {"id": "inconnu", "taille": "s"}, {"id": "serveur", "taille": "s"},
        {"id": "dispo", "taille": "xl"}]})
    assert r.json()["widgets"] == [{"id": "serveur", "taille": "xl"}, {"id": "horloge", "taille": "s"}, {"id": "dispo", "taille": "s"}]
    assert interface.disposition("bureau")[0]["id"] == "sites_resume"  # l'ordinateur garde sa propre disposition
    assert connecte.post("/interface/disposition", json={"format": "pirate", "widgets": []}).status_code == 400
    a = connecte.post("/interface/apparence", data={"fond": "ocean", "accent": "rose", "flou": "fort"}).json()["apparence"]
    assert (a["fond"], a["couleur"], a["flou_px"]) == ("ocean", "#FF375F", 44)
    assert 'data-fond="ocean"' in connecte.get("/").text
    assert connecte.post("/interface/fond", files={"image": ("x.svg", b"<svg onload=alert(1)>", "image/svg+xml")}).status_code == 400
    png = b"\x89PNG\r\n\x1a\n" + b"0" * 100
    nom = connecte.post("/interface/fond", files={"image": ("f.png", png, "image/png")}).json()["image"]
    assert connecte.get(f"/fond/{nom}").content == png and connecte.get("/fond/../../etc/passwd").status_code == 404
    assert interface.apparence()["fond"] == "image"
    connecte.post("/interface/reinitialiser")
    assert interface.apparence()["fond"] == "aurore" and len(interface.disposition("mobile")) == len(interface.DEFAUT)


def test_relais_gpu(vide):
    from app import connexions, serveur
    r = connexions.Recepteur({"192.168.1.14"})
    r.datagram_received(b'proxmox|GPU {"ou":"hote","nom":"Quadro P4000","temp":91,"charge":100,"mem":6687,"mem_total":8192,"watts":102.4,"watts_max":105.0,"ventilo":63}', ("192.168.1.14", 1))
    r.datagram_received(b'proxmox|GPU {"ou":"pirate","temp":1}', ("192.168.1.14", 1))
    r.vider()
    g, = serveur.gpus()
    assert g["libelle"] == "Carte du serveur" and g["mem_pct"] == 81.6
    d = {"memoire": 10.0, "temperature": 40.0, "stockages": [], "machines": [], "gpus": serveur.gpus()}
    assert any("très chaude : 91 °C" in m for m in serveur.alertes(d))


def test_sante_disques(vide):
    from app import connexions, serveur
    r = connexions.Recepteur({"192.168.1.14"})
    r.datagram_received(b'proxmox|STOCKAGE [{"groupe":"pve","nom":"data","taille_go":347.9,"donnees":88.0,"meta":1.5}]', ("192.168.1.14", 1))
    r.datagram_received(b'proxmox|DISQUES [{"disque":"/dev/sda","modele":"SSD","nvme":false,"sain":true,"temp":23,"heures":10,"usure":1,"defauts":3}]', ("192.168.1.14", 1))
    r.vider()
    d = {"memoire": 10.0, "temperature": 40.0, "stockages": [], "machines": [], "gpus": [],
         "pools": serveur.materiel("STOCKAGE"), "disques_sante": serveur.materiel("DISQUES")}
    m = serveur.alertes(d)
    assert any("presque plein" in x for x in m) and any("3 secteur" in x for x in m)
    assert serveur.alertes(d) == []


def test_fil_alertes_et_introuvable(connecte):
    import time as _t
    with db.connexion() as c:
        c.execute("INSERT INTO sites (cle, nom, jeton_hash, cree_le) VALUES ('s','Site S','h',0)")
        t = int(_t.time())
        c.execute("INSERT INTO alertes (site_id, ip, type, detail, nb, premiere, derniere, statut) VALUES (1,'203.0.113.4','scan','a demandé /.env',1,?,?,'nouvelle')", (t, t))
        from datetime import datetime as _d, timedelta as _td
        hier = int((_d.now().replace(hour=12, minute=0, second=0) - _td(days=1)).timestamp())  # hier à midi, quelle que soit l'heure du test
        c.execute("INSERT INTO alertes (site_id, ip, type, detail, nb, premiere, derniere, statut) VALUES (1,'203.0.113.5','erreurs','20 erreurs',20,?,?,'ignoree')", (hier, hier))
    r = connecte.get("/alertes")
    assert "Aujourd’hui" in r.text and "203.0.113.4" in r.text and "203.0.113.5" not in r.text
    r = connecte.get("/alertes?voir=toutes")
    assert "Hier" in r.text and "203.0.113.5" in r.text
    assert "Rien ne correspond" in connecte.get("/alertes?voir=bloquees").text
    r = connecte.get("/page-qui-nexiste-pas")
    assert r.status_code == 404 and "Page introuvable" in r.text


def test_journal_fil_reglages_recherche(connecte):
    import time as _t
    from app import navigateurs, serveur
    t = int(_t.time())
    with db.connexion() as c:
        c.execute("INSERT INTO sites (cle, nom, jeton_hash, cree_le) VALUES ('p','Portfolio','h',0)")
        c.executemany("INSERT INTO requetes (site_id, t, ip, methode, uri, statut, ua, pays) VALUES (1,?,?,?,?,?,?,?)", [
            (t - 10, "198.51.100.7", "GET", "/", 200, "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) AppleWebKit Safari/604.1", "FR"),
            (t - 20, "203.0.113.9", "GET", "/wp-login.php", 404, "python-requests/2.31", "CN"),
            (t - 30, "203.0.113.9", "POST", "/xmlrpc.php", 403, "Mozilla/5.0 (compatible; Googlebot/2.1)", "CN"),
        ])
    r = connecte.get("/journal")
    assert "Aujourd’hui" in r.text and "/wp-login.php" in r.text and "Script Python" in r.text and "Safari · iPhone" in r.text
    r = connecte.get("/journal?genre=refusees")
    assert "/xmlrpc.php" in r.text and "/wp-login.php" not in r.text
    assert "/xmlrpc.php" not in connecte.get("/journal?pays=FR").text
    assert connecte.get("/journal?statut=4").status_code == 200  # anciens liens
    assert navigateurs.resume("curl/8.5.0") == ("Script curl", "script")
    # Recherche
    assert "203.0.113.9" in connecte.get("/recherche?q=203.0&partiel=1").text
    assert "Portfolio" in connecte.get("/recherche?q=portf&partiel=1").text
    assert "Chine" in connecte.get("/recherche?q=chine&partiel=1").text
    assert "/wp-login.php" in connecte.get("/recherche?q=/wp&partiel=1").text
    assert "Seuils" in connecte.get("/recherche?q=temperature&partiel=1").text
    # Réglages
    assert "Seuils d’alerte" in connecte.get("/reglages").text
    connecte.post("/reglages/seuils", data={"memoire": "80", "temperature": "150"})
    assert serveur.seuil("memoire") == 80 and serveur.seuil("temperature") == 99
    connecte.post("/reglages/notifications", data={"resume": "1"})
    assert db.reglage("notif.resume.actif") == "1" and db.reglage("notif.rapport.actif") == "0"


def test_alertes_deja_bloquees_rangees(connecte):
    import time as _t
    from app import detection, listes
    from app.config import reglages
    t = int(_t.time())
    with db.connexion() as c:
        c.execute("INSERT INTO sites (cle, nom, jeton_hash, cree_le) VALUES ('z','Z','h',0)")
        c.execute("INSERT INTO alertes (site_id, ip, type, detail, nb, premiere, derniere, statut) VALUES (1,'203.0.113.20','scan','x',1,?,?,'nouvelle')", (t, t))
        c.execute("INSERT INTO alertes (site_id, ip, type, detail, nb, premiere, derniere, statut) VALUES (1,'203.0.113.21','scan','x',1,?,?,'nouvelle')", (t, t))
    listes.bloquer("203.0.113.0/28", reglages())  # plage qui couvre .20 mais pas .21
    assert detection.ranger_alertes_neutralisees() >= 0
    with db.connexion() as c:
        st = dict(c.execute("SELECT ip, statut FROM alertes").fetchall())
    assert st["203.0.113.21"] == "nouvelle"
    listes.bloquer("203.0.113.21", reglages())
    with db.connexion() as c:
        assert c.execute("SELECT statut FROM alertes WHERE ip='203.0.113.21'").fetchone()[0] == "bloquee"


def test_push_abonnement(connecte, client):
    from app import push
    assert client.get("/sw.js").status_code == 200  # le service worker se charge sans être connecté
    assert connecte.post("/push/abonner", json={"abonnement": {"endpoint": "http://faux"}}).status_code == 400
    ab = {"endpoint": "https://web.push.apple.com/abc", "keys": {"p256dh": "x", "auth": "y"}}
    assert connecte.post("/push/abonner", json={"abonnement": ab, "appareil": "iPhone"}).json()["ok"]
    assert [a["appareil"] for a in push.abonnements()] == ["iPhone"]
    r = connecte.get("/reglages")
    assert "Notifications sur cet appareil" in r.text and "iPhone" in r.text
    connecte.post("/push/oublier", data={"endpoint": ab["endpoint"]})
    assert push.abonnements() == []


def test_statut_carte_rapport(connecte, client):
    import time as _t
    from app import rapport
    t = int(_t.time())
    with db.connexion() as c:
        c.execute("INSERT INTO sites (cle, nom, jeton_hash, cree_le, url_controle) VALUES ('w','Portfolio','h',0,'https://exemple.fr/')")
        c.executemany("INSERT INTO controles (site_id, t, ok, code, duree_ms) VALUES (1,?,?,200,40)", [(t - i * 60, 1) for i in range(30)])
        c.executemany("INSERT INTO requetes (site_id, t, ip, methode, uri, statut, pays) VALUES (1,?,?,?,?,?,?)",
                      [(t - 5, "203.0.113.30", "GET", "/.env", 403, "CN"), (t - 6, "198.51.100.3", "GET", "/", 200, "FR")])
    r = connecte.get("/carte?periode=24h")
    assert r.status_code == 200 and 'data-p="FR"' in r.text and "Chine" in r.text
    mois = _t.strftime("%Y-%m")
    r = connecte.get(f"/rapport?mois={mois}")
    assert r.status_code == 200 and "Disponibilité des services" in r.text and "Portfolio" in r.text
    assert rapport.calculer(mois)["visites"] == 2
    client.cookies.clear()
    r = client.get("/statut")  # publique : pas de connexion demandée
    assert r.status_code == 200 and "Tous les services fonctionnent" in r.text and "Portfolio" in r.text
    assert "exemple.fr" not in r.text and "203.0.113" not in r.text  # ni URL ni adresse IP sur la page publique


def test_releve_disques_long_accepte():
    import json as _j
    from app import connexions, serveur
    rec = connexions.Recepteur({"192.168.1.14"})
    disques = [{"disque": f"/dev/sd{c}", "modele": "Samsung SSD 850 EVO 500GB", "nvme": False, "sain": True, "temp": 30 + i,
                "heures": 1000, "usure": 2, "defauts": 0} for i, c in enumerate("abcdefghij")]
    rec.datagram_received(("proxmox|DISQUES " + _j.dumps(disques)).encode(), ("192.168.1.14", 5515))
    assert len(_j.dumps(disques)) > 1000
    rec.vider()
    assert len(serveur.materiel("DISQUES")) == 10


def test_courbe_temperature_disques():
    import time as _t
    from app import serveur
    t = int(_t.time())
    for k in range(6):
        serveur.noter_temperatures([{"disque": "/dev/sdd", "serie": "Z1DCET0Q", "temp": 44 + k}], t - (5 - k) * 600)
    serveur._courbes["t"] = 0
    cb = serveur.courbes_temperatures()
    assert cb["Z1DCET0Q"]["min"] == 44 and cb["Z1DCET0Q"]["max"] == 49 and cb["Z1DCET0Q"]["trace"].startswith("M")


def test_mode_maintenance(connecte):
    from app import notifications
    from app.config import reglages
    connecte.post("/maintenance", data={"minutes": "30"})
    assert notifications.maintenance_jusqua() > 0
    assert "Maintenance" in connecte.get("/reglages").text
    assert notifications.envoyer("🔴 Site en panne", reglages()) is False and db.reglage("maintenance.silences") == "1"
    connecte.post("/maintenance", data={"minutes": "0"})
    assert notifications.maintenance_jusqua() == 0
    assert "1 alerte(s)" in (notifications.fin_de_maintenance() or "")
    assert notifications.fin_de_maintenance() is None  # annoncée une seule fois


def test_historique_serveur(connecte):
    import time as _t
    from app import serveur
    t = int(_t.time())
    for k in range(30):
        serveur.noter_mesure({"t": t - k * 60, "cpu": 10 + k, "memoire": 50, "temperature": 45 + (k % 5)})
    h = serveur.historique(24)
    assert h["cpu"]["max"] >= 35 and h["temperature"]["min"] == 45
    assert "Historique" in connecte.get("/serveur").text and connecte.get("/serveur?historique=7j").status_code == 200


def test_releve_mises_a_jour(connecte):
    import json as _j
    from app import connexions, serveur
    rec = connexions.Recepteur({"192.168.1.14"})
    m = [{"id": 0, "nom": "proxmox", "type": "hôte", "total": 3, "securite": 1}, {"id": 108, "nom": "rayane-photo", "type": "conteneur", "total": 0, "securite": 0}]
    rec.datagram_received(("proxmox|MAJ " + _j.dumps(m)).encode(), ("192.168.1.14", 5515))
    rec.vider()
    d = serveur.mises_a_jour()
    assert d["total"] == 3 and d["securite"] == 1 and d["machines"][0]["nom"] == "proxmox"
    assert "1 sécurité" in connecte.get("/serveur").text


def test_sauvegardes_proxmox(connecte):
    import json as _j, time as _t
    from app import sauvegardes, serveur
    j = sauvegardes.analyser_journal(["INFO: Starting Backup of VM 103 (lxc)", "INFO: archive file size: 1.2GB", "INFO: Finished Backup of VM 103 (00:00:31)",
                                      "INFO: Starting Backup of VM 104 (lxc)", "ERROR: Backup of VM 104 failed - disque plein"])
    assert j[103]["ok"] and j[103]["taille"] == "1.2GB" and not j[104]["ok"] and "plein" in j[104]["erreur"]
    t = int(_t.time())
    with db.connexion() as c:
        c.execute("INSERT INTO sauvegardes_proxmox VALUES ('u1', 103, ?, 1, '1.2GB', '00:00:31', NULL)", (t - 3600,))
        c.execute("INSERT INTO sauvegardes_proxmox VALUES ('u1', 104, ?, 0, NULL, NULL, 'disque plein')", (t - 3600,))
    db.ecrire_reglage("sauvegardes.etat", _j.dumps({"t": t, "utilise": 90, "total": 100, "actif": True,
                      "taches": [{"id": "sauvegarde-nuit", "schedule": "01:00", "all": 1, "exclude": "107", "enabled": 1}]}))
    serveur._dernier.clear(); serveur._dernier.update({"machines": [{"id": 103, "nom": "komentrip"}, {"id": 104, "nom": "portfolio"}, {"id": 107, "nom": "jeux"}]})
    e = sauvegardes.etat()
    lignes = {m["id"]: m for m in e["machines"]}
    assert lignes[103]["retard"] is False and lignes[104]["retard"] and lignes[104]["echec"] == "disque plein" and not lignes[107]["nuit"]
    msgs = sauvegardes.alertes()
    assert any("104 portfolio" in m for m in msgs) and any("90.0 %" in m for m in msgs)
    assert sauvegardes.alertes() == []  # une seule fois
    assert "Sauvegardes Proxmox" in connecte.get("/serveur").text


def test_aucune_variable_ne_masque_un_module():
    """Une variable locale portant le nom d'un module importé (ex. « rapport ») a fait planter la boucle de surveillance le 10/12."""
    import ast
    from pathlib import Path
    arbre = ast.parse((Path(__file__).parent.parent / "app" / "main.py").read_text())
    modules = {a.asname or a.name for n in arbre.body if isinstance(n, ast.ImportFrom) and n.module is None and n.level == 1 for a in n.names}
    fautes = [(f.name, c.id, c.lineno) for f in ast.walk(arbre) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
              for m in ast.walk(f) if isinstance(m, (ast.Assign, ast.AnnAssign))
              for c in (m.targets if isinstance(m, ast.Assign) else [m.target]) if isinstance(c, ast.Name) and c.id in modules]
    assert not [f for f in fautes if f[0] != "detail_site"], fautes


def test_navigation_au_choix(connecte):
    from app import interface
    connecte.post("/reglages/apparence", data={"nav_tel": "zima", "nav_ordi": "verre"})
    a = interface.apparence()
    assert a["nav_tel"] == "zima" and a["nav_ordi"] == "verre"
    r = connecte.get("/")
    assert 'data-nav-tel="zima"' in r.text and 'data-nav-ordi="verre"' in r.text and "nav-zima z-tel" in r.text and "nav-verre" in r.text
    connecte.post("/reglages/apparence", data={"nav_tel": "nimporte"})
    assert interface.apparence()["nav_tel"] == "zima"  # valeur inconnue ignorée
    assert connecte.get("/static/carte-refraction.svg").status_code == 200


def test_couleur_pilule(connecte):
    from app import interface
    connecte.post("/reglages/apparence", data={"pilule": "ocean"})
    assert interface.apparence()["pilule_c1"] == "#1f56e0"
    connecte.post("/reglages/apparence", data={"pilule": "perso", "pilule_perso": "#12AB34"})
    a = interface.apparence()
    assert a["pilule"] == "perso" and a["pilule_c1"] == "#12ab34" == a["pilule_c2"]
    connecte.post("/reglages/apparence", data={"pilule_perso": "rouge;}"})  # refusé
    assert interface.apparence()["pilule_perso"] == "#12ab34"
    assert "--pilule-1: #12ab34" in connecte.get("/").text and "Couleur de la pilule" in connecte.get("/reglages").text


def test_actions_rapides_alertes(connecte):
    import time as _t
    from app import listes
    t = int(_t.time())
    with db.connexion() as c:
        c.execute("INSERT INTO sites (cle, nom, jeton_hash, cree_le) VALUES ('q','Q','h',0)")
        for ip in ("203.0.113.70", "203.0.113.71", "203.0.113.71"):
            c.execute("INSERT INTO alertes (site_id, ip, type, detail, nb, premiere, derniere, statut) VALUES (1,?,'scan','x',1,?,?,'nouvelle')", (ip, t, t))
    d = connecte.post("/api/ui/alertes/1/lu").json()
    assert d["ok"] and d["ancien"] == "nouvelle"
    connecte.post("/api/ui/alertes/restaurer", json={"ids": [1], "statut": "nouvelle"})
    d = connecte.post("/api/ui/alertes/2/bloquer").json()
    assert d["ok"] and d["ip"] == "203.0.113.71" and set(d["alertes"]) == {2, 3} and listes.bloquee("203.0.113.71")
    connecte.post("/api/ui/annuler-blocage", json={"entree": d["entree"], "alertes": d["alertes"]})
    assert not listes.bloquee("203.0.113.71")
    with db.connexion() as c:
        assert {r[0] for r in c.execute("SELECT statut FROM alertes")} == {"nouvelle"}
    d = connecte.post("/api/ui/alertes/tout-lu").json()
    assert sorted(d["ids"]) == [1, 2, 3]
    assert connecte.post("/api/ui/alertes/999/lu").status_code == 404
