import os
import socket
import sys
import tempfile
from pathlib import Path

import pytest

# Environnement de test isolé, défini AVANT l'import de l'application.
_dossier = tempfile.mkdtemp(prefix="sentinelle-test-")
_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
_s.bind(("127.0.0.1", 0))
PORT_UDP = _s.getsockname()[1]
_s.close()
os.environ.update({
    "SENTINELLE_BASE": str(Path(_dossier) / "test.sqlite3"),
    "SENTINELLE_MOT_DE_PASSE": "mot-de-passe-de-test",
    "SENTINELLE_SECRET": "secret-de-test-0123456789",
    "SENTINELLE_PORT_SYSLOG": str(PORT_UDP),
})
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app import db  # noqa: E402
from app.main import app  # noqa: E402
from app import connexions  # noqa: E402

db.initialiser(Path(os.environ["SENTINELLE_BASE"]))
connexions.initialiser()
from app import push as _push  # noqa: E402
_push.initialiser()
from app import rapport as _rapport  # noqa: E402
_rapport.initialiser()
from app import sauvegardes as _sauv  # noqa: E402
_sauv.initialiser()


@pytest.fixture()
def vide():
    with db.connexion() as c:
        for t in ("requetes", "alertes", "liste_noire", "pays_bloques", "recidives", "reputation", "connexions", "appareils_connus", "alertes_connexion", "integrite", "sites", "reglages"):
            c.execute(f"DELETE FROM {t}")
    yield


@pytest.fixture()
def client(vide):
    with TestClient(app, client=("192.168.1.50", 50000)) as c:
        yield c


@pytest.fixture()
def connecte(client):
    r = client.post("/connexion", data={"mot_de_passe": "mot-de-passe-de-test", "suite": "/"}, follow_redirects=False)
    assert r.status_code == 303
    return client
