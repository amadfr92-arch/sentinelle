"""Fabrique la carte du monde de Sentinelle à partir de Natural Earth 1:110m (domaine public).

Usage : python3 -I outils/carte.py ne_110m_admin_0_countries.geojson
Écrit app/gabarits/_carte_monde.html (un <path> par pays, id = code ISO à 2 lettres) et app/static/carte/centres.json.
Projection Equal Earth (aires respectées, rendu agréable).
"""
import json
import math
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent.parent
A1, A2, A3, A4 = 1.340264, -0.081106, 0.000893, 0.003796
M = math.sqrt(3) / 2


def projeter(lon: float, lat: float) -> tuple[float, float]:
    t = math.asin(M * math.sin(math.radians(lat)))
    t2 = t * t
    t6 = t2 * t2 * t2
    x = math.radians(lon) * math.cos(t) / (M * (A1 + 3 * A2 * t2 + t6 * (7 * A3 + 9 * A4 * t2)))
    y = t * (A1 + A2 * t2 + t6 * (A3 + A4 * t2))
    return x, y


LARGEUR = 1000
X_MAX = projeter(180, 0)[0]
Y_MAX = projeter(0, 90)[1]
ECHELLE = LARGEUR / (2 * X_MAX)
HAUTEUR = round(2 * Y_MAX * ECHELLE * 0.83)  # on coupe une partie de l'Antarctique (retiré) et du Grand Nord
DECALAGE_Y = Y_MAX * ECHELLE - HAUTEUR * 0.56


def point(lon, lat):
    x, y = projeter(lon, lat)
    return round(x * ECHELLE + LARGEUR / 2, 1), round(-y * ECHELLE + Y_MAX * ECHELLE - DECALAGE_Y, 1)


def anneau(coords):
    pts = [point(lo, la) for lo, la in coords]
    return pts


def aire_centre(pts):
    a = cx = cy = 0.0
    for (x1, y1), (x2, y2) in zip(pts, pts[1:] + pts[:1]):
        f = x1 * y2 - x2 * y1
        a += f
        cx += (x1 + x2) * f
        cy += (y1 + y2) * f
    if abs(a) < 1e-9:
        return 0, pts[0]
    return abs(a) / 2, (cx / (3 * a), cy / (3 * a))


def main(source: str) -> None:
    donnees = json.loads(Path(source).read_text())
    chemins, centres = [], {}
    for f in donnees["features"]:
        p = f["properties"]
        code = p.get("ISO_A2_EH") or p.get("ISO_A2")
        if not code or code == "-99" or code == "AQ":
            continue
        g = f["geometry"]
        polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]
        d, meilleur = [], (0, None)
        for poly in polys:
            for k, ring in enumerate(poly):
                pts = anneau(ring)
                d.append("M" + "L".join(f"{x:g} {y:g}" for x, y in pts) + "Z")
                if k == 0:
                    aire, c = aire_centre(pts)
                    if aire > meilleur[0]:
                        meilleur = (aire, c)
        chemins.append(f'<path data-p="{code}" d="{"".join(d)}"><title>{p.get("NAME_FR") or p.get("NAME")}</title></path>')
        if meilleur[1]:
            centres[code] = [round(meilleur[1][0], 1), round(meilleur[1][1], 1)]
    svg = f'<g class="pays">{"".join(chemins)}</g>\n'  # le <svg> est posé par la macro carte() de _carte.html
    (ICI / "app/gabarits/_carte_monde.html").write_text("{# Généré par outils/carte.py (Natural Earth 1:110m, domaine public). Ne pas modifier à la main. #}\n" + svg)
    (ICI / "app/static/carte").mkdir(parents=True, exist_ok=True)
    (ICI / "app/static/carte/centres.json").write_text(json.dumps({"largeur": LARGEUR, "hauteur": HAUTEUR, "centres": centres}))
    print(len(chemins), "pays,", len(svg) // 1024, "Ko, hauteur", HAUTEUR)


if __name__ == "__main__":
    main(sys.argv[1])
