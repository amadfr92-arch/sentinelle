"""Génère les fichiers du logo « La ronde » (SVG) dans app/static/marque/.

Les PNG (icônes, écrans de lancement iPhone) sont ensuite rendus par outils/rendre-marque.cjs.
"""
from pathlib import Path

VERT, ENCRE, BLANC = "#3dd672", "#111111", "#ffffff"
ICI = Path(__file__).resolve().parent.parent / "app" / "static" / "marque"


def ronde(n=24, rext=34, rint=21, ep=3.6, encre=ENCRE, veille=BLANC, fond=VERT, rx=23, echelle=1.0):
    """La ronde : n traits, la veilleuse à 30° (une heure). echelle < 1 resserre le dessin (zone sûre des icônes)."""
    v = n // 12
    traits = "".join(
        f'<line x1="50" y1="{50 - rext * echelle:.2f}" x2="50" y2="{50 - rint * echelle:.2f}" transform="rotate({k * 360 / n:g} 50 50)"'
        f' stroke="{veille if k == v else encre}"/>' for k in range(n))
    carre = f'<rect width="100" height="100" rx="{rx}" fill="{fond}"/>' if fond else ""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">{carre}'
            f'<g stroke-width="{ep * echelle:.2f}" stroke-linecap="round">{traits}</g></svg>\n')


FICHIERS = {
    "icone.svg": ronde(),                                   # icône verte arrondie (affichage dans le site)
    "icone-pleine.svg": ronde(rx=0),                        # carré plein : iOS arrondit lui-même les coins
    "icone-masquable.svg": ronde(rx=0, echelle=.8),         # Android : dessin dans la zone sûre
    "logo.svg": ronde(fond=None, rext=42, rint=26, ep=4.4, veille=VERT),
    "logo-blanc.svg": ronde(fond=None, rext=42, rint=26, ep=4.4, encre=BLANC, veille=VERT),
    "favicon.svg": ronde(n=12, rext=33, rint=18, ep=7),     # petites tailles : 12 traits
}

if __name__ == "__main__":
    for nom, svg in FICHIERS.items():
        (ICI / nom).write_text(svg)
        print(nom)
