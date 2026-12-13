# Passation : barres de navigation en verre → CMS Payload (conteneur 112, site TechVoisin)

Demande de Roger (2026-12-13) : reprendre sur le CMS les barres de navigation en verre conçues pour Sentinelle.
À faire par la conversation « Socle CMS » (elle seule écrit dans `socle-cms/` et sur le 112).

## Ce qui existe
- Démonstration en ligne (3 variantes, à essayer au doigt et à la souris) :
  https://sentinelle.roger-fernandez.fr/static/maquettes/navigation.html
- Code source autonome (HTML + CSS + JS, sans dépendance) : `~/projets/sentinelle/app/static/maquettes/navigation.html`
  1. **Façon ZimaOS (téléphone)** : pilule de verre sombre, icônes seules, pastille sur l'onglet actif ; au doigt, une
     loupe suit le pouce (requestAnimationFrame + ressort, géométrie mesurée à l'appui) et contient une **copie grossie
     des icônes** déformée par un filtre SVG `feDisplacementMap` (#refraction) : imitation de la réfraction d'iOS 26.
  2. **Pilule qui glisse (Liquid Glass)** : bulle de verre qui glisse vers l'onglet choisi (transition ressort
     cubic-bezier(.3,1.4,.45,1)), bouton lune pour le thème clair/sombre.
  3. **Barre du haut pour ordinateur (Glassy Navbar)** : verre sombre, trait blanc qui suit la souris sous le menu,
     menus déroulants en verre au survol, loupe qui s'ouvre en champ de recherche (« / » pour ouvrir, Échap pour fermer).
- Version en service dans Sentinelle (barre d'onglets iPhone avec loupe) : `sentinelle/app/gabarits/base.html`
  (script « Barre d'onglets façon iOS 26 ») et `sentinelle/app/static/sentinelle.css` (sections « Barre d'onglets iPhone », « Loupe de verre »).

## Pistes pour le CMS (à valider avec Roger)
- En faire un **choix dans le global « Apparence et menu »** : style du menu = classique / verre (ordinateur, n° 3) /
  pilule qui glisse (n° 2) / barre d'onglets en bas sur téléphone (n° 1). Couleurs tirées des réglages d'apparence
  existants (couleur principale, arrondi --rayon).
- Le site est en Next.js + Tailwind : réécrire en composant React client (`'use client'`), garder le JS en
  requestAnimationFrame, respecter `prefers-reduced-motion`, et la CSP stricte du 112 (pas de script en ligne :
  le filtre SVG peut être un composant, pas un `data:` dans un style si la CSP l'interdit — vérifier `img-src`/`default-src`).
- Pour un site public (visiteurs non techniques) : la barre en bas sur téléphone n'a de sens que pour 3 à 5 rubriques.

## Limites connues
- La vraie réfraction (déformer le contenu de la page derrière) ne marche pas dans Safari : seule la copie des icônes est déformée.
- Testé sur ordinateur (Chromium) ; à vérifier sur iPhone avec Roger.
