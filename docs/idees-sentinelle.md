# Idées pour Sentinelle — la banque où piocher

Version en ligne (modifiable) : https://claude.ai/artifact/RXdzMzte8Cftt5GxVQ7XsQ
Copie locale, enrichie au fil du temps. « Déjà en place » = fonctionnalité existante.

## Interface et sensations
1. Skeleton loading — *déjà en place.*
2. Tirer pour actualiser avec le logo « La ronde » animé. — *déjà en place.*
3. Chiffres qui défilent (compteurs animés). — *déjà en place.*
4. Carte qui s'ouvre en page (style App Store). — *déjà en place (Sites, Alertes, Serveur, Carte).*
5. Retour haptique léger (à vérifier en PWA iOS).
6. Petite célébration quand 0 alerte / tout en ligne.
7. Verre qui réagit au défilement.
8. Mode « grand affichage » (gros chiffres de loin).

## Navigation et gestes
9. Palette de commandes (Cmd+K) sur ordinateur.
10. Recherche vocale.
11. Widget iPhone (Scriptable).
12. Appui long sur l'icône → raccourcis.
13. Barre d'onglets au choix.
14. Fil d'Ariane sur ordinateur.
15. Balayer vers le bas pour fermer une fiche.

## Notifications et alertes
16. Réglage fin des alertes (par type, par site).
17. Heures de silence.
18. Regrouper les alertes similaires.
19. Niveaux de gravité (sons différents).
20. Résumé « pendant ton absence ».
21. Alerte de tendance (+300% en 1h).
22. Action directe depuis la notif.
23. Escalade si non vu.

## Données et visualisations
24. Carte de chaleur des attaques (jour × heure). — *déjà en place (widget, 4xx/5xx sur 30 j).*
25. Top 10 IP / pays / chemins.
26. Comparaison semaine vs semaine.
27. Graphe temps réel plus riche.
28. Chronologie d'un incident.
29. Export des graphiques en image.
30. Petite prévision à 7 jours.
31. Score de santé global.

## Sécurité / détection
32. Détection d'attaques plus fine.
33. Réputation d'IP enrichie.
34. Détection d'anomalies.
35. Honeypot.
36. Blocage géographique précis (ville/ASN).
37. Bots déguisés en navigateurs.
38. Journal d'audit des actions.
39. Intégrité des fichiers étendue.

## Supervision serveur / Proxmox
40. Suivi machine par machine.
41. Alerte sauvegarde manquée (déjà en partie).
42. SMART avec prédiction de panne.
43. Température dans le temps (déjà pour disques).
44. Surveillance réseau.
45. Services systemd clés.
46. Redémarrer un conteneur (avec garde-fou).
47. Consommation électrique estimée.

## Sites surveillés
48. Expiration du certificat SSL — *déjà en place.*
49. Test de contenu (page non défigurée).
50. Temps de chargement réel.
51. Surveillance depuis plusieurs endroits.
52. Détection de défiguration (empreinte).
53. Vérification des liens cassés.
54. Page indexable (SEO de base).
55. Capture d'écran automatique.

## Rapports et exports
56. Rapport mensuel PDF — *déjà en place.*
57. Export CSV.
58. Rapport hebdo Telegram — *déjà en place.*
59. Rapport personnalisable.
60. Comparatif mensuel.
61. Rapport « pour un client » simplifié.
62. Archive des rapports.

## Personnalisation
63. Thèmes de couleur supplémentaires.
64. Réorganiser les widgets — *déjà en place.*
65. Choisir les tuiles de l'accueil.
66. Mode simple vs expert.
67. Renommer les sites avec logos.
68. Fond d'écran personnalisé — *déjà en place.*
69. Langue anglaise (surtout Homelab).

## Fiabilité et performance
70. Gardien externe Healthchecks.io (déjà prévu).
71. Auto-réparation (relais tombé).
72. Mode hors-ligne.
73. Sauvegarde/restauration en un clic.
74. Méta-supervision.
75. Historique plus long.

## Accessibilité et confort
76. Mode très contrasté.
77. Taille de texte réglable.
78. Lecture à voix haute des alertes.
79. Respect de « animations réduites » (déjà pour skeleton).
80. Navigation complète au clavier.
81. Mode daltonien.

## Partage / plusieurs personnes
82. Comptes multiples.
83. Page d'état publique — *déjà en place.*
84. Lien en lecture seule d'un rapport.
85. Journal « qui a fait quoi ».
86. Rôles (admin / lecture seule).

## Intégrations
87. Tableau de bord Grafana.
88. Webhook sortant (Discord, Slack, n8n).
89. Lien avec un pare-feu.
90. Listes de blocage externes (déjà en partie).
91. Calendrier (maintenance planifiée).
92. Lien avec le CMS et le homelab.

## Les gros chantiers (plus tard)
93. Vraie app native iOS (Live Activities, Dynamic Island, widgets).
94. IA locale qui résume les menaces.
95. Détection d'intrusion avancée (Suricata / CrowdSec).
96. Multi-serveurs (plusieurs Proxmox).
97. Version commercialisable (SaaS).
98. Application Apple Watch.
