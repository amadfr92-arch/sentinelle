# Sentinelle : peut-on la vendre ? Petite étude

11/12/2026 · Roger. Version en ligne (modifiable, commentable) : https://claude.ai/artifact/UbThPb6zQf5zYDqTzAJ2Hu
Cette copie est figée à la date ci-dessus ; la version en ligne fait foi si elles diffèrent.

## En bref

Oui, Sentinelle peut se vendre, mais pas tout de suite et pas comme un abonnement grand public : le marché du homelab vit d'outils gratuits, et l'argent se trouve plutôt chez les petites structures qui ont des sites à protéger.

- **Atout principal :** tout réuni dans une seule appli simple, en français, belle sur iPhone, installée en une commande sur Proxmox. Les concurrents gratuits font chacun un morceau.
- **Frein principal :** les passionnés de homelab paient rarement ; les entreprises, elles, demandent de l'assistance, des garanties et un nom déposé.
- **Modèle conseillé :** Sentinelle gratuite pour les particuliers, une offre « installée et surveillée pour vous » vendue aux TPE, artisans et associations, via ta micro-entreprise.
- **Avant de vendre :** changer de nom, faire relire la sécurité du code, écrire les conditions d'utilisation et une politique RGPD, tester chez 3 à 5 amis.
- **Tout de suite :** c'est une excellente pièce pour ton BTS et ton portfolio, sans aucune démarche.

## Ce que Sentinelle sait faire aujourd'hui

Sentinelle couvre en une seule appli ce qui demande d'habitude 3 ou 4 outils séparés.

| Domaine | Ce qui fonctionne déjà |
| --- | --- |
| Sécurité des sites | Lecture en direct des journaux Nginx, détection des attaques, blocage automatique avec récidive, blocage par pays, listes Spamhaus et abuse.ch, vrais robots jamais bloqués |
| Disponibilité | Contrôle de chaque site chaque minute, pannes, temps de réponse, certificat HTTPS, page d'état |
| Serveur Proxmox | Processeur, mémoire, températures, cartes graphiques, santé SMART des disques, courbes 24 h et 7 jours, machines arrêtées, mises à jour en attente, suivi des sauvegardes |
| Accès et intégrité | Alertes de connexion SSH et Proxmox depuis une adresse inconnue, modification de fichiers sensibles |
| Alertes | Notifications iPhone, Telegram avec boutons, résumé du matin, rapport hebdomadaire et mensuel en PDF, mode maintenance |
| Interface | Appli installable sur iPhone, accueil modifiable, thèmes clair, sombre et automatique, carte du monde, recherche globale, Authenticator |
| Installation | Une commande sur l'hôte Proxmox, assistant de premier démarrage, commande à copier pour brancher chaque site |

Ce qui la distingue : elle est **en français**, pensée pour **Proxmox**, et lisible par quelqu'un qui n'est pas expert. Les outils concurrents sont souvent en anglais, plus techniques, et chacun ne couvre qu'une partie de ce tableau.

## Qui pourrait l'acheter

Les clients qui paient sont ceux qui ont un site dont dépend leur activité, pas les passionnés de homelab.

| Client possible | Ce qu'il veut | Prêt à payer ? |
| --- | --- | --- |
| Passionnés de homelab (Proxmox chez soi) | Un tableau de bord joli et complet, gratuit, qu'ils installent eux-mêmes | Très peu : habitués aux outils gratuits ; un don ou une option à quelques euros au mieux |
| Artisans, commerçants, TPE avec un site vitrine | Savoir que le site marche, être prévenus d'une attaque, ne rien avoir à installer | Oui, si c'est un service « clé en main » avec quelqu'un à appeler |
| Freelances et petites agences web | Surveiller les sites de leurs clients, montrer un rapport mensuel | Oui : le rapport mensuel et la page d'état se revendent à leurs clients |
| Associations, clubs, mairies de petites communes | Un site sécurisé sans informaticien | Oui, mais petits budgets et décisions lentes |
| Écoles et centres de formation (BTS SIO, licences pro) | Un outil pédagogique en français pour apprendre la supervision | Peu d'argent, mais une bonne vitrine |

Le point commun des clients qui paient : ils n'ont ni le temps ni l'envie d'installer un serveur Proxmox. Ils achètent **un résultat** (« mon site est surveillé et protégé »), pas un logiciel.

## La concurrence

Aucun concurrent ne fait tout ce que fait Sentinelle, mais chacun de ses morceaux existe déjà, souvent gratuitement.

| Outil | Ce qu'il fait | Ce qu'il ne fait pas (face à Sentinelle) | Prix (approximatif, déc. 2026) |
| --- | --- | --- | --- |
| Uptime Kuma | Disponibilité des sites, page d'état | Pas de sécurité, pas de Proxmox | Gratuit (open source) |
| [UptimeRobot](https://uptimerobot.com/pricing/) | Disponibilité en ligne, alertes | Pas de sécurité ni de serveur ; hébergé aux États-Unis | Gratuit limité, puis environ 7 à 9 $/mois (Solo), 29 à 34 $/mois (Team) |
| [CrowdSec](https://www.crowdsec.net/pricing) | Blocage collaboratif des attaques, très solide | Pas de disponibilité ni de Proxmox ; interface technique, en anglais | Moteur gratuit ; options payantes (réputation d'IP dès environ 49 $/mois) |
| [Netdata](https://www.netdata.cloud/pricing/) | Surveillance très fine des serveurs | Pas de sécurité des sites | Gratuit limité ; offre homelab environ 90 $/an ; pro environ 4,50 $/nœud/mois |
| [Wazuh](https://wazuh.com/cloud/) | Sécurité complète pour entreprises (SIEM) | Lourd à installer, pensé pour des équipes d'experts | Gratuit à installer soi-même ; cloud à partir de plusieurs centaines de $/mois |
| Fail2ban | Blocage des IP qui échouent leurs connexions | Pas d'interface, pas d'alertes iPhone, une machine à la fois | Gratuit |
| Interface Proxmox | État du serveur et des VM | Pas de sécurité des sites, alertes limitées | Gratuit |

Ce que ça veut dire : vendre « un logiciel de plus » à des techniciens sera difficile. Vendre **la tranquillité** à quelqu'un qui n'y connaît rien, avec un seul outil en français, l'est beaucoup moins.

Les prix viennent des pages des éditeurs et de comparateurs (G2, Capterra) ; ils varient selon les sources et sont à vérifier avant toute décision.

## Ce qu'il manque avant de vendre

Le produit est riche ; ce qui manque, c'est tout ce qui permet à un inconnu de l'utiliser sans toi.

1. **Tester chez d'autres.** Sentinelle n'a tourné que chez toi et sur un conteneur de test. Il faut 3 à 5 installations chez des amis, avec des serveurs différents, pour trouver les bugs que ton installation ne montre pas.
2. **Une version sans Proxmox.** Beaucoup de petites entreprises ont leur site chez un hébergeur (OVH, o2switch…). Pour elles, il faudrait une Sentinelle hébergée par toi, qui surveille leur site à distance.
3. **Faire relire la sécurité du code.** Un outil de sécurité qui aurait lui-même une faille serait catastrophique pour ta réputation. Un audit extérieur, même léger, rassure les clients.
4. **Les mises à jour automatiques.** Aujourd'hui, mettre à jour demande une commande sur l'hôte. Pour des clients, il faut que ce soit automatique et sans risque.
5. **Une documentation et une assistance.** Un guide avec captures, une adresse de contact, un délai de réponse annoncé.
6. **Les tests de bout en bout.** Les 70 tests actuels couvrent le code ; il manque des tests qui installent Sentinelle de zéro, automatiquement, à chaque nouvelle version.
7. **Une page de présentation.** Un site simple qui explique en 30 secondes ce que fait Sentinelle, avec des captures.

## Comment gagner de l'argent

Le modèle le plus réaliste est un **service** vendu aux petites structures, avec le logiciel gratuit pour les particuliers. Les prix ci-dessous sont des ordres de grandeur à tester, pas une étude de marché chiffrée.

| Formule | Pour qui | Prix possible | Remarque |
| --- | --- | --- | --- |
| Sentinelle Homelab | Particuliers | Gratuit | Fait connaître le projet ; dons possibles |
| Sentinelle Plus | Particuliers exigeants | 20 à 30 € par an | Options : rapports avancés, thèmes, assistance par mail ; peu de clients attendus |
| Sentinelle pour votre site (service géré) | Artisans, TPE, associations | Mise en place 100 à 200 €, puis 15 à 25 € par mois et par site | Tu héberges et tu surveilles ; le client reçoit les alertes et le rapport mensuel |
| Sentinelle Pro | Freelances, petites agences web | 5 à 8 € par site et par mois | Rapport mensuel à leurs couleurs, page d'état pour leurs clients |

Ordre de grandeur : **20 sites en service géré à 20 € par mois = environ 4 800 € par an** avant cotisations sociales, pour quelques heures par mois. C'est un complément de revenu, pas un salaire, mais il s'ajoute bien à TechVoisin : les mêmes clients (particuliers, artisans) ont souvent un site à surveiller.

Ce service se vend mieux en face à face, auprès des clients de TechVoisin, que par une publicité en ligne.

## Les démarches obligatoires

Avant le premier euro encaissé, six points sont à régler ; aucun n'est compliqué, mais ils ne s'improvisent pas.

| Point | Ce qu'il faut faire | Coût approximatif |
| --- | --- | --- |
| Accord de l'employeur | Vérifier ton contrat d'alternance Akkodis (exclusivité, non-concurrence) : même point bloquant que pour TechVoisin | Gratuit |
| Statut | Micro-entreprise (celle prévue pour TechVoisin peut porter les deux activités), SIRET | Gratuit |
| Nom et marque | « Sentinelle » est trop proche de Microsoft Sentinel, SentinelOne, Thales Sentinel. Choisir un nom distinctif, vérifier sur la base INPI, puis déposer la marque (classes 9 et 42) | Environ 190 € pour une classe à l'INPI, un peu plus par classe ajoutée (à vérifier sur inpi.fr) |
| RGPD | Les adresses IP des visiteurs sont des données personnelles. Le client reste responsable ; toi, tu es son sous-traitant : contrat de sous-traitance (article 28 du RGPD), durée de conservation (déjà réglable, 30 jours), hébergement en France ou en Europe | Gratuit avec des modèles de la CNIL |
| Conditions de vente | CGV et conditions d'utilisation : ce qui est garanti, ce qui ne l'est pas, limite de responsabilité, résiliation | Gratuit avec un modèle, mieux relu par un juriste |
| Assurance | Responsabilité civile professionnelle : un blocage par erreur qui coupe le site d'un client peut lui coûter de l'argent | Quelques centaines d'euros par an, à demander en devis |

Côté licences, les éléments repérés s'y prêtent : drapeaux sous licence MIT, carte Natural Earth dans le domaine public, polices sous licence libre OFL, FastAPI sous licence MIT. Il faut tout de même vérifier la licence de chaque bibliothèque utilisée avant de vendre.

## Plan conseillé

Avancer par étapes, sans rien dépenser tant que des personnes réelles n'ont pas dit qu'elles paieraient.

1. **Maintenant, sans démarche : le BTS.** Présenter Sentinelle dans ton dossier E5/E6 et ton portfolio : supervision, sécurité, sauvegardes, Proxmox, rapport mensuel. C'est déjà sa plus grande valeur pour toi.
2. **D'ici 3 mois : les amis.** Installer Sentinelle Homelab chez 3 à 5 amis, noter ce qui bloque, corriger.
3. **Ensuite : un premier client test.** Proposer le service géré gratuitement pendant 2 mois à un client de TechVoisin (artisan, association), puis lui demander s'il paierait 15 à 25 € par mois.
4. **Si au moins 3 personnes disent oui : les démarches.** Accord Akkodis, SIRET, nouveau nom et marque, CGV, contrat RGPD, assurance.
5. **Puis : la version hébergée et la page de présentation**, pour les sites qui ne sont pas sur Proxmox.

Si l'étape 3 ne donne rien, Sentinelle reste un très beau projet personnel et une vitrine de tes compétences, ce qui est déjà beaucoup.

## Sources

- [Tarifs UptimeRobot](https://uptimerobot.com/pricing/) et [comparatif G2](https://www.g2.com/products/uptimerobot/pricing)
- [Tarifs CrowdSec](https://www.crowdsec.net/pricing)
- [Tarifs Netdata](https://www.netdata.cloud/pricing/) et [offre homelab Netdata](https://www.netdata.cloud/homelab/)
- [Wazuh Cloud](https://wazuh.com/cloud/)
- Prix relevés dans les résultats de recherche le 11/12/2026, souvent via des comparateurs : à confirmer sur les pages officielles avant toute décision. Coût INPI et assurance : ordres de grandeur à vérifier.
