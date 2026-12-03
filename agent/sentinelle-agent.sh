#!/bin/bash
# Agent Sentinelle : récupère la liste noire du site et recharge Nginx si elle a changé.
# Lancé chaque minute par sentinelle-agent.timer. Configuration : /etc/sentinelle-agent.conf
#   SENTINELLE_URL=http://192.168.1.21   SENTINELLE_CLE=rayane   SENTINELLE_JETON=...
# Sécurité : seules des lignes « deny <adresse ou plage>; » (et des commentaires) sont acceptées,
# jamais d'autre instruction Nginx. Sentinelle injoignable : la liste actuelle est conservée.
set -eu
. /etc/sentinelle-agent.conf
cible=/etc/nginx/sentinelle/liste-noire.conf
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

curl -fsS --max-time 10 -H "Authorization: Bearer ${SENTINELLE_CLE}:${SENTINELLE_JETON}" \
  "${SENTINELLE_URL%/}/api/agent/liste-noire" -o "$tmp" || exit 0

# Validation stricte, ligne par ligne, en bash pur (aucun outil externe dont une erreur
# pourrait passer pour une réussite) : toute ligne inattendue fait refuser la liste entière.
valide='^(#.*|deny [0-9a-fA-F:.]+(/[0-9]{1,3})?;)?$'
while IFS= read -r ligne || [ -n "$ligne" ]; do
  if ! [[ "$ligne" =~ $valide ]]; then
    logger -t sentinelle-agent "liste refusée : ligne inattendue"
    exit 1
  fi
done < "$tmp"

# Pays bloqués : uniquement des lignes « XX 1; ». Sentinelle injoignable ou réponse invalide :
# la table actuelle est conservée (fichier vide créé s'il manque, pour que Nginx démarre).
pays=/etc/nginx/sentinelle/pays.conf
[ -f "$pays" ] || : > "$pays"
tmp_pays="$(mktemp)"
trap 'rm -f "$tmp" "$tmp_pays"' EXIT
pays_ok=0
if curl -fsS --max-time 10 -H "Authorization: Bearer ${SENTINELLE_CLE}:${SENTINELLE_JETON}" \
     "${SENTINELLE_URL%/}/api/agent/pays" -o "$tmp_pays"; then
  pays_ok=1
  while IFS= read -r ligne || [ -n "$ligne" ]; do
    if ! [[ "$ligne" =~ ^(#.*|[A-Z]{2}\ 1\;)?$ ]]; then
      logger -t sentinelle-agent "pays refusés : ligne inattendue"; pays_ok=0; break
    fi
  done < "$tmp_pays"
fi

# Rien de changé (en ignorant les commentaires) : rien à faire.
sans_commentaires() { sed '/^#/d' "$1"; }
change=0
if ! [ -f "$cible" ] || [ "$(sans_commentaires "$tmp")" != "$(sans_commentaires "$cible")" ]; then change=1; fi
if [ "$pays_ok" = 1 ] && [ "$(sans_commentaires "$tmp_pays")" != "$(sans_commentaires "$pays")" ]; then change=1; else pays_ok=0; fi
[ "$change" = 1 ] || exit 0

cp -f "$cible" "$cible.precedent" 2>/dev/null || true
cp -f "$pays" "$pays.precedent"
[ "$pays_ok" = 1 ] && install -m 644 "$tmp_pays" "$pays"
install -m 644 "$tmp" "$cible"
if nginx -t -q 2>/dev/null; then
  systemctl reload nginx
  logger -t sentinelle-agent "liste noire mise à jour : $(sed -n '/^deny/p' "$cible" | wc -l) blocage(s), $(sed -n '/^[A-Z]/p' "$pays" | wc -l) pays"
else
  cp -f "$cible.precedent" "$cible"; cp -f "$pays.precedent" "$pays"
  logger -t sentinelle-agent "liste refusée par nginx -t : ancienne liste remise"
  exit 1
fi
