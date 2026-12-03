#!/bin/bash
# Relais des connexions vers Sentinelle : lit le journal système en direct et transmet UNIQUEMENT les lignes de
# connexion (SSH, interface Proxmox) à Sentinelle, en UDP 5515, au format « machine|ligne ». Lecture seule :
# ne modifie rien sur la machine. Arrêt : systemctl disable --now sentinelle-relais-connexions
SENTINELLE="${SENTINELLE_HOTE:-192.168.1.21}"
MACHINE="${SENTINELLE_MACHINE:-$(hostname -s)}"
envoyer() { printf '%s|%s' "$MACHINE" "${1:0:900}" > "/dev/udp/$SENTINELLE/5515" 2>/dev/null || true; }
# Connexions réussies à l'interface web Proxmox (le journal d'accès donne l'IP) : seulement sur l'hôte Proxmox.
if [ -f /var/log/pveproxy/access.log ]; then
  tail -F -n 0 /var/log/pveproxy/access.log 2>/dev/null | while IFS= read -r ligne; do
    case "$ligne" in *"access/ticket"*" 200 "*) envoyer "$ligne" ;; esac
  done &
fi
journalctl -f -n 0 -o cat -t sshd -t sshd-session -t pvedaemon -t pveproxy | while IFS= read -r ligne; do
  case "$ligne" in
    *Accepted*|*Failed*|*"Invalid user"*|*"authentication failure"*) envoyer "$ligne" ;;
  esac
done
