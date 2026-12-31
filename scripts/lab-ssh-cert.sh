#!/usr/bin/env bash
# Get a 16-hour SSH certificate for the lab key from the lab CA (step-ca on the
# ca VM). Opens Authentik in the browser; only members of its lab-ssh group
# get a certificate. OpenSSH and Ansible then use ~/.ssh/homelab_ed25519-cert.pub
# next to the key automatically; authorized_keys still works without it.
#   scripts/lab-ssh-cert.sh            # the lab key
#   KEY=~/.ssh/other_key scripts/lab-ssh-cert.sh
set -euo pipefail
KEY=${KEY:-$HOME/.ssh/homelab_ed25519}
CA_URL=${CA_URL:-https://ca.lab.example.com:9000}
FINGERPRINT=ce073ff061dd407d1da9467ba0508ab75748bfc0f15e0a333954c79795142303   # the lab CA's root (public)
ROOT=${STEPPATH:-$HOME/.step}/lab-root_ca.crt

command -v step >/dev/null || { echo "install the step CLI (v0.31.1) into ~/.local/bin first"; exit 1; }
[ -f "$ROOT" ] || { mkdir -p "$(dirname "$ROOT")"; step ca root "$ROOT" --ca-url "$CA_URL" --fingerprint "$FINGERPRINT"; }

step ssh certificate "$(id -un)@$(hostname -s)" "$KEY.pub" --sign --force \
  --provisioner authentik --ca-url "$CA_URL" --root "$ROOT" --no-agent
step ssh inspect "$KEY-cert.pub" | grep -E "Valid|Principals" -A3
