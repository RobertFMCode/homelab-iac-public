#!/usr/bin/env bash
# The three sign-ins roles/ssh_access must leave: certificate yes, break-glass key
# yes, plain lab key refused. Usage: scripts/ssh-access-check.sh <inventory host> [break-glass key file]
set -u
host=${1:?inventory host}; bg=${2:-}
cd "$(dirname "$0")/.." || exit 1
# ansible-inventory doesn't render templates ({{ addr.x }}); a local debug does.
read -r addr user < <(ansible "$host" -m ansible.builtin.debug \
  -a "msg='{{ ansible_host }} {{ ansible_user }}'" 2>/dev/null | sed -n 's/.*"msg": "\(.*\)".*/\1/p')
[ -n "${addr:-}" ] || { echo "unknown host $host"; exit 1; }
key=~/.ssh/homelab_ed25519
base=(-o ControlMaster=no -o ControlPath=none -o IdentitiesOnly=yes -o IdentityAgent=none
      -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes)
try() { if ssh "${base[@]}" "$@" "$user@$addr" true 2>/dev/null; then echo accepted; else echo refused; fi; }
fail=0
# -i alone loads $key-cert.pub; naming it with CertificateFile too unpairs it from the key.
c=$(try -i "$key" -o PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com)
echo "certificate:     $c (want accepted)"; [ "$c" = accepted ] || fail=1
p=$(try -i "$key" -o PubkeyAcceptedAlgorithms=ssh-ed25519)
echo "plain lab key:   $p (want refused)"; [ "$p" = refused ] || fail=1
if [ -n "$bg" ]; then
  # Not BatchMode: the key has a passphrase.
  if ssh "${base[@]/BatchMode=yes/BatchMode=no}" -i "$bg" -o CertificateFile=none "$user@$addr" true; then b=accepted; else b=refused; fi
  echo "break-glass key: $b (want accepted)"; [ "$b" = accepted ] || fail=1
else
  echo "break-glass key: not checked (pass its file as the second argument)"
fi
exit "$fail"
