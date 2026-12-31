#!/usr/bin/env bash
# Give the Kali VM its own network on this laptop, one that reaches only the lab
# targets. Without it Kali leaves through the laptop's address, which the UniFi
# firewall lets into Management and Servers on every port (threat model, 3).
#   sudo scripts/kali-net.sh             # lab only (the normal state)
#   sudo scripts/kali-net.sh --updates   # also the internet, for apt; rerun without it after
# Creates the libvirt network "kali" and an nftables table, loaded at every boot.
# Safe to rerun. Undo: sudo scripts/kali-net.sh --remove
set -euo pipefail

NET=kali
BRIDGE=virbr-kali                # the rules match this bridge, whatever address Kali uses
SUBNET=192.168.250               # /24, only on this laptop
LAB=198.19.10.0/24                # the targets behind OPNsense
LAB_FIREWALL=198.19.10.1          # OPNsense itself isn't a target
RULES=/etc/nftables-kali.nft
UNIT=/etc/systemd/system/kali-net.service

[ "$(id -u)" = 0 ] || { echo "run it with sudo"; exit 1; }

updates=
case "${1:-}" in
  "") ;;
  --updates) updates=1 ;;
  --remove)
    systemctl disable --now kali-net.service 2>/dev/null || true
    virsh net-destroy "$NET" 2>/dev/null || true
    virsh net-undefine "$NET" 2>/dev/null || true
    nft delete table inet kali_net 2>/dev/null || true
    rm -f "$RULES" "$UNIT"
    systemctl daemon-reload
    echo "removed; a VM still set to the network \"$NET\" won't start until you change it"
    exit 0 ;;
  *) echo "usage: $0 [--updates | --remove]"; exit 1 ;;
esac

for cmd in nft virsh; do
  command -v "$cmd" >/dev/null || { echo "$cmd is missing (apt install nftables libvirt-clients)"; exit 1; }
done

# Every private range, this laptop's Docker and VM networks and the tailnet included.
internet=
[ -z "$updates" ] || internet="ip daddr != { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } accept"

# A drop here is final, even where libvirt's, Docker's or ufw's own rules would
# accept the packet.
cat > "$RULES" <<EOF
# Managed by homelab-iac scripts/kali-net.sh
table inet kali_net
delete table inet kali_net
table inet kali_net {
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname "$BRIDGE" jump from_kali
  }
  chain from_kali {
    ip daddr $LAB_FIREWALL counter drop
    ip daddr $LAB accept
    $internet
    counter drop
  }
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "$BRIDGE" jump to_laptop
  }
  chain to_laptop {
    ct state established,related accept
    udp dport { 53, 67 } accept
    tcp dport 53 accept
    counter drop
  }
}
EOF
cat > "$UNIT" <<EOF
# Managed by homelab-iac scripts/kali-net.sh
[Unit]
Description=Keep the Kali VM on the lab network only
After=nftables.service ufw.service libvirtd.service virtnetworkd.service
[Service]
Type=oneshot
RemainAfterExit=yes
# The network starts only here, after its rules: if they don't load, Kali has no network.
ExecStart=$(command -v nft) -f $RULES
ExecStart=-$(command -v virsh) net-start $NET
[Install]
WantedBy=multi-user.target
EOF

if ! virsh net-info "$NET" >/dev/null 2>&1; then
  xml=$(mktemp)
  trap 'rm -f "$xml"' EXIT
  cat > "$xml" <<EOF
<network>
  <name>$NET</name>
  <forward mode='nat'/>
  <bridge name='$BRIDGE'/>
  <ip address='$SUBNET.1' netmask='255.255.255.0'>
    <dhcp><range start='$SUBNET.100' end='$SUBNET.200'/></dhcp>
  </ip>
</network>
EOF
  virsh net-define "$xml"
fi
virsh net-autostart --disable "$NET" >/dev/null
systemctl daemon-reload
systemctl enable --quiet kali-net.service
systemctl restart kali-net.service
virsh net-list --name | grep -x "$NET" >/dev/null || { echo "the network didn't start: journalctl -u kali-net"; exit 1; }

echo
if [ -n "$updates" ]; then
  echo "Kali can reach the lab and the internet. Rerun without --updates when done."
else
  echo "Kali can reach the lab targets only."
fi
echo "Your VMs:"
virsh list --all --name
echo "Shut Kali down, then move it here: virt-xml <name> --edit --network network=$NET"
