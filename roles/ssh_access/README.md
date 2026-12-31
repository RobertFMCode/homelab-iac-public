# ssh_access

Fix 6 of the home lab threat model: no static key opens a lab host.

- Sign-in is by **certificate** from the lab CA (roles `step_ca_ssh`, `ssh_ca`):
  `scripts/lab-ssh-cert.sh` signs in through Authentik with MFA and gets one for
  16 hours. `playbooks/preflight.yml` stops `site.yml` and `patch.yml` when it has
  under half an hour left.
- Each login user's and root's `authorized_keys` holds **only the break-glass key**,
  written whole, so any other key is removed on the next run. It works only from
  the admin PCs (`from=`), and a plain-key sign-in raises Wazuh rule 100570.
- Service users with their own restricted keys (`wazuh_tunnel_users`) are left to
  their roles. pve keeps its own `root@pve` key (`files/pve-root.pub`), which
  Proxmox re-adds at boot; its root file lives in the cluster filesystem.
- New Proxmox guests start with the break-glass key only (`proxmox_guests`), not
  pve root's keys.

With `ssh_breakglass_pubkey` empty (the default) the role changes nothing.

## The break-glass key

Made offline, with a passphrase, and kept off the laptop:

    ssh-keygen -t ed25519 -a 100 -C "lab-break-glass-$(date +%Y%m%d)" -f "/media/admin/OFFLINE/lab-break-glass"

The stick is FAT/exFAT, which shows every file as 0644, and SSH ignores a private
key that others can read ("UNPROTECTED PRIVATE KEY FILE"). Each time it is plugged
in, remount it private first (no sudo; the key stays on the stick):

    dev=$(findmnt -no SOURCE "/media/admin/OFFLINE")
    udisksctl unmount -b "$dev"
    udisksctl mount -b "$dev" -o fmask=0177,dmask=0077

Only the `.pub` line goes in `inventory/group_vars/all/main.yml` as
`ssh_breakglass_pubkey`. To use it, from an admin PC:

    ssh -i "/media/admin/OFFLINE/lab-break-glass" -o IdentitiesOnly=yes -o CertificateFile=none <user>@<host>

## Rollout, one host at a time

Least critical first: canary, target01, monitoring, wazuh, pi4, pi3,
ubuntu-server, services, pve. For each, with another session to it kept open:

    ansible-playbook playbooks/site.yml -l <host> --tags ssh_access

then check the three sign-ins:

    scripts/ssh-access-check.sh <host> "/media/admin/OFFLINE/lab-break-glass"

It asks for the key's passphrase. Want: certificate accepted, break-glass key
accepted, the old `homelab_ed25519` key alone refused. Ways back in if all fail: `pct enter` from pve (containers), the
Proxmox console (VMs), a keyboard and screen (the Pis, the AI PC, pve).

When every host is done, set `wazuh_ssh_access_rules: true` and apply
`-l wazuh --tags wazuh_server`.
