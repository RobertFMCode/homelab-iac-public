# step_ca

Fix 8 of the home lab threat model: the lab CA on a VM of its own (`ca`, 130,
198.18.30.25), instead of a container on services beside the proxy, sign-on and vault.
The same CA moves: same root, intermediate and SSH user key, so nothing that trusts
it changes.

Part 1 (this role): step-ca and the step CLI from smallstep's packages, checked
against the release checksums; the `step` user; `/etc/step-ca` (0700); a hardened
systemd unit. The service stays stopped (`step_ca_enabled: false`) until part 2
copies the CA's files in.

## Building the VM

1. `ansible-playbook playbooks/site.yml -l pve --tags guests` clones it from the
   template with only the break-glass key (roles/ssh_access).
2. Its first run uses that key, since it doesn't trust the CA yet. On an admin PC,
   with the stick mounted private (roles/ssh_access/README.md):

       ssh-add -t 900 "/media/admin/OFFLINE/lab-break-glass"
       ansible-playbook playbooks/site.yml -l ca --tags base,ssh_ca,ssh_access \
         --private-key "/media/admin/OFFLINE/lab-break-glass"
       ssh-add -d "/media/admin/OFFLINE/lab-break-glass"

   Rule 100570 alerts on those sign-ins, as it should.
3. From then on certificates work:
   `ansible-playbook playbooks/site.yml -l ca --tags step_ca,observe,auditd --skip-tags alloy`.
   Alloy waits for part 2: cloud-init names the VM ca.lab.example.com, so on
   the VM that name is itself, where no CA answers until the move (built Dec 27).

## Part 2, the move (playbooks/ca-move.yml)

The same CA moves: config, certificates, the intermediate and SSH user keys, the
password file and the database. The root key does not. It signs only a new
intermediate (in 2036, or after a compromise), so it lives offline,
encrypted, in more than one place.

### Before the move: the root key, offline

On an admin PC with a lab certificate (`scripts/lab-ssh-cert.sh`) and the stick
mounted private (roles/ssh_access/README.md):

    K=/var/lib/docker/volumes/services_step/_data/secrets/root_ca_key
    ssh root@198.18.30.23 "cat $K" > "/media/admin/OFFLINE/lab-root-ca-key"
    ssh root@198.18.30.23 "sha256sum $K"; sha256sum "/media/admin/OFFLINE/lab-root-ca-key"
    grep -c ENCRYPTED "/media/admin/OFFLINE/lab-root-ca-key"   # 1: still encrypted

The two checksums must match. Then make the second offline copy. Without the CA
password the key is useless; without the key the password signs nothing.

### The move

    ansible-playbook playbooks/ca-move.yml -e ca_root_key_saved=yes
    ansible-playbook playbooks/site.yml -l pi3 --tags dns
    ansible-playbook playbooks/site.yml -l services --tags docker
    ansible-playbook playbooks/site.yml -l ca --tags step_ca,step_ca_ssh,alloy

The playbook stops the container, streams the files to the VM (the root key left
behind, nothing written on the laptop), rewrites `/home/step` to `/etc/step-ca`,
checks the root's fingerprint and starts step-ca, then removes the stopped
container. Its volume stays on services about a week, for going back, then
`docker volume rm services_step` (with it the last copy of the root key on a lab host).

Going back, before the container is removed: `docker compose start step-ca` in
`/opt/services`, and revert this branch. After: revert, re-run compose on services.

## Backup

Every night at 04:45 the offsite_backup role stops step-ca for the seconds `tar`
takes, archives `/etc/step-ca` to `/var/backups/lab-ca` (14 days), encrypts it with
the lab's age key and uploads it under `ca/` in the lab-backups bucket
(`lab-backup-writer-ca`: upload only). The root key isn't in it.

To restore onto a rebuilt `ca`: download the newest `ca/ca-*.tgz.age` with the admin
login, `age -d -i ~/.config/lab-backup/age.key` it on an admin PC, stream the archive
to the VM into an empty `/etc/step-ca` (`sudo tar -C /etc/step-ca -xzf -`), then
`chown -R step:step /etc/step-ca` and start step-ca. No path rewrite is needed.
