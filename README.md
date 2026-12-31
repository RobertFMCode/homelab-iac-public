# homelab-iac

> **Public copy.** A sanitized copy of the private repository that builds my home lab.
> Addresses use the reserved 198.18.0.0/15 range, names use `lab.example.com`, and
> account names, IDs, keys and certificates are placeholders. The encrypted vault file is left
> out; [`vault.yml.example`](inventory/group_vars/all/vault.yml.example) lists the names it holds.
> Write-up: [rfmcybersecure.com/homelab](https://rfmcybersecure.com/homelab.html).

The AWS side (`terraform/`, `policy/` and `aws/`, which some comments here point to) has its own
copy: [aws-org-terraform](https://github.com/RobertFMCode/aws-org-terraform). The Kubernetes
cluster is in [k3s-hardening-public](https://github.com/RobertFMCode/k3s-hardening-public).

Ansible inventory and roles for the home lab. Run from this folder on the control node.

## Wazuh dashboards

The lab's Wazuh dashboards are kept as code: `tools/wazuh_dashboards.py` writes them as
saved objects to `roles/wazuh_dashboards/files/*.ndjson`, and the `wazuh_dashboards` role
imports them. After changing the script, run it and commit both. To apply (the
`wazuh_server` tag also installs the rules, including the `lab` group the dashboards use):

```
ansible-playbook playbooks/site.yml --limit wazuh --tags wazuh_server
```

The role needs `vault_wazuh_admin_password` (the `admin` password from
`wazuh-passwords.txt` in `wazuh-install-files.tar`) in the vault. Dashboards titled
"(share-safe)" show no addresses, host names or user names, for screenshots.

Falco events from the k3d cluster arrive over syslog (TCP 514, from
`wazuh_syslog_sources` only) and are decoded by `roles/wazuh_server/files/falco_*.xml`.
The role also refreshes the `wazuh-alerts-*` index pattern's field list after each import,
so panels on fields from a new source (such as Falco's) work once its first alert is indexed
and the role has run again. They list
`rule.description`, so lab rule descriptions must not contain those either. Alerts
indexed before Dec 18 may still carry the honeypot's old description with the source
address: pick a later time range for screenshots.

Agents enroll on port 1515 only with the password `vault_wazuh_enrollment_password`
(`use_password` in the manager's `ossec.conf`). The `wazuh_agent` role writes it to
`/var/ossec/etc/authd.pass` only while a host has no agent key, starts the agent, waits for
the key and deletes the file, so no enrolled host, the attack lab's included, keeps it.
To re-enroll a host, remove its agent on the manager (`manage_agents -r <id>`), empty its
`client.keys` and rerun the role.

## SSH certificates

Every host accepts SSH user certificates from the lab CA (step-ca on services,
roles `step_ca_ssh` and `ssh_ca`). A certificate lasts 16 hours and is issued
only after an Authentik sign-in with MFA, to members of the Authentik group
`lab-ssh`. It carries the principals `sysadmin`, `root`, `piadmin` and `aiadmin` (the AI PC), and
each host accepts it only for its own login name. Keys in `authorized_keys`
still work as the fallback.

```sh
scripts/lab-ssh-cert.sh      # opens Authentik, writes ~/.ssh/homelab_ed25519-cert.pub
```

OpenSSH and Ansible use the certificate next to the key automatically. The
Authentik app is `step-ca` (OAuth2, confidential, authorization code only); its
email scope mapping marks the address verified, which step-ca requires. The
client secret is `vault_step_oidc_client_secret`. Tested Dec 21: certificate-only
sign-in on all eight hosts, a wrong login name refused, an expired certificate
refused, and each sign-in in Wazuh (rule 5715) with the certificate's ID.

## Log shipping (mutual TLS)

Alloy on every host but monitoring pushes logs to Loki through Caddy on services
(`https://loki.lab.example.com`) with a 24-hour client certificate from the
lab CA (`roles/alloy/tasks/client_cert.yml`; `alloy-cert-renew.timer` renews it
with 8 hours left), and the certificate is its only credential. Caddy checks the
certificate against the lab root and lets a push through only when its name is one
of the hosts in the Caddyfile's map (`<host>.lab.example.com`); taking a
name out revokes that host. The hosts' push passwords were dropped on Dec 22,
after the first unattended renewals. Falco on k3d (falcosidekick) has one too,
`falco.lab.example.com`, kept valid by k3s-hardening's
`scripts/falco-cert.sh`, so no push uses a password.

Caddy doesn't forward a push to Loki itself: its `map` sends each certificate name to
that sender's own listener on the Loki relay (`loki-relay`, an Alloy container in the
services stack, `loki-relay.alloy`), which overwrites the `host` label before passing
the lines to Loki. A host can't store lines under another host's name (tested Dec 24:
a push with pi3's certificate claiming `host="target01"` is stored as `dns01`). The
labels are the ones the hosts already used (dns01, sensor01, decoy01 and the rest), and
Falco's events get `host="falco"`. Adding a sender means a line in the Caddyfile's map
and a listener in `loki-relay.alloy`. The relay holds lines only in memory, so a crash
of the relay (not a restart) can lose about a second of logs. Hosts get and renew
certificates from step-ca on port
9000, which is open only to the lab hosts and admin PCs
(`compose_port_allowlist` in `host_vars/services.yml`).

Alloy retries Loki forever (backing off to at most `alloy_loki_max_backoff`, 1m),
so an outage of Loki or Caddy delays logs instead of dropping them: tested Dec 22
with Loki stopped for five minutes, every line arrived.

## Backups

| What | Where | How often | Kept |
|---|---|---|---|
| Authentik database (`pg_dump -Fc`) | services `/opt/authentik/backups` | nightly ~03:30 | 14 days |
| Vaultwarden (SQLite online backup, RSA key, attachments) | services `/opt/services/backups` | nightly ~04:15 | 14 days |
| Both, age-encrypted | S3 `lab-backups-<account>/services/` | nightly ~04:15 | 90 days, locked for 30 |
| Uptime Kuma and Grafana (SQLite online backup, plus Kuma's uploads) | monitoring `/opt/monitoring/backups` | nightly ~04:30 | 14 days |
| Both, age-encrypted | S3 `lab-backups-<account>/monitoring/` | nightly ~04:30 | 90 days, locked for 30 |

Not copied: Prometheus and Loki data (they refill, and every config is in this
repo), Grafana's plugins (downloaded again), and ntfy's `user.db` (rebuilt from
the vault at start).

The off-host copy (`roles/offsite_backup`, `terraform/stacks/lab/backups.tf`) uploads with
IAM Roles Anywhere credentials from each host's lab CA certificate. Each host has
its own role (`lab-backup-writer`, `lab-backup-writer-monitoring`) that may only
upload under its own prefix, so a host can't read, list or delete what's there,
nor write another host's copies, and Object Lock in compliance mode stops anyone,
the account's admin included, deleting a copy for 30 days. Files are
encrypted with an age public key before upload; **the private key is not in the
lab** (offline copies).
Grafana alerts ("Off-host backup is overdue") if the last success is over 36
hours old.

Restore (tested Dec 21 for services and Dec 22 for monitoring; both matched live):

```sh
aws s3 cp --profile lab-admin s3://lab-backups-<account>/services/<file>.age .
age -d -i ~/.config/lab-backup/age.key -o <file> <file>.age
# Authentik: pg_restore -U authentik -d authentik --clean into a stopped server
# Vaultwarden: untar into the services_vw volume with the container stopped
# Kuma, Grafana: untar into monitoring_kuma / monitoring_grafana with the container stopped
```

## The AI PC

`ubuntu-server` (group `ai_hosts`) runs Ollama and Open WebUI on an RTX 3090 for
the AI SOC assistant. It sits alone on the AI VLAN (198.18.80.x), whose UniFi rules
let it reach only DNS on pi3, Wazuh (1514, 1515), services (443 and step-ca's
9000) and the internet; the admin PCs reach its SSH, monitoring its node_exporter
and services its Open WebUI (8080, behind Caddy at `assistant.lab`). People sign
in through Authentik (app `open-webui`, authentik Admins only; client secret
`vault_open_webui_oidc_client_secret`); Open WebUI's password sign-in is off (`ENABLE_PASSWORD_AUTH`).

It isn't always on, so it is left out of the "host stopped logging" alert, Phase
E's agent count and the nightly netscan, and patches alone in `phase_f`. It logs in
as `aiadmin`; Ubuntu 26.04's default sudo-rs doesn't work with Ansible, so the
host uses `sudo.ws` (`ansible_become_exe`). Ollama and its settings (Phase 0 of
the build plan) are installed by hand for now.

## What the attack lab and Kali can reach

- **Lab network:** Caddy answers the lab only on `loki.lab.example.com`, for
  log shipping. Every other name returns 403 to it (`@lab` in the Caddyfile).
- **Kali VM:** `sudo scripts/kali-net.sh` on the laptop creates a libvirt network,
  `kali`, that reaches only the lab targets: not Management, Servers, the laptop,
  the tailnet or OPNsense itself. `--updates` adds the internet for `apt` until the
  script is rerun without it, and `--remove` undoes it. The rules load at every boot,
  and the network starts only after them. Move the VM with
  `virt-xml <name> --edit --network network=kali`.
- **Monitoring ports:** on monitoring, Grafana's port answers only Caddy and
  Prometheus's answers nothing (`compose_port_allowlist`).

## Images and scanning

Every image in `roles/compose_stack/files` is pinned by version and digest (the
Caddy build too, with its Route 53 plugin and the Roles Anywhere helper it builds), and every GitHub Action by
commit. Renovate (`renovate.json`) opens update pull requests on Monday mornings:
the monitoring stack's minor, patch and digest updates in one, each major version
on its own, nothing merged automatically. Authentik and its Postgres, installed by
hand in `/opt/authentik` on services, aren't covered yet.

`.github/workflows/security.yml`:

- **code**, which fails on anything new: Trivy's misconfiguration scan, Checkov
  (Dockerfile, GitHub Actions, Ansible) and Semgrep (workflows, Dockerfile,
  compose, shell, secrets). Accepted findings, each with its reason, are in
  `.trivyignore` and `.checkov.yaml`.
- **images**, report only: Trivy's high and critical vulnerabilities with a fix
  available, per pinned image, in the run's summary and a downloadable report.
  It also runs every Monday. The Caddy row is the base image; the Caddy actually
  running is rebuilt from it.

Results go to the job summary.

## Patching

Unattended upgrades install security updates nightly. `playbooks/patch.yml` does the
rest by hand, one phase at a time: full upgrade, reboot only when
`/var/run/reboot-required` says so, purge old kernels, then health checks (Wazuh
agent connected, containers healthy, DNS answering, no new failed units). Proxmox
guests get a `pre-patch-<date>` snapshot first. Run without a phase, it refuses.

```sh
ansible-playbook playbooks/patch.yml --tags phase_a   # Wazuh server (before any agent)
ansible-playbook playbooks/patch.yml --tags phase_b   # canary, target01
ansible-playbook playbooks/patch.yml --tags phase_c   # monitoring, services
ansible-playbook playbooks/patch.yml --tags phase_d   # pi4, then pi3 (DNS)
ansible-playbook playbooks/patch.yml --tags phase_e   # pve: every guest restarts
ansible-playbook playbooks/patch.yml --tags phase_f   # the AI PC, when it is on
```

`base_remove_packages` (per group, e.g. `inventory/group_vars/pis.yml`) lists
packages a host doesn't need; the base role and the patch playbook purge them.
