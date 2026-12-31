#!/bin/sh
# credential_process for Caddy's Route 53 plugin (fix 13): one-hour credentials for
# lab-dns-acme in the lab account (terraform/stacks/lab/dns.tf) through IAM Roles
# Anywhere, with services' lab CA certificate (the alloy role renews it daily). The helper wants the leaf and the intermediate apart.
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
awk '/BEGIN CERTIFICATE/{n++} n==1' /run/lab-cert/client.crt > "$d/leaf.crt"
awk '/BEGIN CERTIFICATE/{n++} n>=2' /run/lab-cert/client.crt > "$d/chain.crt"
/usr/local/bin/aws_signing_helper credential-process \
  --certificate "$d/leaf.crt" --intermediates "$d/chain.crt" \
  --private-key /run/lab-cert/client.key \
  --trust-anchor-arn arn:aws:rolesanywhere:us-east-1:333333333333:trust-anchor/00000000-0000-4000-8000-000000000002 \
  --profile-arn arn:aws:rolesanywhere:us-east-1:333333333333:profile/00000000-0000-4000-8000-000000000006 \
  --role-arn arn:aws:iam::333333333333:role/lab-dns-acme
