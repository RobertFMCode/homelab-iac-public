"""Wazuh integration: post an alert to ntfy.

Wazuh runs it through the custom-ntfy wrapper as: custom-ntfy <alert file> <api key> <hook url>.
The api key is the ntfy token (Bearer). Passwords that honeypot visitors try are still
left out: anyone who can read the topic would see them.
"""
import json
import os
import ssl
import sys
import urllib.request

# Wazuh's bundled Python doesn't use the system's certificate store.
SYSTEM_CA = "/etc/ssl/certs/ca-certificates.crt"


def main():
    alert_file, token, hook_url = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(alert_file) as f:
        alert = json.load(f)

    rule = alert.get("rule", {})
    data = alert.get("data", {})
    agent = alert.get("agent", {}).get("name", "unknown")
    level = int(rule.get("level", 0))

    lines = [rule.get("description", "Wazuh alert"), f"Agent: {agent}"]
    src = data.get("src_host") or data.get("srcip") or data.get("src_ip")
    if src:
        lines.append(f"Source: {src}")
    logdata = data.get("logdata")
    if isinstance(logdata, dict):
        for key in ("USERNAME", "PATH", "USERAGENT", "LOCALVERSION", "REMOTEVERSION"):
            if logdata.get(key):
                lines.append(f"{key.title()}: {logdata[key]}")
    lines.append(f"Rule {rule.get('id')}, level {level}")

    request = urllib.request.Request(
        hook_url,
        data="\n".join(lines)[:3800].encode(),
        method="POST",
        headers={
            "Title": f"Wazuh alert on {agent}".encode("ascii", "replace").decode(),
            "Priority": "urgent" if level >= 14 else "high",
            "Tags": "rotating_light",
            "Authorization": f"Bearer {token}",
        },
    )
    context = ssl.create_default_context(cafile=SYSTEM_CA if os.path.exists(SYSTEM_CA) else None)
    urllib.request.urlopen(request, timeout=10, context=context).read()


if __name__ == "__main__":
    main()
