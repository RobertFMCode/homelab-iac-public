#!/usr/bin/env python3
"""Build the lab's Wazuh dashboards as OpenSearch Dashboards saved objects.

The Wazuh dashboard is OpenSearch Dashboards, so a dashboard is a set of saved
objects (visualizations, saved searches and the dashboard that lays them out).
This script writes one NDJSON file per dashboard into
roles/wazuh_dashboards/files/, and the wazuh_dashboards role imports them
through the dashboard's saved objects API.

Edit the dashboards here, run `python3 tools/wazuh_dashboards.py`, and commit
the script and the NDJSON together. To add a dashboard for a new project,
write a function like suricata() below and add it to DASHBOARDS.

Conventions
- Every object id starts with "lab-", so the lab's objects never clash with
  Wazuh's own and an import overwrites only them.
- Index pattern references hold the placeholder __WAZUH_ALERTS__. The role
  swaps in the id of the dashboard's existing wazuh-alerts-* index pattern.
- Dashboards whose title ends in "(share-safe)" show only counts, rule names
  and categories: no IP addresses, host names, user names or raw logs, so a
  screenshot of them can go on the website without redaction. The other
  dashboards are for investigating and show those details.
"""
import json
import pathlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "roles" / "wazuh_dashboards" / "files"
PATTERN = "__WAZUH_ALERTS__"
TIME = "timestamp"
OSD_VERSION = "2.19.0"

# Lab-written Wazuh rules (OpenCanary now, the detection-as-code repo's later) carry
# the group "lab". rule.id is a keyword field, so an id range can't be used: it
# would compare as text and catch Wazuh's rule 1002.
CUSTOM_RULES = "rule.groups:lab"
SURICATA = "rule.groups:suricata and data.event_type:alert"
HONEYPOT = "rule.id:100200"
SSH_FAIL = "rule.groups:sshd and rule.groups:authentication_failed"
SSH_BRUTE = "rule.groups:sshd and rule.groups:authentication_failures"
FIM = "rule.groups:syscheck"
FALCO = "rule.groups:falco"
SCA_CHECK = "rule.groups:sca and data.sca.type:check"

# OpenCanary log types (see opencanary/logger.py), grouped into services.
CANARY_SERVICES = [
    ("FTP", "data.logtype:2000"),
    ("HTTP", "data.logtype:(3000 or 3001)"),
    ("SSH", "data.logtype:(4000 or 4001 or 4002)"),
    ("Telnet", "data.logtype:6001"),
    ("MySQL", "data.logtype:8001"),
    ("VNC", "data.logtype:12001"),
    ("RDP", "data.logtype:14001"),
    ("Redis", "data.logtype:17001"),
    ("Port scan", "data.logtype:(5001 or 5002 or 5003 or 5004 or 5005)"),
]
CANARY_COLORS = {"FTP": "#54B399", "HTTP": "#6092C0", "SSH": "#D36086", "Telnet": "#9170B8",
                 "MySQL": "#CA8EAE", "VNC": "#D6BF57", "RDP": "#B9A888", "Redis": "#DA8B45",
                 "Port scan": "#AA6556"}

LEVEL_BANDS = [
    ("Low (0-6)", "rule.level <= 6"),
    ("Medium (7-11)", "rule.level >= 7 and rule.level <= 11"),
    ("High (12+)", "rule.level >= 12"),
]
LEVEL_COLORS = {"Low (0-6)": "#54B399", "Medium (7-11)": "#D6BF57", "High (12+)": "#E7664C"}


def kql(q):
    return {"query": q, "language": "kuery"}


# --- aggregations -------------------------------------------------------------

def count(id_="1", label=None):
    a = {"id": id_, "enabled": True, "type": "count", "params": {}, "schema": "metric"}
    if label:
        a["params"]["customLabel"] = label
    return a


def metric(type_, field, label, id_="1"):
    return {"id": id_, "enabled": True, "type": type_, "schema": "metric",
            "params": {"field": field, "customLabel": label}}


def date_hist(id_="2", schema="segment"):
    return {"id": id_, "enabled": True, "type": "date_histogram", "schema": schema,
            "params": {"field": TIME, "useNormalizedOpenSearchInterval": True,
                       "scaleMetricValues": False, "interval": "auto",
                       "drop_partials": False, "min_doc_count": 1,
                       "extended_bounds": {}}}


def terms(field, size, label, id_="3", schema="group", other=False, missing=False):
    return {"id": id_, "enabled": True, "type": "terms", "schema": schema,
            "params": {"field": field, "orderBy": "1", "order": "desc", "size": size,
                       "otherBucket": other, "otherBucketLabel": "Other",
                       "missingBucket": missing, "missingBucketLabel": "Missing",
                       "customLabel": label}}


def filters(pairs, id_="3", schema="group"):
    return {"id": id_, "enabled": True, "type": "filters", "schema": schema,
            "params": {"filters": [{"input": kql(q), "label": lbl} for lbl, q in pairs]}}


# --- visualization params -----------------------------------------------------

def xy_params(chart, stacked=True, legend="right", horizontal=False):
    mode = "stacked" if stacked else "normal"
    if horizontal:
        cat_pos, val_pos = "left", "bottom"
    else:
        cat_pos, val_pos = "bottom", "left"
    return {
        "type": chart,
        "grid": {"categoryLines": False},
        "categoryAxes": [{
            "id": "CategoryAxis-1", "type": "category", "position": cat_pos, "show": True,
            "style": {}, "scale": {"type": "linear"},
            "labels": {"show": True, "filter": True, "truncate": 200,
                       "rotate": 0},
            "title": {}}],
        "valueAxes": [{
            "id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": val_pos,
            "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
            "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
            "title": {"text": "Count"}}],
        "seriesParams": [{
            "show": True, "type": "line" if chart == "line" else "histogram", "mode": mode,
            "data": {"label": "Count", "id": "1"}, "valueAxis": "ValueAxis-1",
            "drawLinesBetweenPoints": True, "lineWidth": 2, "interpolate": "linear",
            "showCircles": True}],
        "addTooltip": True, "addLegend": legend is not None,
        "legendPosition": legend or "right",
        "times": [], "addTimeMarker": False, "labels": {"show": False},
        "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full",
                          "color": "#E7664C"},
    }


def metric_params(color="#006BB4"):
    return {"addTooltip": True, "addLegend": False, "type": "metric",
            "metric": {"percentageMode": False, "useRanges": False,
                       "colorSchema": "Green to Red", "metricColorMode": "None",
                       "colorsRange": [{"from": 0, "to": 10000}],
                       "labels": {"show": True}, "invertColors": False,
                       "style": {"bgFill": "#000", "bgColor": False, "labelColor": False,
                                 "subText": "", "fontSize": 48}}}


def pie_params():
    return {"type": "pie", "addTooltip": True, "addLegend": True,
            "legendPosition": "right", "isDonut": True,
            "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}}


def table_params(per_page=10):
    return {"perPage": per_page, "showPartialRows": False, "showMetricsAtAllLevels": False,
            "showTotal": False, "totalFunc": "sum", "percentageCol": ""}


# --- saved objects ------------------------------------------------------------

def search_source(query="", with_index=True, filters_=None):
    s = {"query": kql(query), "filter": filters_ or []}
    if with_index:
        s["indexRefName"] = "kibanaSavedObjectMeta.searchSourceJSON.index"
    return s


def vis(id_, title, type_, params, aggs, query="", description="", colors=None):
    ui = {"vis": {"colors": colors}} if colors else {}
    return {
        "id": id_, "type": "visualization",
        "attributes": {
            "title": title, "description": description, "version": 1,
            "visState": json.dumps({"title": title, "type": type_, "params": params,
                                    "aggs": aggs}),
            "uiStateJSON": json.dumps(ui),
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source(query))},
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern", "id": PATTERN}],
        "migrationVersion": {"visualization": "7.10.0"},
    }


def markdown(id_, title, text):
    params = {"fontSize": 12, "openLinksInNewTab": False, "markdown": text}
    return {
        "id": id_, "type": "visualization",
        "attributes": {
            "title": title, "description": "", "version": 1,
            "visState": json.dumps({"title": title, "type": "markdown", "params": params,
                                    "aggs": []}),
            "uiStateJSON": "{}",
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                search_source(with_index=False))},
        },
        "references": [],
        "migrationVersion": {"visualization": "7.10.0"},
    }


def saved_search(id_, title, query, columns):
    return {
        "id": id_, "type": "search",
        "attributes": {
            "title": title, "description": "", "hits": 0, "version": 1,
            "columns": columns, "sort": [[TIME, "desc"]],
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source(query))},
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern", "id": PATTERN}],
        "migrationVersion": {"search": "7.9.3"},
    }


def dashboard(id_, title, description, layout, time_from="now-7d", query=""):
    """layout: rows of (object, width, height); widths in a 48-column grid."""
    panels, refs, y = [], [], 0
    for row in layout:
        x, row_h = 0, 0
        for obj, w, h in row:
            n = len(panels)
            # Stat tiles carry their own label and the about text needs no title.
            vtype = json.loads(obj["attributes"].get("visState", "{}")).get("type")
            config = {"hidePanelTitles": True} if vtype in ("metric", "markdown") else {}
            panels.append({
                "version": OSD_VERSION, "panelIndex": str(n + 1),
                "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(n + 1)},
                "embeddableConfig": config, "panelRefName": f"panel_{n}",
            })
            refs.append({"name": f"panel_{n}", "type": obj["type"], "id": obj["id"]})
            x += w
            row_h = max(row_h, h)
        assert x <= 48, f"{title}: row wider than the grid"
        y += row_h
    return {
        "id": id_, "type": "dashboard",
        "attributes": {
            "title": title, "description": description, "hits": 0, "version": 1,
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
            "timeRestore": True, "timeFrom": time_from, "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 300000},
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                search_source(query, with_index=False))},
        },
        "references": refs,
        "migrationVersion": {"dashboard": "7.9.3"},
    }


def stat(id_, title, query, label):
    return vis(id_, title, "metric", metric_params(), [count(label=label)], query)


def over_time(id_, title, query, split, chart="histogram", colors=None, legend="right"):
    return vis(id_, title, chart, xy_params(chart, legend=legend),
               [count(), date_hist(), split], query, colors=colors)


def top_bar(id_, title, query, field, label, size=10):
    agg = terms(field, size, label, id_="2", schema="segment")
    return vis(id_, title, "horizontal_bar", xy_params("histogram", legend=None, horizontal=True),
               [count(), agg], query)


def table(id_, title, query, cols, size=10, metrics=None):
    aggs = metrics or [count(label="Events")]
    for i, (field, label) in enumerate(cols):
        aggs.append(terms(field, size, label, id_=str(10 + i), schema="bucket"))
    return vis(id_, title, "table", table_params(), aggs, query)


def donut(id_, title, query, split):
    split["schema"] = "segment"   # a pie splits slices with "segment", not "group"
    return vis(id_, title, "pie", pie_params(), [count(), split], query)


# --- dashboards ---------------------------------------------------------------

def overview():
    head = markdown("lab-ov-head", "Lab overview: about", (
        "**Home lab security overview.** Everything the Wazuh manager saw across the "
        "lab: host agents, the Suricata network sensor, the OpenCanary honeypot and "
        "the lab's own detection rules. Share-safe: counts, rule names and "
        "categories only, no addresses or host names."))
    o = [
        stat("lab-ov-total", "Lab overview: alerts", "", "Alerts"),
        stat("lab-ov-high", "Lab overview: high severity", "rule.level >= 12", "Level 12+"),
        stat("lab-ov-ids", "Lab overview: IDS alerts", SURICATA, "IDS alerts"),
        stat("lab-ov-canary", "Lab overview: honeypot touches", HONEYPOT, "Honeypot touches"),
        stat("lab-ov-ssh", "Lab overview: failed SSH", SSH_FAIL, "Failed SSH sign-ins"),
        stat("lab-ov-custom", "Lab overview: lab detections", CUSTOM_RULES, "Lab-written rule hits"),
    ]
    sev = over_time("lab-ov-sev", "Alerts by severity", "", filters(LEVEL_BANDS),
                    colors=LEVEL_COLORS)
    src = donut("lab-ov-source", "Where alerts come from", "", filters([
        ("Network IDS", SURICATA), ("Honeypot", HONEYPOT), ("SSH", "rule.groups:sshd"),
        ("File integrity", FIM), ("Config assessment", "rule.groups:sca"),
        ("Kubernetes runtime", FALCO),
        ("Other host events", f"not ({SURICATA}) and not {HONEYPOT} and not rule.groups:sshd "
                              f"and not {FIM} and not rule.groups:sca and not {FALCO}"),
    ]))
    tactics = top_bar("lab-ov-tactic", "MITRE ATT&CK tactics", "", "rule.mitre.tactic", "Tactic")
    rules = top_bar("lab-ov-rules", "Top rules", "rule.level >= 3", "rule.description", "Rule")
    objs = [head, *o, sev, src, tactics, rules]
    d = dashboard("lab-dash-overview", "Lab: security overview (share-safe)",
                  "Lab-wide alert volume, severity and sources. No addresses or host names.",
                  [[(head, 48, 4)],
                   [(x, 8, 7) for x in o],
                   [(sev, 32, 15), (src, 16, 15)],
                   [(tactics, 20, 15), (rules, 28, 15)]])
    return objs + [d]


def suricata():
    head = markdown("lab-ids-head", "Network IDS: about", (
        "**Network IDS.** Suricata on the Pi 4 watches the mirrored uplink, and its "
        "`eve.json` alerts reach Wazuh through the agent (Wazuh rule 86601). "
        "Known-benign alerts are suppressed on the sensor (roles/suricata)."))
    total = stat("lab-ids-total", "IDS: alerts", SURICATA, "IDS alerts")
    sigs = stat("lab-ids-sigs", "IDS: distinct signatures", SURICATA, "")
    sigs["attributes"]["visState"] = json.dumps({
        "title": "IDS: distinct signatures", "type": "metric", "params": metric_params(),
        "aggs": [metric("cardinality", "data.alert.signature", "Distinct signatures")]})
    srcs = stat("lab-ids-srcs", "IDS: distinct sources", SURICATA, "")
    srcs["attributes"]["visState"] = json.dumps({
        "title": "IDS: distinct sources", "type": "metric", "params": metric_params(),
        "aggs": [metric("cardinality", "data.src_ip", "Distinct source addresses")]})
    sev = over_time("lab-ids-sev", "IDS alerts by Suricata severity", SURICATA,
                    terms("data.alert.severity", 4, "Severity (1 = highest)"))
    cat = donut("lab-ids-cat", "IDS alert categories", SURICATA,
                terms("data.alert.category", 8, "Category", other=True))
    top = top_bar("lab-ids-top", "Top IDS signatures", SURICATA, "data.alert.signature",
                  "Signature", size=12)
    proto = donut("lab-ids-proto", "Protocols", SURICATA,
                  terms("data.proto", 5, "Protocol", other=True))
    ports = top_bar("lab-ids-ports", "Top destination ports", SURICATA, "data.dest_port",
                    "Port")
    pairs = table("lab-ids-pairs", "IDS talkers (investigate)", SURICATA,
                  [("data.src_ip", "Source"), ("data.dest_ip", "Destination"),
                   ("data.alert.signature", "Signature")], size=10)
    raw = saved_search("lab-ids-search", "IDS alerts (events)", SURICATA,
                       ["data.alert.signature", "data.alert.severity", "data.src_ip",
                        "data.dest_ip", "data.dest_port", "data.proto"])
    objs = [head, total, sigs, srcs, sev, cat, top, proto, ports, pairs, raw]
    d = dashboard("lab-dash-ids", "Lab: network IDS (Suricata)",
                  "Suricata alerts from the mirrored uplink, with talkers and raw events.",
                  [[(head, 48, 4)],
                   [(total, 16, 7), (sigs, 16, 7), (srcs, 16, 7)],
                   [(sev, 32, 15), (cat, 16, 15)],
                   [(top, 24, 15), (proto, 12, 15), (ports, 12, 15)],
                   [(pairs, 48, 15)],
                   [(raw, 48, 15)]])
    return objs + [d]


def honeypot():
    head = markdown("lab-hp-head", "Honeypot: about", (
        "**Deception.** OpenCanary poses as a file server on the lab bridge. Nothing "
        "legitimate talks to it, so every touch is suspicious: Wazuh rule 100200 "
        "raises each one at level 12 and pushes it to the phone."))
    total = stat("lab-hp-total", "Honeypot: touches", HONEYPOT, "Touches")
    srcs = stat("lab-hp-srcs", "Honeypot: distinct sources", HONEYPOT, "")
    srcs["attributes"]["visState"] = json.dumps({
        "title": "Honeypot: distinct sources", "type": "metric", "params": metric_params(),
        "aggs": [metric("cardinality", "data.src_host", "Distinct sources")]})
    logins = stat("lab-hp-logins", "Honeypot: login attempts", HONEYPOT +
                  " and data.logtype:(2000 or 3001 or 4002 or 6001 or 8001 or 12001 or 14001)",
                  "Login attempts")
    svc_time = over_time("lab-hp-time", "Honeypot touches by service", HONEYPOT,
                         filters(CANARY_SERVICES), colors=CANARY_COLORS)
    svc = donut("lab-hp-svc", "Services touched", HONEYPOT, filters(CANARY_SERVICES))
    svc["attributes"]["uiStateJSON"] = json.dumps({"vis": {"colors": CANARY_COLORS}})
    ports = top_bar("lab-hp-ports", "Ports probed", HONEYPOT, "data.dst_port", "Port")
    users = top_bar("lab-hp-users", "Usernames tried", HONEYPOT, "data.logdata.USERNAME",
                    "Username")
    who = table("lab-hp-who", "Who touched it (investigate)", HONEYPOT,
                [("data.src_host", "Source"), ("data.dst_port", "Port")], size=15)
    raw = saved_search("lab-hp-search", "Honeypot touches (events)", HONEYPOT,
                       ["data.src_host", "data.dst_port", "data.logtype",
                        "data.logdata.USERNAME"])
    objs = [head, total, srcs, logins, svc_time, svc, ports, users, who, raw]
    d = dashboard("lab-dash-honeypot", "Lab: deception (OpenCanary honeypot)",
                  "Every touch on the honeypot, by service, port and source.",
                  [[(head, 48, 4)],
                   [(total, 16, 7), (srcs, 16, 7), (logins, 16, 7)],
                   [(svc_time, 32, 15), (svc, 16, 15)],
                   [(ports, 24, 13), (users, 24, 13)],
                   [(who, 48, 15)],
                   [(raw, 48, 15)]], time_from="now-30d")
    return objs + [d]


FALCO_PRIORITIES = [
    ("Critical and above", f"{FALCO} and data.priority:(Critical or Alert or Emergency)"),
    ("Error", f"{FALCO} and data.priority:Error"),
    ("Warning", f"{FALCO} and data.priority:Warning"),
    ("Notice", f"{FALCO} and data.priority:Notice"),
    ("Informational and debug", f"{FALCO} and data.priority:(Informational or Debug)"),
]
FALCO_COLORS = {"Critical and above": "#E7664C", "Error": "#DA8B45", "Warning": "#D6BF57",
                "Notice": "#6092C0", "Informational and debug": "#54B399"}
K8S = "data.output_fields.k8s"


def falco():
    head = markdown("lab-falco-head", "Falco: about", (
        "**Kubernetes runtime.** Falco watches system calls on the k3d cluster's nodes, "
        "and falcosidekick sends each event to Wazuh over syslog (rules 100300-100307). "
        "k3d's nodes share the laptop's kernel, so every event arrives once per node; "
        "only the copy that names the pod raises an alert. Levels follow Falco's "
        "priority and stop at 11: Grafana already pages on Warning and above."))
    total = stat("lab-falco-total", "Falco: events", FALCO, "Events")
    warn = stat("lab-falco-warn", "Falco: Warning and above", f"{FALCO} and rule.level >= 7",
                "Warning and above")
    rules_n = stat("lab-falco-rules-n", "Falco: distinct rules", FALCO, "")
    rules_n["attributes"]["visState"] = json.dumps({
        "title": "Falco: distinct rules", "type": "metric", "params": metric_params(),
        "aggs": [metric("cardinality", "data.rule", "Distinct Falco rules")]})
    by_prio = over_time("lab-falco-time", "Falco events by priority", "",
                        filters(FALCO_PRIORITIES), colors=FALCO_COLORS)
    ns = donut("lab-falco-ns", "Namespaces", FALCO, terms(f"{K8S}.ns.name", 8, "Namespace",
                                                          other=True))
    rules = top_bar("lab-falco-rules", "Falco rules that fired", FALCO, "data.rule", "Rule")
    images = top_bar("lab-falco-images", "Container images", FALCO,
                     "data.output_fields.container.image.repository", "Image")
    pods = table("lab-falco-pods", "Pods and rules (investigate)", FALCO,
                 [(f"{K8S}.ns.name", "Namespace"), (f"{K8S}.pod.name", "Pod"),
                  ("data.rule", "Falco rule")], size=15)
    raw = saved_search("lab-falco-search", "Falco events", FALCO,
                       ["data.priority", "data.rule", f"{K8S}.ns.name", f"{K8S}.pod.name",
                        "data.output_fields.container.image.repository",
                        "data.output_fields.proc.cmdline", "data.output_fields.user.name"])
    objs = [head, total, warn, rules_n, by_prio, ns, rules, images, pods, raw]
    d = dashboard("lab-dash-falco", "Lab: Kubernetes runtime (Falco)",
                  "Falco events from the k3d cluster, by priority, rule, namespace and pod.",
                  [[(head, 48, 5)],
                   [(total, 16, 7), (warn, 16, 7), (rules_n, 16, 7)],
                   [(by_prio, 32, 15), (ns, 16, 15)],
                   [(rules, 24, 13), (images, 24, 13)],
                   [(pods, 48, 15)],
                   [(raw, 48, 15)]], time_from="now-30d")
    return objs + [d]


def hosts():
    head = markdown("lab-host-head", "Hosts: about", (
        "**Identity and host integrity.** SSH sign-in failures, file integrity "
        "monitoring and CIS configuration checks from the Wazuh agents on every Pi, "
        "VM and container."))
    fails = stat("lab-host-fail", "Hosts: failed SSH", SSH_FAIL, "Failed SSH sign-ins")
    brute = stat("lab-host-brute", "Hosts: brute-force bursts", SSH_BRUTE, "Brute-force bursts")
    fim = stat("lab-host-fim", "Hosts: file changes", FIM, "Monitored file changes")
    sca = stat("lab-host-scafail", "Hosts: failed CIS checks", SCA_CHECK +
               " and data.sca.check.result:failed", "Failed config checks")
    ssh_time = over_time("lab-host-sshtime", "Failed SSH sign-ins by host", SSH_FAIL,
                         terms("agent.name", 10, "Host"))
    ssh_users = top_bar("lab-host-users", "Usernames tried over SSH", SSH_FAIL,
                        "data.srcuser", "Username")
    ssh_src = table("lab-host-sshsrc", "SSH failure sources (investigate)", SSH_FAIL,
                    [("data.srcip", "Source"), ("agent.name", "Host")])
    fim_time = over_time("lab-host-fimtime", "File changes by type", FIM,
                         terms("syscheck.event", 3, "Change"))
    fim_paths = table("lab-host-fimpath", "Changed files", FIM,
                      [("agent.name", "Host"), ("syscheck.path", "Path")], size=15)
    sca_score = table("lab-host-sca", "CIS benchmark score by host", "rule.groups:sca and data.sca.type:summary",
                      [("agent.name", "Host"), ("data.sca.policy", "Policy")],
                      metrics=[metric("max", "data.sca.score", "Score (%)")])
    sca_fail = top_bar("lab-host-scatop", "Most failed CIS checks", SCA_CHECK +
                       " and data.sca.check.result:failed", "data.sca.check.title", "Check")
    objs = [head, fails, brute, fim, sca, ssh_time, ssh_users, ssh_src, fim_time, fim_paths,
            sca_score, sca_fail]
    d = dashboard("lab-dash-hosts", "Lab: identity and host integrity",
                  "SSH failures, file integrity changes and CIS benchmark results per host.",
                  [[(head, 48, 4)],
                   [(fails, 12, 7), (brute, 12, 7), (fim, 12, 7), (sca, 12, 7)],
                   [(ssh_time, 32, 15), (ssh_users, 16, 15)],
                   [(ssh_src, 48, 13)],
                   [(fim_time, 20, 15), (fim_paths, 28, 15)],
                   [(sca_score, 20, 15), (sca_fail, 28, 15)]])
    return objs + [d]


def detections():
    head = markdown("lab-det-head", "Detections: about", (
        "**Detection engineering.** Hits on rules the lab wrote itself (Wazuh rules in "
        "the group `lab`, such as the OpenCanary rules, and rules from the "
        "detection-as-code repo as they are added), and how Wazuh's alerts map to "
        "MITRE ATT&CK. Share-safe: no addresses or host names."))
    rules_n = stat("lab-det-rules", "Detections: lab rules that fired", CUSTOM_RULES, "")
    rules_n["attributes"]["visState"] = json.dumps({
        "title": "Detections: lab rules that fired", "type": "metric",
        "params": metric_params(),
        "aggs": [metric("cardinality", "rule.id", "Lab-written rules that fired")]})
    hits = stat("lab-det-hits", "Detections: lab rule hits", CUSTOM_RULES, "Lab-written rule hits")
    techs = stat("lab-det-techs", "Detections: ATT&CK techniques seen", "rule.mitre.id:*", "")
    techs["attributes"]["visState"] = json.dumps({
        "title": "Detections: ATT&CK techniques seen", "type": "metric",
        "params": metric_params(),
        "aggs": [metric("cardinality", "rule.mitre.id", "ATT&CK techniques seen")]})
    time = over_time("lab-det-time", "Lab rule hits over time", CUSTOM_RULES,
                     terms("rule.description", 8, "Rule", other=True))
    lab_rules = table("lab-det-table", "Lab-written rules", CUSTOM_RULES,
                      [("rule.id", "Rule id"), ("rule.description", "Description"),
                       ("rule.level", "Level")], size=20)
    tech = top_bar("lab-det-tech", "ATT&CK techniques", "rule.mitre.id:*",
                   "rule.mitre.technique", "Technique", size=15)
    tactic_time = over_time("lab-det-tactic", "ATT&CK tactics over time", "rule.mitre.tactic:*",
                            terms("rule.mitre.tactic", 8, "Tactic"), chart="line")
    objs = [head, rules_n, hits, techs, time, lab_rules, tech, tactic_time]
    d = dashboard("lab-dash-detections", "Lab: detection engineering (share-safe)",
                  "Hits on the lab's own rules and ATT&CK coverage. No addresses or host names.",
                  [[(head, 48, 4)],
                   [(rules_n, 16, 7), (hits, 16, 7), (techs, 16, 7)],
                   [(time, 28, 15), (lab_rules, 20, 15)],
                   [(tech, 24, 16), (tactic_time, 24, 16)]], time_from="now-30d")
    return objs + [d]


DASHBOARDS = {
    "lab-overview": overview,
    "lab-network-ids": suricata,
    "lab-honeypot": honeypot,
    "lab-hosts": hosts,
    "lab-falco": falco,
    "lab-detections": detections,
}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.ndjson"):
        old.unlink()
    for name, build in DASHBOARDS.items():
        objs = build()
        ids = [o["id"] for o in objs]
        assert len(ids) == len(set(ids)), f"{name}: duplicate ids"
        assert all(i.startswith("lab-") for i in ids), f"{name}: ids must start with lab-"
        path = OUT / f"{name}.ndjson"
        path.write_text("".join(json.dumps(o, sort_keys=True) + "\n" for o in objs))
        print(f"{path.relative_to(OUT.parent.parent.parent)}: {len(objs)} objects")


if __name__ == "__main__":
    main()
