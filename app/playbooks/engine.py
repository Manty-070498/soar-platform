import os
import json
import time
import ipaddress
import subprocess
from app import db

LOG = os.path.join(os.path.dirname(__file__), "..", "..", "playbook_log.jsonl")
LIVE = os.environ.get("PLAYBOOK_LIVE", "0") == "1"


def _log(pb, inc, action, detail=""):
    entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "playbook": pb,
             "incident": inc.id, "action": action, "detail": detail}
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    print("[playbook]", pb, action, detail)
    if action == "notify":
        from app.playbooks.notifier import send_alert
        send_alert(inc, pb, detail)


def _public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast)


def block_ip(pb, inc):
    ip = inc.src_ip
    if not ip or not _public(ip):
        return _log(pb, inc, "block_ip", "skipped (no public source IP)")
    cmd = ["netsh", "advfirewall", "firewall", "add", "rule", f"name=SOAR-block-{ip}",
           "dir=in", "action=block", f"remoteip={ip}"]
    if not LIVE:
        _log(pb, inc, "block_ip", "DRY-RUN: no rule applied")
        return False
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        _log(pb, inc, "block_ip", "command failed")
        return False
    _log(pb, inc, "block_ip", f"LIVE {ip} rc={result.returncode}")
    return result.returncode == 0


def set_status(pb, inc, status):
    inc.status = status
    db.session.commit()
    _log(pb, inc, "set_status", status)


def notify(pb, inc, msg):
    _log(pb, inc, "notify", f"{msg} | {inc.severity} {inc.title[:60]}")


PLAYBOOKS = [
    {"name": "block_malicious_ip",
     "when": lambda i, e: i.severity in ("high", "critical") and i.src_ip and e and e.get("malicious"),
     "actions": [(block_ip,), (set_status, "contained"), (notify, "Malicious IP contained")]},
    {"name": "bruteforce_triage",
     "when": lambda i, e: i.category == "intrusion" and i.severity in ("medium", "high", "critical"),
     "actions": [(set_status, "investigating"), (notify, "Possible brute force")]},
]


def run_playbooks(incident, enrichment):
    for pb in PLAYBOOKS:
        if pb["when"](incident, enrichment):
            if LIVE and pb["name"] == "block_malicious_ip" and (
                enrichment.get("raw_response", {}).get("mock")
                or "mock" in enrichment.get("tags", [])
            ):
                _log(pb["name"], incident, "block_ip", "skipped mock verdict")
                return None
            for step in pb["actions"]:
                action, *args = step
                outcome = action(pb["name"], incident, *args)
                if action is block_ip and outcome is not True:
                    return None
            return pb["name"]
    return None

