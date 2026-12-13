RULE_MAP = {
    60122: ("T1110", "Credential Access", "intrusion"),
    60204: ("T1110", "Credential Access", "intrusion"),
    5710: ("T1110", "Credential Access", "intrusion"),
    5712: ("T1110", "Credential Access", "intrusion"),
    18101: ("T1566", "Initial Access", "malware"),
    1002: ("T1059", "Execution", "malware"),
    401: ("T1204", "Execution", "malware"),
    5700: ("T1071", "Command and Control", "anomaly"),
}

KEYWORD_CATEGORY = [
    (("malware", "virus", "trojan", "ransom", "backdoor"), "malware"),
    (("brute", "failed password", "invalid user", "authentication failure"), "intrusion"),
    (("sql injection", "xss", "web attack", "sqli"), "intrusion"),
    (("policy violation", "forbidden", "not allowed"), "policy"),
    (("data exfiltration", "exfil", "sensitive data"), "data_leak"),
    (("port scan", "ddos"), "anomaly"),
]


def categorize(rule_id, description=""):
    if rule_id in RULE_MAP:
        tech, tactic, cat = RULE_MAP[rule_id]
        return cat, tech, tactic
    desc = (description or "").lower()
    for keywords, cat in KEYWORD_CATEGORY:
        if any(k in desc for k in keywords):
            return cat, None, None
    return "other", None, None


def severity_from_level(rule_level, malicious=False):
    if rule_level >= 12:
        sev = "critical"
    elif rule_level >= 9:
        sev = "high"
    elif rule_level >= 5:
        sev = "medium"
    elif rule_level >= 3:
        sev = "low"
    else:
        sev = "info"
    if malicious and sev in ("low", "info", "medium"):
        sev = {"info": "low", "low": "medium", "medium": "high"}[sev]
    return sev

