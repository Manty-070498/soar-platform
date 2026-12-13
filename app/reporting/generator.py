from datetime import datetime, timezone


def extract_iocs(incident, enrichment=None):
    iocs = []
    if incident.get("src_ip"):
        iocs.append({"type": "ipv4", "value": incident["src_ip"]})
    if incident.get("dst_ip"):
        iocs.append({"type": "ipv4", "value": incident["dst_ip"]})
    if incident.get("agent_name"):
        iocs.append({"type": "hostname", "value": incident["agent_name"]})
    return iocs


def generate_report(incident, enrichment=None):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    iocs = extract_iocs(incident, enrichment)
    lines = []
    lines.append("# Investigation Report")
    lines.append("")
    lines.append(f"**Generated:** {now}")
    lines.append(f"**Incident ID:** {incident.get('id', 'N/A')}")
    lines.append(f"**Title:** {incident.get('title', 'Security Incident')}")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(
        f"A {incident.get('severity', 'unknown')} severity {incident.get('category', 'other')} "
        f"incident was detected by rule {incident.get('rule_id', 'N/A')} "
        f"on agent {incident.get('agent_name', 'unknown')}."
    )
    lines.append("")
    lines.append("## Details")
    lines.append("")
    lines.append(f"- Rule ID: {incident.get('rule_id', '')}")
    lines.append(f"- Rule Level: {incident.get('rule_level', '')}")
    lines.append(f"- Category: {incident.get('category', '')}")
    lines.append(f"- Severity: {incident.get('severity', '')}")
    lines.append(f"- Source IP: {incident.get('src_ip', '')}")
    lines.append(f"- Description: {incident.get('description', '')}")
    lines.append("")
    if enrichment:
        lines.append("## IP Enrichment")
        lines.append("")
        lines.append(f"- IP: {enrichment.get('ip_address', '')}")
        lines.append(f"- Malicious: {enrichment.get('malicious', '')}")
        lines.append(f"- Country: {enrichment.get('country', '')}")
        lines.append(f"- ASN: {enrichment.get('asn', '')}")
        lines.append(f"- Reputation Score: {enrichment.get('reputation_score', '')}")
        lines.append("")
    lines.append("## Indicators of Compromise (IOCs)")
    lines.append("")
    if iocs:
        for ioc in iocs:
            lines.append(f"- {ioc['type']}: {ioc['value']}")
    else:
        lines.append("No IOCs extracted.")
    lines.append("")
    lines.append("## Mitigation Steps")
    lines.append("")
    lines.append("1. Verify the alert is a true positive.")
    lines.append("2. Isolate the affected host if needed.")
    lines.append("3. Block the source IP at the firewall if malicious.")
    lines.append("4. Review related logs for the same source IP.")
    lines.append("5. Document findings and close the ticket.")
    lines.append("")
    return "\n".join(lines)
