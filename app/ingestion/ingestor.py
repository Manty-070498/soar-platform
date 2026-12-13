import uuid
from app import db
from app.models import Incident, Enrichment, Ticket, Report
from app.categorization.categorizer import categorize, severity_from_level
from app.enrichment.virustotal import enrich_ip
from app.ticketing.jira_client import create_ticket
from app.reporting.generator import generate_report, extract_iocs


def process_alert(alert):
    """Take one raw Wazuh alert dict, run full SOAR flow, save to DB."""
    rule = alert.get("rule", {})
    rule_id = rule.get("id", 0)
    try:
        rule_id = int(rule_id)
    except Exception:
        rule_id = 0
    rule_level = rule.get("level", 0) or 0
    description = rule.get("description", "")

    agent = alert.get("agent", {}) or {}
    data = alert.get("data", {}) or {}
    src_ip = data.get("srcip") or data.get("src_ip") or ""
    dst_ip = data.get("dstip") or data.get("dst_ip") or ""

    category, tech, tactic = categorize(rule_id, description)

    enrichment_data = None
    if src_ip:
        enrichment_data = enrich_ip(src_ip)
        if enrichment_data:
            _save_enrichment(enrichment_data)

    malicious = bool(enrichment_data and enrichment_data.get("malicious"))
    severity = severity_from_level(rule_level, malicious=malicious)

    incident = Incident(
        id=str(uuid.uuid4()),
        wazuh_alert_id=str(alert.get("id") or alert.get("_id") or uuid.uuid4()),
        rule_id=rule_id,
        rule_level=rule_level,
        rule_description=description,
        agent_id=str(agent.get("id", "")),
        agent_name=agent.get("name", "unknown"),
        src_ip=src_ip or None,
        dst_ip=dst_ip or None,
        category=category,
        severity=severity,
        status="new",
        title=(description or f"Wazuh rule {rule_id}")[:255],
        description=description,
        raw_alert=alert,
    )
    db.session.add(incident)
    db.session.flush()

    # Create ticket only for medium and above
    if severity in ("critical", "high", "medium"):
        ticket = create_ticket(incident.to_dict())
        incident.jira_ticket_key = ticket.get("key")
        db.session.add(Ticket(
            incident_id=incident.id,
            jira_key=ticket.get("key", ""),
            jira_id=ticket.get("id", ""),
            project_key=ticket["key"].split("-", 1)[0],
            issue_type="Task",
            status="Open",
            priority=severity,
        ))

    # Generate report
    report_text = generate_report(incident.to_dict(), enrichment_data)
    db.session.add(Report(
        incident_id=incident.id,
        title=f"Report: {incident.title}"[:255],
        executive_summary=report_text[:2000],
        indicators=extract_iocs(incident.to_dict(), enrichment_data),
        generated_by="soar",
        format="markdown",
    ))
    db.session.commit()
    try:
        from app.playbooks.engine import run_playbooks
        run_playbooks(incident, enrichment_data)
    except Exception as e:
        db.session.rollback()
        print('[playbook] failed')
    return incident


def _save_enrichment(data):
    existing = Enrichment.query.filter_by(ip_address=data["ip_address"], source=data["source"]).first()
    if existing:
        existing.malicious = data.get("malicious")
        existing.suspicious = data.get("suspicious")
        existing.country = data.get("country")
        existing.asn = data.get("asn")
        existing.reputation_score = data.get("reputation_score")
        existing.tags = data.get("tags")
        existing.last_analysis_stats = data.get("last_analysis_stats")
        existing.raw_response = data.get("raw_response")
    else:
        db.session.add(Enrichment(
            ip_address=data["ip_address"],
            source=data["source"],
            malicious=data.get("malicious"),
            suspicious=data.get("suspicious"),
            country=data.get("country"),
            asn=data.get("asn"),
            reputation_score=data.get("reputation_score"),
            tags=data.get("tags"),
            last_analysis_stats=data.get("last_analysis_stats"),
            raw_response=data.get("raw_response"),
        ))

