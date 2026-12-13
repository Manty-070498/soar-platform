from datetime import datetime, timezone
import uuid
from app import db


def utc_now():
    # Existing database columns store UTC without a timezone offset.
    return datetime.now(timezone.utc).replace(tzinfo=None)


def gen_uuid():
    return str(uuid.uuid4())


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.String(36), primary_key=True, default=gen_uuid)
    wazuh_alert_id = db.Column(db.String(100), unique=True, nullable=False)
    rule_id = db.Column(db.Integer, nullable=False)
    rule_level = db.Column(db.Integer, nullable=False)
    rule_description = db.Column(db.Text)
    agent_id = db.Column(db.String(50))
    agent_name = db.Column(db.String(100))
    src_ip = db.Column(db.String(45))
    dst_ip = db.Column(db.String(45))
    src_port = db.Column(db.Integer)
    dst_port = db.Column(db.Integer)
    protocol = db.Column(db.String(20))

    category = db.Column(db.String(30), nullable=False, default="other")
    severity = db.Column(db.String(20), nullable=False, default="info")
    status = db.Column(db.String(30), nullable=False, default="new")

    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    raw_alert = db.Column(db.JSON, nullable=False)

    created_at = db.Column(db.DateTime, default=utc_now)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)
    closed_at = db.Column(db.DateTime, nullable=True)
    assigned_to = db.Column(db.String(100))
    jira_ticket_key = db.Column(db.String(50))

    def to_dict(self):
        return {
            "id": self.id,
            "wazuh_alert_id": self.wazuh_alert_id,
            "rule_id": self.rule_id,
            "rule_level": self.rule_level,
            "rule_description": self.rule_description,
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "category": self.category,
            "severity": self.severity,
            "status": self.status,
            "title": self.title,
            "description": self.description,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "jira_ticket_key": self.jira_ticket_key,
        }


class Enrichment(db.Model):
    __tablename__ = "ip_enrichment"

    id = db.Column(db.String(36), primary_key=True, default=gen_uuid)
    ip_address = db.Column(db.String(45), nullable=False)
    source = db.Column(db.String(30), nullable=False, default="virustotal")
    reputation_score = db.Column(db.Integer)
    malicious = db.Column(db.Boolean)
    suspicious = db.Column(db.Boolean)
    country = db.Column(db.String(2))
    asn = db.Column(db.String(50))
    tags = db.Column(db.JSON)
    last_analysis_stats = db.Column(db.JSON)
    raw_response = db.Column(db.JSON)
    enriched_at = db.Column(db.DateTime, default=utc_now)
    expires_at = db.Column(db.DateTime)

    __table_args__ = (
        db.UniqueConstraint("ip_address", "source", name="uniq_ip_source"),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "source": self.source,
            "reputation_score": self.reputation_score,
            "malicious": self.malicious,
            "suspicious": self.suspicious,
            "country": self.country,
            "asn": self.asn,
            "tags": self.tags,
            "last_analysis_stats": self.last_analysis_stats,
            "enriched_at": self.enriched_at.isoformat() if self.enriched_at else None,
        }


class Ticket(db.Model):
    __tablename__ = "jira_tickets"

    id = db.Column(db.String(36), primary_key=True, default=gen_uuid)
    incident_id = db.Column(db.String(36), db.ForeignKey("incidents.id"), nullable=False)
    jira_key = db.Column(db.String(50), unique=True, nullable=False)
    jira_id = db.Column(db.String(100), nullable=False)
    project_key = db.Column(db.String(20), nullable=False)
    issue_type = db.Column(db.String(50))
    status = db.Column(db.String(50))
    priority = db.Column(db.String(20))
    assignee = db.Column(db.String(100))
    created_at = db.Column(db.DateTime, default=utc_now)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)
    synced_at = db.Column(db.DateTime, nullable=True)

    incident = db.relationship("Incident", backref=db.backref("tickets", lazy=True))


class Report(db.Model):
    __tablename__ = "investigation_reports"

    id = db.Column(db.String(36), primary_key=True, default=gen_uuid)
    incident_id = db.Column(db.String(36), db.ForeignKey("incidents.id"), nullable=False)
    title = db.Column(db.String(255), nullable=False)
    executive_summary = db.Column(db.Text)
    timeline = db.Column(db.JSON)
    findings = db.Column(db.Text)
    indicators = db.Column(db.JSON)
    mitigation_steps = db.Column(db.Text)
    lessons_learned = db.Column(db.Text)
    generated_by = db.Column(db.String(100))
    generated_at = db.Column(db.DateTime, default=utc_now)
    format = db.Column(db.String(20), default="markdown")

    incident = db.relationship("Incident", backref=db.backref("reports", lazy=True))
