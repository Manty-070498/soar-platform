"""Exercise Flask, JWT, Alembic and persistence without production configuration."""
import json
import secrets
from pathlib import Path
from unittest.mock import Mock

import pytest


@pytest.fixture
def workflow(monkeypatch, tmp_path):
    import dotenv
    import requests
    from flask_migrate import upgrade

    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **kw: False)
    monkeypatch.setattr(requests.Session, "send", lambda *a, **kw: pytest.fail("unexpected HTTP"))
    for name in ("AUTO_INGEST", "PLAYBOOK_LIVE"):
        monkeypatch.setenv(name, "0")
    for name in ("ALERT_WEBHOOK_URL", "JIRA_URL", "JIRA_API_TOKEN", "VT_API_KEY"):
        monkeypatch.setenv(name, "")
    for role in ("admin", "viewer"):
        monkeypatch.setenv(role.upper() + "_PASSWORD", "synthetic-" + role)

    from app import create_app, db
    from app.ingestion import ingestor, wazuh_client
    from app.playbooks import engine, notifier
    from app.ticketing import jira_client

    monkeypatch.setattr(engine, "LIVE", False)
    monkeypatch.setattr(engine, "LOG", str(tmp_path / "events.jsonl"))
    monkeypatch.setattr(engine, "subprocess", Mock())
    engine.subprocess.run.side_effect = lambda *a, **kw: pytest.fail("unexpected command")
    monkeypatch.setattr(notifier, "send_alert", Mock())
    monkeypatch.setattr(jira_client, "JIRA_URL", "")
    monkeypatch.setattr(jira_client, "JIRA_PROJECT_KEY", "LAB")
    monkeypatch.setattr(ingestor, "create_ticket", Mock(wraps=jira_client.create_ticket))
    monkeypatch.setattr(ingestor, "enrich_ip", Mock(side_effect=lambda ip: {
        "ip_address": ip, "source": "fixture", "malicious": True, "raw_response": {"mock": True}
    }))
    monkeypatch.setattr(wazuh_client, "_credentials", lambda prefix: ("https://test.invalid", ("", "")))
    response = Mock(status_code=200)
    monkeypatch.setattr(wazuh_client, "requests", Mock())
    wazuh_client.requests.post.return_value = response
    hits = []
    response.json.return_value = {"hits": {"hits": hits}}

    app = create_app({
        "TESTING": True, "SECRET_KEY": secrets.token_hex(32),
        "JWT_SECRET_KEY": secrets.token_hex(32), "SQLALCHEMY_DATABASE_URI": "sqlite://",
    })
    with app.app_context():
        assert db.engine.url.get_backend_name() == "sqlite" and not db.engine.url.database
        upgrade(directory=str(Path(__file__).resolve().parents[1] / "migrations"))
    client = app.test_client()

    def login(role):
        result = client.post("/api/auth/login", json={
            "username": role, "password": "synthetic-" + role})
        assert result.status_code == 200
        return {"Authorization": "Bearer " + result.json["access_token"]}

    admin, viewer = login("admin"), login("viewer")

    def ingest():
        result = client.post("/api/incidents/ingest", headers=admin, json={})
        assert result.status_code == 200
        return result.json

    yield app, client, viewer, hits, ingest
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def hit(key, rule, level, ip=None):
    return {"_id": key, "_source": {
        "rule": {"id": str(rule), "level": level, "description": "Synthetic event"},
        "agent": {"name": "lab.invalid"}, "data": {"srcip": ip} if ip else {},
    }}


def test_workflow(workflow):
    from app.models import Incident, Ticket, Report, Enrichment
    from app.ingestion import ingestor
    from app.playbooks import engine, notifier

    app, client, viewer, hits, ingest = workflow
    hits.extend([hit("a", 1002, 6, "8.8.8.8"), hit("b", 5710, 6), hit("c", 9, 3)])
    hits[1]["_source"]["id"] = "source-b"
    hits.append(hits[0])
    url = "/api/incidents"
    assert client.post(url + "/ingest", headers=viewer, json={}).status_code == 403
    first = ingest()
    assert first["errors"] == [] and first["created"] == 3 and first["skipped_duplicates"] == 1
    again = ingest()
    assert again["created"] == 0 and again["skipped_duplicates"] == 4
    assert client.get(url).status_code == 401
    assert client.get(url, headers=viewer).json["total"] == 3
    with app.app_context():
        assert Incident.query.count() == Report.query.count() == 3
        assert Ticket.query.count() == 2 and Enrichment.query.one().malicious
        a = Incident.query.filter_by(wazuh_alert_id="a").one()
        assert (a.category, a.severity, a.status) == ("malware", "high", "new")
        assert a.jira_ticket_key.startswith("LAB-MOCK-")
        assert a.tickets[0].project_key == "LAB"
        assert "Investigation Report" in a.reports[0].executive_summary
        assert {"type": "ipv4", "value": a.src_ip} in a.reports[0].indicators
        assert Incident.query.filter_by(wazuh_alert_id="source-b").one().status == "investigating"
        assert not Incident.query.filter_by(wazuh_alert_id="c").one().tickets
        detail = url + "/" + a.id
    assert client.get(detail).status_code == 401
    record = client.get(detail, headers=viewer).json
    assert record["status"] == "new" and "raw_alert" not in record
    assert ingestor.create_ticket.call_count == 2 and ingestor.enrich_ip.call_count == 1
    engine.subprocess.run.assert_not_called()
    notifier.send_alert.assert_called_once()
    events = [json.loads(row) for row in Path(engine.LOG).read_text().splitlines()]
    assert any("DRY-RUN" in e["detail"] for e in events)
    assert not any("contained" in e["detail"] for e in events)


def test_report_failure_can_retry(workflow, monkeypatch):
    from app.ingestion import ingestor
    from app.models import Incident, Ticket, Report, Enrichment

    app, _, _, hits, ingest = workflow
    hits.append(hit("retry", 1002, 6, "8.8.8.8"))
    with monkeypatch.context() as patch:
        patch.setattr(ingestor, "generate_report", Mock(side_effect=ValueError("synthetic")))
        assert ingest()["errors"] == ["Alert processing failed"]
    with app.app_context():
        assert all(model.query.count() == 0 for model in (Incident, Ticket, Report, Enrichment))
    assert ingest()["created"] == 1
    with app.app_context():
        assert all(model.query.count() == 1 for model in (Incident, Ticket, Report, Enrichment))
