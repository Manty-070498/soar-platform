"""Offline regression tests. No service, scheduler or application factory is started."""
import os
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from flask import Flask
from flask_jwt_extended import JWTManager


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    import dotenv
    import requests
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **kw: False)
    monkeypatch.setattr(requests.Session, "send", lambda *a, **kw: pytest.fail("network"))
    monkeypatch.setenv("PLAYBOOK_LIVE", "0")
    monkeypatch.setenv("AUTO_INGEST", "0")


@pytest.mark.parametrize("mode", ["dry", "skip", "failure", "error", "mock", "success"])
def test_containment(monkeypatch, mode):
    from app.playbooks import engine
    run = Mock(return_value=SimpleNamespace(returncode=int(mode == "failure")))
    if mode == "error":
        run.side_effect = OSError
    monkeypatch.setattr(engine, "subprocess", SimpleNamespace(run=run, SubprocessError=Exception))
    monkeypatch.setattr(engine, "LIVE", mode != "dry")
    monkeypatch.setattr(engine, "db", Mock())
    monkeypatch.setattr(engine, "_log", Mock())
    inc = SimpleNamespace(src_ip="127.0.0.1" if mode == "skip" else "8.8.8.8",
                          severity="high", status="new", title="test")
    engine.run_playbooks(inc, {"malicious": True, "raw_response": {"mock": mode == "mock"}})
    success = mode == "success"
    assert run.called == (mode in {"failure", "error", "success"})
    assert inc.status == ("contained" if success else "new")
    assert engine.db.session.commit.called == success
    assert any(c.args[2] == "notify" for c in engine._log.call_args_list) == success


def test_tls(monkeypatch):
    from app.ingestion import wazuh_client as client
    for prefix in ("WAZUH", "WAZUH_INDEXER"):
        for key, value in (("URL", "https://test.invalid"), ("USER", "test"), ("PASS", "test")):
            monkeypatch.setenv(f"{prefix}_{key}", value)
    monkeypatch.delenv("WAZUH_CA_BUNDLE", raising=False)
    monkeypatch.delenv("WAZUH_INDEXER_CA_BUNDLE", raising=False)
    monkeypatch.setattr(client, "_token", None)
    post = Mock()
    post.return_value.status_code = 200
    post.return_value.json.return_value = {"data": {"token": "dummy"}}
    monkeypatch.setattr(client.requests, "post", post)
    assert client.test_connection() == (True, "Connected")
    assert post.call_args.kwargs["verify"] is True
    monkeypatch.setenv("WAZUH_CA_BUNDLE", "test.pem")
    assert client.get_indexer_alerts() == []
    assert post.call_args.kwargs["verify"] == "test.pem"
    assert all(not c.kwargs["allow_redirects"] for c in post.call_args_list)
    monkeypatch.setenv("WAZUH_INDEXER_URL", "http://test.invalid")
    with pytest.raises(ValueError):
        client.get_indexer_alerts()
    assert post.call_count == 2
    monkeypatch.setenv("WAZUH_INDEXER_URL", "https://test.invalid")
    post.return_value.json.return_value = {"hits": {"hits": [{"_source": []}]}}
    with pytest.raises(ValueError):
        client.get_indexer_alerts()


def test_indexer_trust_is_separate(monkeypatch):
    from app.ingestion import wazuh_client as client
    monkeypatch.setenv("WAZUH_CA_BUNDLE", "manager.pem")
    monkeypatch.setenv("WAZUH_INDEXER_CA_BUNDLE", "indexer.pem")
    monkeypatch.setattr(client, "_token", None)
    monkeypatch.setattr(client, "_credentials", lambda prefix: ("https://test.invalid", ("test", "test")))
    post = Mock()
    post.return_value.status_code = 200
    post.return_value.json.return_value = {"data": {"token": "dummy"}}
    monkeypatch.setattr(client.requests, "post", post)
    assert client.get_indexer_alerts() == []
    assert client.get_token() == "dummy"
    assert [call.kwargs["verify"] for call in post.call_args_list] == ["indexer.pem", "manager.pem"]


def test_api(monkeypatch):
    from app.auth import bp
    from app.api.routes.incidents import bp as incidents
    from app.ingestion import wazuh_client
    monkeypatch.setattr(wazuh_client, "get_indexer_alerts", Mock(side_effect=RuntimeError("private")))
    monkeypatch.setenv("ADMIN_PASSWORD", "dummy")
    monkeypatch.setenv("VIEWER_PASSWORD", "dummy")
    app = Flask(__name__)
    app.config.update(TESTING=True, JWT_SECRET_KEY=os.urandom(48).hex())
    JWTManager(app)
    app.register_blueprint(bp)
    app.register_blueprint(incidents)
    client = app.test_client()
    login = "/api/auth/login"
    for body in ([1], {"username": "admin", "password": 1}, {}):
        assert client.post(login, json=body).status_code == 400
    assert client.post(login, json=dict(username="admin", password="wrong")).status_code == 401
    url = "/api/incidents/ingest"
    assert client.post(url, json={}).status_code == 401
    for role in ("viewer", "admin"):
        result = client.post(login, json=dict(username=role, password="dummy"))
        headers = {"Authorization": "Bearer " + result.json["access_token"]}
        if role == "viewer":
            assert client.post(url, headers=headers, json={}).status_code == 403
    for body in ([1], {"minutes": True}, {"limit": 201}, {"minutes": -1}, {"limit": "5"}):
        assert client.post(url, headers=headers, json=body).status_code == 400
    for limit in ("0", "-1", "201", "bad"):
        assert client.get("/api/incidents?limit="+limit, headers=headers).status_code == 400
    wazuh_client.get_indexer_alerts.assert_not_called()
    result = client.post(url, headers=headers, json={})
    assert result.status_code == 502 and b"private" not in result.data


def test_config(monkeypatch):
    import runpy
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / "app/config.py"
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        runpy.run_path(str(path))
    monkeypatch.setenv("SECRET_KEY", "a"*40)
    monkeypatch.setenv("JWT_SECRET_KEY", "b"*40)
    monkeypatch.setenv("DATABASE_URL", "sqlite://")
    assert runpy.run_path(str(path))["Config"].SECRET_KEY == "a"*40
