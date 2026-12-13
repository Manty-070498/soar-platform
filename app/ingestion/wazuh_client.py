import os
import requests
from urllib.parse import urlsplit
from datetime import datetime, timedelta, timezone


def _credentials(prefix):
    url, user, password = (os.getenv(f"{prefix}_{key}", "") for key in ("URL", "USER", "PASS"))
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.query or parts.fragment or not user.strip() or not password.strip()):
        raise ValueError(f"Configure {prefix} HTTPS URL and credentials")
    return url.rstrip("/"), (user, password)


def _verify():
    return os.getenv("WAZUH_CA_BUNDLE") or True


def _indexer_verify():
    return os.getenv("WAZUH_INDEXER_CA_BUNDLE") or _verify()


_token = None


def get_token():
    global _token
    if _token:
        return _token
    url, credentials = _credentials("WAZUH")
    resp = requests.post(
        f"{url}/security/user/authenticate",
        auth=credentials,
        verify=_verify(),
        allow_redirects=False,
        timeout=15,
    )
    if resp.status_code != 200:
        raise RuntimeError("Unexpected Wazuh response")
    _token = resp.json()["data"]["token"]
    return _token


def test_connection():
    try:
        get_token()
        return True, "Connected"
    except Exception:
        return False, "Wazuh connection failed"


def get_indexer_alerts(since_minutes=60, limit=20):
    indexer_url, credentials = _credentials("WAZUH_INDEXER")
    since = (datetime.now(timezone.utc) - timedelta(minutes=since_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {
        "size": limit,
        "sort": [{"timestamp": {"order": "asc"}}],
        "query": {"bool": {"must": [{"range": {"timestamp": {"gte": since}}}]}}
    }
    resp = requests.post(
        f"{indexer_url}/wazuh-alerts-*/_search",
        auth=credentials,
        json=body,
        verify=_indexer_verify(),
        allow_redirects=False,
        timeout=30,
    )
    if resp.status_code != 200:
        raise RuntimeError("Unexpected Wazuh response")
    hits = resp.json().get("hits", {}).get("hits", [])
    if not isinstance(hits, list) or any(
        not isinstance(hit, dict) or not isinstance(hit.get("_source"), dict)
        for hit in hits
    ):
        raise ValueError("Invalid Wazuh alert records")
    alerts = []
    for hit in hits:
        alert = hit["_source"].copy()
        if not alert.get("id") and hit.get("_id"):
            alert["_id"] = hit["_id"]
        alerts.append(alert)
    return alerts
