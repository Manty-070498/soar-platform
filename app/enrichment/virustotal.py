import os
import time
import ipaddress
from collections import deque

import requests
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), "..", "..", ".env"))

CACHE_TTL = 86400
RATE_LIMIT = 4
_cache = {}
_calls = deque()


def _is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast)


def _rate_ok():
    now = time.time()
    while _calls and now - _calls[0] > 60:
        _calls.popleft()
    if len(_calls) >= RATE_LIMIT:
        return False
    _calls.append(now)
    return True


def enrich_ip(ip):
    if not ip or not _is_public(ip):
        return None
    key = os.getenv("VT_API_KEY", "")
    if not key:
        return _mock_enrichment(ip)
    hit = _cache.get(ip)
    if hit and time.time() - hit[0] < CACHE_TTL:
        return hit[1]
    if not _rate_ok():
        print(f"[virustotal] rate limit reached, skipping {ip}")
        return None
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": key},
            timeout=15, allow_redirects=False,
        )
        if resp.status_code != 200:
            return None
        data = resp.json().get("data", {})
        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        result = {
            "ip_address": ip,
            "source": "virustotal",
            "malicious": stats.get("malicious", 0) > 0,
            "suspicious": stats.get("suspicious", 0) > 0,
            "country": attrs.get("country"),
            "asn": str(attrs.get("asn", "")),
            "reputation_score": _score(stats),
            "tags": attrs.get("tags", []),
            "last_analysis_stats": stats,
            "raw_response": data,
        }
        _cache[ip] = (time.time(), result)
        return result
    except Exception as e:
        print(f"[virustotal] lookup failed for {ip}: {e}")
        return None


def _score(stats):
    mal = stats.get("malicious", 0)
    if mal == 0:
        return 90
    if mal < 3:
        return 40
    return -80


def _mock_enrichment(ip):
    bad = ip.startswith(("185.220.", "45.155.", "193.32."))
    return {
        "ip_address": ip,
        "source": "virustotal",
        "malicious": bad,
        "suspicious": bad,
        "country": "NL" if bad else "US",
        "asn": "AS9009" if bad else "AS15169",
        "reputation_score": -80 if bad else 90,
        "tags": ["mock"] if bad else [],
        "last_analysis_stats": {"malicious": 12 if bad else 0, "harmless": 60},
        "raw_response": {"mock": True},
    }
