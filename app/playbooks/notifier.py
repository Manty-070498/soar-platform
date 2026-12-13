import os
import requests
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), "..", "..", ".env"))


def send_alert(inc, playbook, detail):
    url = os.getenv("ALERT_WEBHOOK_URL", "")
    if not url.lower().startswith("https://"):
        return
    text = (f"[SOAR ALERT] {inc.severity.upper()} - {inc.title[:80]}\n"
            f"Agent: {inc.agent_name} | Source IP: {inc.src_ip or '-'} | Status: {inc.status}\n"
            f"Playbook: {playbook} | Ticket: {inc.jira_ticket_key or '-'}")
    payload = {"content": text} if "discord" in url else {"text": text}
    try:
        r = requests.post(url, json=payload, timeout=10, allow_redirects=False)
        print("[notify] webhook status", r.status_code)
    except Exception:
        print("[notify] webhook failed")
