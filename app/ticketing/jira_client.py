import os
import uuid

JIRA_URL = os.getenv("JIRA_URL", "")
JIRA_USER = os.getenv("JIRA_USER", "")
JIRA_API_TOKEN = os.getenv("JIRA_API_TOKEN", "")
JIRA_PROJECT_KEY = os.getenv("JIRA_PROJECT_KEY", "SEC")


def create_ticket(incident):
    """Create a Jira ticket. Falls back to mock mode if Jira not configured."""
    if not JIRA_URL.lower().startswith("https://") or not JIRA_API_TOKEN:
        return _mock_ticket(incident)
    try:
        from jira import JIRA
        jira = JIRA(server=JIRA_URL, basic_auth=(JIRA_USER, JIRA_API_TOKEN))
        priority_map = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low", "info": "Lowest"}
        issue = jira.create_issue(
            project=JIRA_PROJECT_KEY,
            summary=incident.get("title", "Security Incident"),
            description=_build_description(incident),
            issuetype={"name": "Task"},
            priority={"name": priority_map.get(incident.get("severity", "low"), "Medium")},
        )
        return {"key": issue.key, "id": str(issue.id), "url": issue.permalink(), "mock": False}
    except Exception:
        return _mock_ticket(incident)


def _build_description(incident):
    return (
        "Rule: {rule_id} (Level {rule_level})\n"
        "Category: {category}\nSeverity: {severity}\n"
        "Agent: {agent_name}\nSource IP: {src_ip}\n\n"
        "{description}"
    ).format(
        rule_id=incident.get("rule_id", ""),
        rule_level=incident.get("rule_level", ""),
        category=incident.get("category", ""),
        severity=incident.get("severity", ""),
        agent_name=incident.get("agent_name", ""),
        src_ip=incident.get("src_ip", ""),
        description=incident.get("description", ""),
    )


def _mock_ticket(incident):
    num = uuid.uuid4().hex[:20]
    key = f"{JIRA_PROJECT_KEY}-MOCK-{num}"
    return {
        "key": key,
        "id": str(num),
        "url": f"https://example.atlassian.net/browse/{key}",
        "mock": True,
    }
