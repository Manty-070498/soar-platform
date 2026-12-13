# SOAR platform

A Flask application that imports Wazuh indexer alerts, categorizes incidents and records investigation summaries. This is a local development and review project. The included Compose file runs MySQL and Redis. Supply Wazuh separately.

## Run the isolated tests first

From the project root in PowerShell with Python and pip available (tested on Windows with Python 3.15.2), create a virtual environment and install dependencies. Installation needs a package source. The tests themselves need no credentials, Docker or network access.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = "1"
.\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider tests
```

The workflow tests run the Flask factory and Alembic migration with in-memory SQLite. Synthetic search results pass through the real indexer parser, role checks, ingestion route, categorizer, persistence and playbooks. External calls are intercepted. Temporary logs stay outside the project. No test requires a real firewall, Jira project or Wazuh account.

## Configure a fresh local lab

1. Copy `.env.example` to `.env` only if you do not already have one. Use a password manager to generate independent random signing keys of at least 32 characters, strong passwords for the required roles and separate database credentials. Empty role passwords disable those logins.
2. Fill in the MySQL fields and `DATABASE_URL` using the example format. URL-encode the password inside the URL. Keep the raw password in `MYSQL_PASSWORD`. The MySQL image reads initialization credentials only for a fresh volume. Existing volumes require their current credentials.
3. Provide the indexer HTTPS URL and separate indexer credentials for searches. The URL hostname must resolve to your intended server and match the certificate. A local deployment may map `wazuh.indexer` to loopback. The manager token helper uses its own URL and credentials.
4. For private TLS, set `WAZUH_CA_BUNDLE` to a trusted CA file. The indexer uses `WAZUH_INDEXER_CA_BUNDLE` first, then the shared CA, then system/default Requests trust. This lab used a separately trusted indexer leaf certificate. Verify the certificate independently, use an absolute path with forward slashes, and update the file on renewal. Direct leaf trust depends on the TLS runtime. No certificates ship here. Restart the application after changing trust or settings.
5. Keep `AUTO_INGEST=0` and `PLAYBOOK_LIVE=0`. Leave webhooks, Jira and VirusTotal unset during initial review. Process environment variables take precedence. See [security setup](SECURITY-SETUP.md).

For a configured development database, run these commands from the project root. The migration changes the configured database. Check the target before running it.

```powershell
docker compose -f docker-compose.dev.yml config --quiet
docker compose -f docker-compose.dev.yml up -d --wait
.\.venv\Scripts\python.exe -m flask --app app:create_app db upgrade
.\.venv\Scripts\python.exe -m flask --app app:create_app run --host 127.0.0.1
```

Open [the dashboard](http://127.0.0.1:5000/dashboard) and sign in as admin or viewer. The page loads Chart.js from a public CDN. The dashboard stores its bearer token in session storage. The scheduled polling job is optional and in-process. Redis is included for development and is not required by the tested synchronous workflow.

## API and behavior

| Request | Access | Purpose |
| --- | --- | --- |
| GET /api/health | Public | Application liveness only |
| POST /api/auth/login | Public | JSON username and password for a one-hour JWT |
| GET /api/incidents?limit=50 | Admin or viewer | Latest incidents, up to 200 |
| GET /api/incidents/{id} | Admin or viewer | Incident detail |
| GET /api/playbooks/log | Admin or viewer | Latest 30 local activity entries |
| POST /api/incidents/ingest | Admin | Import alerts and write records |

Protected routes expect an Authorization header using the Bearer scheme. Ingestion requires a JSON object with optional integer minutes (1-10080, default 1440) and limit (1-200, default 10). The search returns the oldest matching page first. There is no paging cursor. Duplicates can fill the page. Review the returned errors and skipped_duplicates counts even on HTTP 200.

The app prefers the alert ID and falls back to the indexer document ID. Without either, it assigns a UUID and repeated imports cannot be reliably deduplicated. It stores raw alerts, optional IP enrichment, a ticket record for medium or higher severity, and a report summary with indicators. These database changes commit together before playbook execution. External ticket creation cannot be rolled back. Retries after external success may need manual reconciliation.

Without a VirusTotal key, public IP enrichment uses synthetic results that can change severity. Jira can return a mock ticket when unconfigured or on failure. Mock keys include MOCK. A matching intrusion can move to investigating. A dry-run block cannot mark an incident contained. Live mode is Windows-specific and command success alone does not verify network isolation. Dry run only controls blocking. Configured integrations may still send data, and ingestion writes records.

## Before sharing

Keep local environment files, credentials, certificates, databases, logs and the separate Wazuh checkout outside Git. Review staged files and scan for secrets. Merge this README and ignore rules with any existing repository files. Direct dependencies reflect the local environment. Recheck installation, dependency advisories, production authentication controls, TLS trust, backups and external integrations before deployment.
