# SOAR Platform — Security Orchestration, Automation and Response

![Python](https://img.shields.io/badge/Python-3776AB)
![Flask](https://img.shields.io/badge/Flask-Backend-black)
![Wazuh](https://img.shields.io/badge/Wazuh-SIEM-blue)
![Docker](https://img.shields.io/badge/Docker-2496ED)
![Status](https://img.shields.io/badge/Status-In%20Development-orange)

## Project Overview

A cybersecurity incident response automation platform designed to streamline Security Operations Center (SOC) workflows by integrating security monitoring, threat intelligence, incident management and automated response.

## Key Features

- Automated Wazuh alert ingestion every 60 seconds.
- Incident categorization and severity classification.
- MITRE ATT&CK technique mapping.
- VirusTotal IP reputation enrichment.
- Duplicate alert detection.
- JWT-based authentication.
- Automated incident response playbooks.
- Malicious IP blocking simulation.
- Jira ticketing simulation.
- Slack security alert notifications.
- Incident monitoring dashboard.
- Investigation report generation.

## System Architecture

```text
Wazuh SIEM
    |
Alert Ingestion
    |
Incident Categorization
    |
VirusTotal Threat Intelligence
    |
SOAR Playbook Engine
    |
    +-- Incident Response
    +-- Jira Ticketing
    +-- Slack Notifications
    +-- Investigation Reports
    |
MySQL Database
    |
SOC Dashboard
```

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Database | MySQL |
| SIEM | Wazuh |
| Threat Intelligence | VirusTotal |
| Caching | Redis |
| Containerization | Docker |
| Authentication | JWT |
| Ticketing | Jira |
| Notifications | Slack |
| Framework | MITRE ATT&CK |

## Getting Started

### Prerequisites

- Python 3.11 or 3.12
- Docker Desktop
- MySQL 8
- Redis
- Wazuh Manager and Indexer
- VirusTotal API key

### Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### Configuration

Create a local `.env` file and configure database credentials, JWT secrets, Wazuh credentials and integration API keys.

Never commit actual credentials to GitHub.

### Run the Application

```bash
python -m flask --app app:create_app run --host=127.0.0.1 --port=5000
```

## Project Objectives

- Reduce repetitive SOC analyst tasks.
- Automate incident triage and threat enrichment.
- Improve incident response workflows.
- Centralize security incident monitoring.
- Demonstrate practical SIEM and SOAR integration.

## Development Roadmap

- [x] Project foundation
- [x] Wazuh alert ingestion
- [x] Incident categorization
- [x] Threat intelligence enrichment
- [x] Response playbook implementation
- [x] Dashboard implementation
- [ ] Live Jira integration
- [ ] Security hardening
- [ ] Comprehensive integration testing
- [ ] Production deployment

## Security Disclaimer

This project is intended for authorized cybersecurity research, educational purposes and controlled SOC lab environments.

The platform is currently under development. Security hardening, containment-state validation and comprehensive integration testing remain incomplete. It is not production-ready.

## Author

**Manish Tiruwa**

Cybersecurity | SOC Analysis | Penetration Testing | Security Automation
