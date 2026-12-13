# Local setup
Keep .env private. Set SECRET_KEY and JWT_SECRET_KEY to separate random strings of 32 or more characters, plus DATABASE_URL. Set ADMIN_PASSWORD and VIEWER_PASSWORD for the accounts you need. Process variables take priority.
Compose needs MYSQL_DATABASE, MYSQL_USER, MYSQL_PASSWORD and MYSQL_ROOT_PASSWORD matching the database and existing volume. Changing variables does not rotate existing database accounts. Ports bind to loopback.
Configure WAZUH_URL, WAZUH_USER, WAZUH_PASS and separately WAZUH_INDEXER_URL, WAZUH_INDEXER_USER, WAZUH_INDEXER_PASS. Use HTTPS and certificate-matching hostnames. Set WAZUH_CA_BUNDLE to a trusted CA file for private certificates. WAZUH_VERIFY_SSL cannot disable verification.
AUTO_INGEST and PLAYBOOK_LIVE default off. Keep both at 0 during testing. Dry run applies to firewall blocking only. Other integrations and triage can still write or notify. A successful command indicates rule creation, not independent traffic verification.
Run offline tests with python -B -m pytest -p no:cacheprovider tests/test_security.py.

WAZUH_INDEXER_CA_BUNDLE overrides WAZUH_CA_BUNDLE only for indexer requests. With direct leaf trust, verify and replace the trusted certificate on renewal. Reload the app after configuration changes. Keep the HTTPS hostname matched to the certificate.
