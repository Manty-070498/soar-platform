import os
from apscheduler.schedulers.background import BackgroundScheduler

_scheduler = None


def ingest_once(app, minutes=10, limit=100):
    with app.app_context():
        from app import db
        from app.models import Incident
        from app.ingestion.wazuh_client import get_indexer_alerts
        from app.ingestion.ingestor import process_alert
        try:
            alerts = get_indexer_alerts(since_minutes=minutes, limit=limit)
        except Exception:
            print("[auto-ingest] wazuh fetch failed")
            return
        new = 0
        for alert in alerts:
            alert_id = str(alert.get("id") or alert.get("_id") or "")
            if alert_id and Incident.query.filter_by(wazuh_alert_id=alert_id).first():
                continue
            try:
                process_alert(alert)
                new += 1
            except Exception:
                db.session.rollback()
                print("[auto-ingest] alert processing failed")
        print(f"[auto-ingest] fetched={len(alerts)} new={new}")


def start_scheduler(app):
    global _scheduler
    if _scheduler or os.environ.get("AUTO_INGEST", "0") != "1":
        return
    _scheduler = BackgroundScheduler(daemon=True)
    _scheduler.add_job(ingest_once, "interval", seconds=60, args=[app],
                       max_instances=1, coalesce=True, id="wazuh_ingest")
    _scheduler.start()
    print("[auto-ingest] scheduler started (every 60s)")
