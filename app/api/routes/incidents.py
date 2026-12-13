from flask import Blueprint, jsonify, request
from app import db
from app.auth import require_role
from app.models import Incident

bp = Blueprint("incidents", __name__, url_prefix="/api/incidents")


@bp.route("", methods=["GET"])
@require_role("admin", "viewer")
def list_incidents():
    raw = request.args.get("limit", "50")
    if not (1 <= len(raw) <= 3 and raw.isascii() and raw.isdecimal() and 1 <= int(raw) <= 200):
        return jsonify(error="limit must be 1-200"), 400
    limit = int(raw)
    items = Incident.query.order_by(Incident.created_at.desc()).limit(limit).all()
    return jsonify({"total": len(items), "incidents": [i.to_dict() for i in items]})


@bp.route("/<incident_id>", methods=["GET"])
@require_role("admin", "viewer")
def get_incident(incident_id):
    inc = db.session.get(Incident, incident_id)
    if not inc:
        return jsonify({"error": "not found"}), 404
    return jsonify(inc.to_dict())


@bp.route("/ingest", methods=["POST"])
@require_role("admin")
def ingest():
    from app.ingestion.wazuh_client import get_indexer_alerts
    from app.ingestion.ingestor import process_alert

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(error="Expected a JSON object"), 400
    minutes = body.get("minutes", 1440)
    limit = body.get("limit", 10)

    if type(minutes) is not int or not 1 <= minutes <= 10080:
        return jsonify(error="minutes must be 1-10080"), 400
    if type(limit) is not int or not 1 <= limit <= 200:
        return jsonify(error="limit must be 1-200"), 400
    try:
        alerts = get_indexer_alerts(since_minutes=minutes, limit=limit)
    except Exception:
        return jsonify(error="Wazuh fetch failed"), 502

    created, skipped, errors = [], 0, []
    for alert in alerts:
        alert_id = str(alert.get("id") or alert.get("_id") or "")
        if alert_id and Incident.query.filter_by(wazuh_alert_id=alert_id).first():
            skipped += 1
            continue
        try:
            inc = process_alert(alert)
            created.append(inc.to_dict())
        except Exception:
            db.session.rollback()
            errors.append("Alert processing failed")

    return jsonify({
        "fetched": len(alerts),
        "created": len(created),
        "skipped_duplicates": skipped,
        "errors": errors,
        "incidents": created,
    })

