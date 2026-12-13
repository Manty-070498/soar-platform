import os
import hmac
from functools import wraps
from flask import Blueprint, request, jsonify
from flask_jwt_extended import create_access_token, verify_jwt_in_request, get_jwt
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), "..", ".env"))
bp = Blueprint("auth", __name__, url_prefix="/api/auth")


def _users():
    return {"admin": (os.getenv("ADMIN_PASSWORD", ""), "admin"),
            "viewer": (os.getenv("VIEWER_PASSWORD", ""), "viewer")}


@bp.route("/login", methods=["POST"])
def login():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(error="Expected a JSON object"), 400
    name, password = body.get("username"), body.get("password")
    if not isinstance(name, str) or not isinstance(password, str):
        return jsonify(error="Expected string credentials"), 400
    try:
        supplied = password.encode()
    except UnicodeError:
        return jsonify(error="Invalid encoding"), 400
    expected, role = _users().get(name, ("", None))
    if not expected.strip() or not hmac.compare_digest(supplied, expected.encode()):
        return jsonify(error="invalid credentials"), 401
    token = create_access_token(identity=name, additional_claims={"role": role})
    return jsonify(access_token=token, role=role), 200, {"Cache-Control": "no-store"}


def require_role(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **k):
            verify_jwt_in_request()
            if get_jwt().get("role") not in roles:
                return jsonify({"error": "forbidden"}), 403
            return fn(*a, **k)
        return wrapper
    return deco
