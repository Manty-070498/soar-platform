from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_jwt_extended import JWTManager

db = SQLAlchemy()
migrate = Migrate()
jwt = JWTManager()


def create_app(test_config=None):
    app = Flask(__name__)
    if test_config is None:
        app.config.from_object("app.config.Config")
    else:
        app.config.from_mapping(test_config)

    db.init_app(app)
    migrate.init_app(app, db)
    jwt.init_app(app)

    from app import models  # noqa: F401

    from app.api.routes.incidents import bp as incidents_bp
    app.register_blueprint(incidents_bp)

    @app.route("/api/health")
    def health():
        return {"status": "healthy", "service": "soar-platform"}, 200

    from app.auth import bp as auth_bp
    app.register_blueprint(auth_bp)

    from app.api.routes.dashboard import bp as dashboard_bp
    app.register_blueprint(dashboard_bp)

    from app.ingestion.scheduler import start_scheduler
    if not app.testing:
        start_scheduler(app)

    return app




