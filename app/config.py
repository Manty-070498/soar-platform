import os
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), "..", ".env"))


def required(name):
    value = os.getenv(name, "")
    if not value.strip():
        raise RuntimeError(f"Missing {name}")
    return value



class Config:
    SECRET_KEY = required("SECRET_KEY")
    JWT_SECRET_KEY = required("JWT_SECRET_KEY")
    if len(SECRET_KEY.strip()) < 32 or len(JWT_SECRET_KEY.strip()) < 32 or SECRET_KEY == JWT_SECRET_KEY:
        raise RuntimeError("Use distinct random signing keys of at least 32 characters")
    JWT_ACCESS_TOKEN_EXPIRES = 3600
    MAX_CONTENT_LENGTH = 16384

    SQLALCHEMY_DATABASE_URI = required("DATABASE_URL")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_size': 10,
        'max_overflow': 20,
        'pool_timeout': 30,
        'pool_recycle': 3600,
    }

    REDIS_URL = os.getenv('REDIS_URL', 'redis://localhost:6379/0')
    CELERY_BROKER_URL = os.getenv('CELERY_BROKER_URL', 'redis://localhost:6379/0')
    CELERY_RESULT_BACKEND = os.getenv('CELERY_RESULT_BACKEND', 'redis://localhost:6379/0')

    WAZUH_URL = os.getenv("WAZUH_URL", "")
    WAZUH_USER = os.getenv("WAZUH_USER", "")
    WAZUH_PASS = os.getenv("WAZUH_PASS", "")
    WAZUH_VERIFY_SSL = os.getenv("WAZUH_CA_BUNDLE") or True

    VT_API_KEY = os.getenv("VT_API_KEY", "")

    JIRA_URL = os.getenv("JIRA_URL", "")
    JIRA_USER = os.getenv("JIRA_USER", "")
    JIRA_API_TOKEN = os.getenv("JIRA_API_TOKEN", "")
    JIRA_PROJECT_KEY = os.getenv('JIRA_PROJECT_KEY', 'SEC')
