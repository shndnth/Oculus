import os
from datetime import datetime, timezone
from typing import Generator

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.orm import Session, declarative_base, sessionmaker


DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./data/oculus.db")

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class RequestLog(Base):
    __tablename__ = "request_logs"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime, nullable=False, default=_utc_now_naive, index=True)
    ip = Column(String(64), nullable=False, default="unknown")
    score = Column(Float, nullable=False, index=True)
    is_bot = Column(Boolean, nullable=False, index=True)
    reason = Column(String(255), nullable=False)
    time_on_page_ms = Column(Integer, nullable=True)
    velocity_variance = Column(Float, nullable=True)
    line_deviation = Column(Float, nullable=True)
    key_entropy = Column(Float, nullable=True)
    confidence = Column(Float, nullable=False, default=0.5)
    risk_tier = Column(String(16), nullable=False, default="low", index=True)
    action = Column(String(32), nullable=False, default="allow")
    session_id = Column(String(64), nullable=True, index=True)
    fingerprint_hash = Column(String(64), nullable=True, index=True)
    request_rate_1m = Column(Integer, nullable=True)
    user_agent = Column(String(255), nullable=True)
    signal_breakdown = Column(Text, nullable=True)
    policy_decision = Column(String(32), nullable=False, default="allow", index=True)
    challenge_required = Column(Boolean, nullable=False, default=False)
    challenge_id = Column(String(64), nullable=True, index=True)
    challenge_outcome = Column(String(32), nullable=True)
    reputation_penalty = Column(Float, nullable=False, default=0.0)


class ReputationProfile(Base):
    __tablename__ = "reputation_profiles"
    __table_args__ = (UniqueConstraint("key_type", "key_value", name="uq_reputation_key"),)

    id = Column(Integer, primary_key=True, index=True)
    key_type = Column(String(16), nullable=False, index=True)
    key_value = Column(String(128), nullable=False, index=True)
    risk_score = Column(Float, nullable=False, default=0.0)
    total_events = Column(Integer, nullable=False, default=0)
    challenge_failures = Column(Integer, nullable=False, default=0)
    challenge_successes = Column(Integer, nullable=False, default=0)
    last_reason = Column(String(255), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utc_now_naive)
    last_seen = Column(DateTime, nullable=False, default=_utc_now_naive, index=True)
    block_until = Column(DateTime, nullable=True, index=True)


class ChallengeSession(Base):
    __tablename__ = "challenge_sessions"

    id = Column(String(64), primary_key=True, index=True)
    created_at = Column(DateTime, nullable=False, default=_utc_now_naive, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    solved_at = Column(DateTime, nullable=True)
    consumed_at = Column(DateTime, nullable=True)
    status = Column(String(24), nullable=False, default="pending", index=True)
    ip = Column(String(64), nullable=True)
    fingerprint_hash = Column(String(64), nullable=True, index=True)
    difficulty = Column(Integer, nullable=False, default=3)
    attempts = Column(Integer, nullable=False, default=0)
    last_error = Column(String(255), nullable=True)
    proof_hash = Column(String(64), nullable=True)


class AdminAPIKey(Base):
    __tablename__ = "admin_api_keys"

    id = Column(Integer, primary_key=True, index=True)
    key_id = Column(String(64), nullable=False, unique=True, index=True)
    secret_hash = Column(String(64), nullable=False, unique=True, index=True)
    status = Column(String(24), nullable=False, default="active", index=True)
    scopes_json = Column(Text, nullable=False, default='["read_stats"]')
    description = Column(String(160), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utc_now_naive, index=True)
    not_before = Column(DateTime, nullable=True, index=True)
    not_after = Column(DateTime, nullable=True, index=True)
    rotated_from_key_id = Column(String(64), nullable=True, index=True)
    updated_at = Column(DateTime, nullable=False, default=_utc_now_naive, index=True)
    last_rotated_at = Column(DateTime, nullable=True, index=True)


class SecurityPolicy(Base):
    __tablename__ = "security_policies"
    __table_args__ = (UniqueConstraint("policy_type", "value", "action", name="uq_security_policy_rule"),)

    id = Column(Integer, primary_key=True, index=True)
    policy_type = Column(String(24), nullable=False, index=True)
    value = Column(String(255), nullable=False, index=True)
    action = Column(String(24), nullable=False, default="block", index=True)
    status = Column(String(24), nullable=False, default="active", index=True)
    description = Column(String(160), nullable=True)
    created_by_key_id = Column(String(64), nullable=True, index=True)
    created_at = Column(DateTime, nullable=False, default=_utc_now_naive, index=True)
    updated_at = Column(DateTime, nullable=False, default=_utc_now_naive, index=True)
    expires_at = Column(DateTime, nullable=True, index=True)
    match_hits = Column(Integer, nullable=False, default=0)
    last_hit_at = Column(DateTime, nullable=True, index=True)


class SecuritySetting(Base):
    __tablename__ = "security_settings"

    key = Column(String(96), primary_key=True, index=True)
    value = Column(Text, nullable=False, default="{}")
    updated_at = Column(DateTime, nullable=False, default=_utc_now_naive, index=True)


def ensure_schema() -> None:
    Base.metadata.create_all(bind=engine)

    if not DATABASE_URL.startswith("sqlite"):
        return

    request_log_alter_specs = {
        "confidence": "FLOAT DEFAULT 0.5",
        "risk_tier": "VARCHAR(16) DEFAULT 'low'",
        "action": "VARCHAR(32) DEFAULT 'allow'",
        "session_id": "VARCHAR(64)",
        "fingerprint_hash": "VARCHAR(64)",
        "request_rate_1m": "INTEGER",
        "user_agent": "VARCHAR(255)",
        "signal_breakdown": "TEXT",
        "policy_decision": "VARCHAR(32) DEFAULT 'allow'",
        "challenge_required": "BOOLEAN DEFAULT 0",
        "challenge_id": "VARCHAR(64)",
        "challenge_outcome": "VARCHAR(32)",
        "reputation_penalty": "FLOAT DEFAULT 0.0",
    }
    request_log_indexes = {
        "ix_request_logs_session_id": "CREATE INDEX ix_request_logs_session_id ON request_logs (session_id)",
        "ix_request_logs_fingerprint_hash": (
            "CREATE INDEX ix_request_logs_fingerprint_hash ON request_logs (fingerprint_hash)"
        ),
        "ix_request_logs_risk_tier": "CREATE INDEX ix_request_logs_risk_tier ON request_logs (risk_tier)",
        "ix_request_logs_policy_decision": (
            "CREATE INDEX ix_request_logs_policy_decision ON request_logs (policy_decision)"
        ),
        "ix_request_logs_challenge_id": "CREATE INDEX ix_request_logs_challenge_id ON request_logs (challenge_id)",
    }
    challenge_alter_specs = {
        "proof_hash": "VARCHAR(64)",
    }
    admin_key_alter_specs = {
        "rotated_from_key_id": "VARCHAR(64)",
        "updated_at": "DATETIME",
        "last_rotated_at": "DATETIME",
    }
    admin_key_indexes = {
        "ix_admin_api_keys_key_id": "CREATE UNIQUE INDEX ix_admin_api_keys_key_id ON admin_api_keys (key_id)",
        "ix_admin_api_keys_secret_hash": (
            "CREATE UNIQUE INDEX ix_admin_api_keys_secret_hash ON admin_api_keys (secret_hash)"
        ),
        "ix_admin_api_keys_status": "CREATE INDEX ix_admin_api_keys_status ON admin_api_keys (status)",
        "ix_admin_api_keys_not_before": "CREATE INDEX ix_admin_api_keys_not_before ON admin_api_keys (not_before)",
        "ix_admin_api_keys_not_after": "CREATE INDEX ix_admin_api_keys_not_after ON admin_api_keys (not_after)",
    }
    security_policy_alter_specs = {
        "status": "VARCHAR(24) DEFAULT 'active'",
        "description": "VARCHAR(160)",
        "created_by_key_id": "VARCHAR(64)",
        "updated_at": "DATETIME",
        "expires_at": "DATETIME",
        "match_hits": "INTEGER DEFAULT 0",
        "last_hit_at": "DATETIME",
    }
    security_policy_indexes = {
        "ix_security_policies_policy_type": (
            "CREATE INDEX ix_security_policies_policy_type ON security_policies (policy_type)"
        ),
        "ix_security_policies_value": "CREATE INDEX ix_security_policies_value ON security_policies (value)",
        "ix_security_policies_action": "CREATE INDEX ix_security_policies_action ON security_policies (action)",
        "ix_security_policies_status": "CREATE INDEX ix_security_policies_status ON security_policies (status)",
        "ix_security_policies_created_by_key_id": (
            "CREATE INDEX ix_security_policies_created_by_key_id ON security_policies (created_by_key_id)"
        ),
        "ix_security_policies_expires_at": (
            "CREATE INDEX ix_security_policies_expires_at ON security_policies (expires_at)"
        ),
        "ix_security_policies_last_hit_at": (
            "CREATE INDEX ix_security_policies_last_hit_at ON security_policies (last_hit_at)"
        ),
    }

    with engine.begin() as conn:
        table_exists = conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='request_logs'"
        ).fetchone()
        if table_exists:
            columns = conn.exec_driver_sql("PRAGMA table_info(request_logs)").fetchall()
            existing_columns = {row[1] for row in columns}
            for column_name, ddl in request_log_alter_specs.items():
                if column_name not in existing_columns:
                    conn.exec_driver_sql(f"ALTER TABLE request_logs ADD COLUMN {column_name} {ddl}")

            indexes = conn.exec_driver_sql("PRAGMA index_list('request_logs')").fetchall()
            existing_indexes = {row[1] for row in indexes}
            for index_name, statement in request_log_indexes.items():
                if index_name not in existing_indexes:
                    conn.exec_driver_sql(statement)

        challenge_exists = conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='challenge_sessions'"
        ).fetchone()
        if challenge_exists:
            challenge_columns = conn.exec_driver_sql("PRAGMA table_info(challenge_sessions)").fetchall()
            existing_challenge_columns = {row[1] for row in challenge_columns}
            for column_name, ddl in challenge_alter_specs.items():
                if column_name not in existing_challenge_columns:
                    conn.exec_driver_sql(f"ALTER TABLE challenge_sessions ADD COLUMN {column_name} {ddl}")

        admin_keys_exists = conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='admin_api_keys'"
        ).fetchone()
        if admin_keys_exists:
            admin_columns = conn.exec_driver_sql("PRAGMA table_info(admin_api_keys)").fetchall()
            existing_admin_columns = {row[1] for row in admin_columns}
            for column_name, ddl in admin_key_alter_specs.items():
                if column_name not in existing_admin_columns:
                    conn.exec_driver_sql(f"ALTER TABLE admin_api_keys ADD COLUMN {column_name} {ddl}")

            indexes = conn.exec_driver_sql("PRAGMA index_list('admin_api_keys')").fetchall()
            existing_indexes = {row[1] for row in indexes}
            for index_name, statement in admin_key_indexes.items():
                if index_name not in existing_indexes:
                    conn.exec_driver_sql(statement)

        security_policy_exists = conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='security_policies'"
        ).fetchone()
        if security_policy_exists:
            policy_columns = conn.exec_driver_sql("PRAGMA table_info(security_policies)").fetchall()
            existing_policy_columns = {row[1] for row in policy_columns}
            for column_name, ddl in security_policy_alter_specs.items():
                if column_name not in existing_policy_columns:
                    conn.exec_driver_sql(f"ALTER TABLE security_policies ADD COLUMN {column_name} {ddl}")

            indexes = conn.exec_driver_sql("PRAGMA index_list('security_policies')").fetchall()
            existing_indexes = {row[1] for row in indexes}
            for index_name, statement in security_policy_indexes.items():
                if index_name not in existing_indexes:
                    conn.exec_driver_sql(statement)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
