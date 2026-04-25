from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import hmac
import json
import logging
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from threading import RLock, Thread
from typing import Any, List

import bcrypt
import jwt as pyjwt

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from logic import (
    decode_payload,
    derive_fingerprint_hash,
    evaluate_payload,
    risk_tier_for_score,
)
from models import AdminAPIKey, RequestLog, SecurityPolicy, SecuritySetting, SessionLocal, ensure_schema, get_db
from state_store import RedisStateStore, StateStoreError

CHALLENGE_TTL_SECONDS = 120
REPUTATION_HALF_LIFE_HOURS = 24.0
REPUTATION_BLEND = 0.35
MAX_REPUTATION_PENALTY = 0.45

CHALLENGE_TOKEN_VERSION = 1
CHALLENGE_TOKEN_SKEW_SECONDS = 30
CHALLENGE_SIGNING_SECRET = os.getenv(
    "CHALLENGE_SIGNING_SECRET",
    "oculus-dev-signing-secret-change-me",
)
CHALLENGE_SIGNING_SECRET_BYTES = CHALLENGE_SIGNING_SECRET.encode("utf-8")
ADMIN_KEY_HASH_SECRET = os.getenv("ADMIN_KEY_HASH_SECRET", CHALLENGE_SIGNING_SECRET)
ADMIN_KEY_HASH_SECRET_BYTES = ADMIN_KEY_HASH_SECRET.encode("utf-8")
TELEMETRY_NONCE_TOKEN_VERSION = 1
TELEMETRY_NONCE_SKEW_SECONDS = 30
TELEMETRY_NONCE_SIGNING_SECRET = os.getenv("TELEMETRY_NONCE_SIGNING_SECRET", CHALLENGE_SIGNING_SECRET)
TELEMETRY_NONCE_SIGNING_SECRET_BYTES = TELEMETRY_NONCE_SIGNING_SECRET.encode("utf-8")
PRESET_BUNDLE_SIGNING_SECRET = os.getenv("PRESET_BUNDLE_SIGNING_SECRET", CHALLENGE_SIGNING_SECRET)
PRESET_BUNDLE_SIGNATURE_VERSION = 1

try:
    TELEMETRY_NONCE_TTL_SECONDS = max(15, int(os.getenv("TELEMETRY_NONCE_TTL_SECONDS", "120")))
except ValueError:
    TELEMETRY_NONCE_TTL_SECONDS = 120

try:
    PRESET_BUNDLE_MAX_AGE_SECONDS = max(60, int(os.getenv("PRESET_BUNDLE_MAX_AGE_SECONDS", "2592000")))
except ValueError:
    PRESET_BUNDLE_MAX_AGE_SECONDS = 2592000

PRESET_BUNDLE_MAX_PRESETS = 200
PRESET_BUNDLE_SKEW_SECONDS = 300
PRESET_BUNDLE_SIGNING_SECRET_ROTATED_AT_RAW = os.getenv("PRESET_BUNDLE_SIGNING_SECRET_ROTATED_AT", "")
PRESET_BUNDLE_PREVIOUS_SIGNING_SECRET = os.getenv("PRESET_BUNDLE_PREVIOUS_SIGNING_SECRET", "").strip()
PRESET_BUNDLE_PREVIOUS_SIGNING_SECRET_NOT_AFTER_RAW = os.getenv(
    "PRESET_BUNDLE_PREVIOUS_SIGNING_SECRET_NOT_AFTER",
    "",
)

try:
    PRESET_BUNDLE_ROTATION_MAX_AGE_DAYS = max(7, int(os.getenv("PRESET_BUNDLE_ROTATION_MAX_AGE_DAYS", "90")))
except ValueError:
    PRESET_BUNDLE_ROTATION_MAX_AGE_DAYS = 90

try:
    PRESET_BUNDLE_ROTATION_WARNING_DAYS = max(
        1,
        min(
            PRESET_BUNDLE_ROTATION_MAX_AGE_DAYS,
            int(os.getenv("PRESET_BUNDLE_ROTATION_WARNING_DAYS", "14")),
        ),
    )
except ValueError:
    PRESET_BUNDLE_ROTATION_WARNING_DAYS = min(PRESET_BUNDLE_ROTATION_MAX_AGE_DAYS, 14)

TELEMETRY_NONCE_REQUIRED = str(os.getenv("TELEMETRY_NONCE_REQUIRED", "true")).strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
REDIS_NAMESPACE = os.getenv("REDIS_NAMESPACE", "oculus")

SECURITY_STRICT_MODE = str(os.getenv("OCULUS_STRICT_SECURITY", "false")).strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
TRUST_PROXY_HEADERS = str(os.getenv("TRUST_PROXY_HEADERS", "true")).strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}

try:
    MAX_REQUEST_BODY_BYTES = max(4096, int(os.getenv("MAX_REQUEST_BODY_BYTES", "65536")))
except ValueError:
    MAX_REQUEST_BODY_BYTES = 65536

try:
    ADMIN_AUTH_MAX_FAILURES = max(1, int(os.getenv("ADMIN_AUTH_MAX_FAILURES", "8")))
except ValueError:
    ADMIN_AUTH_MAX_FAILURES = 8

try:
    ADMIN_AUTH_FAILURE_WINDOW_SECONDS = max(60, int(os.getenv("ADMIN_AUTH_FAILURE_WINDOW_SECONDS", "600")))
except ValueError:
    ADMIN_AUTH_FAILURE_WINDOW_SECONDS = 600

try:
    ADMIN_AUTH_LOCK_SECONDS = max(60, int(os.getenv("ADMIN_AUTH_LOCK_SECONDS", "900")))
except ValueError:
    ADMIN_AUTH_LOCK_SECONDS = 900

JWT_SECRET = os.getenv("JWT_SECRET", secrets.token_urlsafe(48))
JWT_ALGORITHM = "HS256"
try:
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES = max(5, int(os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "30")))
except ValueError:
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES = 30
try:
    JWT_REFRESH_TOKEN_EXPIRE_DAYS = max(1, int(os.getenv("JWT_REFRESH_TOKEN_EXPIRE_DAYS", "7")))
except ValueError:
    JWT_REFRESH_TOKEN_EXPIRE_DAYS = 7

DASHBOARD_USERS_RAW = os.getenv(
    "DASHBOARD_USERS",
    "admin:$2b$12$dqZEUBr1B0n3.NRfPhSvv.gksHinGC9GkOSoWDcoruqcs6h4gLiBu:admin",
)

DATA_ROLES = {"viewer", "operator", "admin"}
ROLE_SCOPES = {
    "viewer": {"read_stats"},
    "operator": {"read_stats", "manage_policy"},
    "admin": {"read_stats", "manage_policy", "manage_users", "manage_settings"},
}

def _parse_dashboard_users() -> dict[str, dict[str, str]]:
    users: dict[str, dict[str, str]] = {}
    for entry in DASHBOARD_USERS_RAW.split(";"):
        entry = entry.strip()
        if not entry:
            continue
        parts = entry.split(":")
        if len(parts) < 3:
            continue
        username = parts[0].strip().lower()
        password_hash = ":".join(parts[1:-1]).strip()
        role = parts[-1].strip().lower()
        if username and password_hash and role in DATA_ROLES:
            users[username] = {"password_hash": password_hash, "role": role}
    return users

DASHBOARD_USERS = _parse_dashboard_users()

CORS_ALLOW_ORIGINS_RAW = os.getenv("CORS_ALLOW_ORIGINS", "http://localhost:5173,http://localhost:8080,http://localhost:3000")
CORS_ALLOW_ORIGINS = [origin.strip() for origin in CORS_ALLOW_ORIGINS_RAW.split(",") if origin.strip()]
if not CORS_ALLOW_ORIGINS:
    CORS_ALLOW_ORIGINS = ["http://localhost:5173", "http://localhost:8080", "http://localhost:3000"]

INSECURE_SECRET_MARKERS = (
    "change-me",
    "change-this",
    "dev-signing-secret",
    "local-signing-secret",
)
DEFAULT_ADMIN_KEY_IDS = {"dashboard_read", "ops_manage", "key_1", "key_2"}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=(), payment=(), usb=()",
    "X-Permitted-Cross-Domain-Policies": "none",
    "Cache-Control": "no-store",
}
API_CONTENT_SECURITY_POLICY = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
ADMIN_API_KEYS_RAW = os.getenv(
    "ADMIN_API_KEYS",
    (
        "oculus-dashboard-read-key|read_stats|id=dashboard_read|status=active|"
        "created_at=2026-02-01T00:00:00Z|not_after=2027-02-01T00:00:00Z;"
        "oculus-ops-manage-key|read_stats,manage_policy|id=ops_manage|status=active|"
        "created_at=2026-02-01T00:00:00Z|not_after=2027-02-01T00:00:00Z"
    ),
)
DEFAULT_ADMIN_SCOPES = {"read_stats", "manage_policy"}
ADMIN_KEY_STATUSES = {"active", "disabled", "retired"}
ADMIN_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$")
ADMIN_SCOPE_PATTERN = re.compile(r"^[a-z0-9_:\-*]{1,64}$")
ADMIN_ROTATION_WARNING_DAYS = 14
DEFAULT_ROTATION_OVERLAP_SECONDS = 900
MAX_ROTATION_OVERLAP_SECONDS = 604800
PRESET_KEY_ROTATION_DEFAULT_OVERLAP_SECONDS = 900
PRESET_KEY_ROTATION_MAX_OVERLAP_SECONDS = 604800
PRESET_KEY_MIN_SECRET_LENGTH = 32
PRESET_KEY_STATE_DB_KEY = "preset_bundle_signing_state_v1"
LOG_RETENTION_STATE_DB_KEY = "log_retention_state_v1"
try:
    LOG_RETENTION_DAYS = int(os.getenv("LOG_RETENTION_DAYS", "30"))
    if LOG_RETENTION_DAYS < 0:
        LOG_RETENTION_DAYS = 0
except ValueError:
    LOG_RETENTION_DAYS = 30

try:
    LOG_PURGE_INTERVAL_MINUTES = int(os.getenv("LOG_PURGE_INTERVAL_MINUTES", "60"))
    if LOG_PURGE_INTERVAL_MINUTES < 5:
        LOG_PURGE_INTERVAL_MINUTES = 5
except ValueError:
    LOG_PURGE_INTERVAL_MINUTES = 60

LOG_PURGE_INTERVAL_SECONDS = LOG_PURGE_INTERVAL_MINUTES * 60
SECURITY_POLICY_TYPES = {"ip_cidr", "ua_pattern", "rate_limit_ip", "geo_country", "custom_rule"}
GEO_COUNTRY_HEADERS = ("cf-ipcountry", "x-country-code", "x-geo-country", "x-vercel-ip-country")
SECURITY_POLICY_ACTIONS = {"allow", "block", "simulate"}

WEBHOOK_CONFIG_DB_KEY = "webhook_config_v1"
WEBHOOK_SUPPORTED_EVENTS = {
    "security_policy_block",
    "request_blocked",
    "admin_auth_locked",
    "rate_limit_ip",
    "auth_login_failed",
    "security_policy_simulate",
}
WEBHOOK_DISPATCH_TIMEOUT_SECONDS = 10

CAPTCHA_CONFIG_DB_KEY = "captcha_config_v1"
CAPTCHA_SUPPORTED_PROVIDERS = {"turnstile", "recaptcha"}
TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
SECURITY_POLICY_STATUSES = {"active", "disabled"}

try:
    SECURITY_POLICY_CACHE_TTL_SECONDS = max(1, int(os.getenv("SECURITY_POLICY_CACHE_TTL_SECONDS", "5")))
except ValueError:
    SECURITY_POLICY_CACHE_TTL_SECONDS = 5

IP_RATE_LIMIT_POLICIES = {
    "/v1/verify": {"scope": "verify_ip", "limit": 150, "window_seconds": 60},
    "/v1/challenge/verify": {"scope": "challenge_verify_ip", "limit": 90, "window_seconds": 60},
    "/v1/telemetry/nonce": {"scope": "telemetry_nonce_ip", "limit": 120, "window_seconds": 60},
    "/v1/stats": {"scope": "stats_ip", "limit": 60, "window_seconds": 60},
    "/v1/stats/top-ips": {"scope": "stats_top_ips_ip", "limit": 30, "window_seconds": 60},
    "/v1/stats/export": {"scope": "stats_export_ip", "limit": 10, "window_seconds": 60},
    "/v1/health": {"scope": "health_ip", "limit": 120, "window_seconds": 60},
    "/v1/audit/recent": {"scope": "audit_ip", "limit": 30, "window_seconds": 60},
    "/v1/security/posture": {"scope": "security_posture_ip", "limit": 30, "window_seconds": 60},
    "/v1/security/policies": {"scope": "security_policies_ip", "limit": 30, "window_seconds": 60},
    "/v1/security/presets/sign": {"scope": "security_presets_ip", "limit": 20, "window_seconds": 60},
    "/v1/security/presets/verify": {"scope": "security_presets_ip", "limit": 20, "window_seconds": 60},
    "/v1/security/presets/keys": {"scope": "security_presets_ip", "limit": 20, "window_seconds": 60},
    "/v1/security/presets/keys/rotate": {"scope": "security_presets_ip", "limit": 10, "window_seconds": 60},
    "/v1/security/retention": {"scope": "security_retention_ip", "limit": 20, "window_seconds": 60},
    "/v1/security/retention/purge": {"scope": "security_retention_ip", "limit": 6, "window_seconds": 60},
    "/v1/admin/keys": {"scope": "admin_keys_ip", "limit": 30, "window_seconds": 60},
}

IP_RATE_LIMIT_PREFIX_POLICIES = {
    "/v1/admin/keys/": {"scope": "admin_keys_ip", "limit": 30, "window_seconds": 60},
    "/v1/security/policies/": {"scope": "security_policies_ip", "limit": 30, "window_seconds": 60},
    "/v1/security/presets/keys/": {"scope": "security_presets_ip", "limit": 20, "window_seconds": 60},
    "/v1/security/retention/": {"scope": "security_retention_ip", "limit": 20, "window_seconds": 60},
}

FINGERPRINT_RATE_LIMIT_VERIFY = {"scope": "verify_fp", "limit": 75, "window_seconds": 60}
FINGERPRINT_RATE_LIMIT_CHALLENGE_VERIFY = {
    "scope": "challenge_verify_fp",
    "limit": 45,
    "window_seconds": 60,
}

PROTECTED_SCOPE_BY_PATH = {
    "/v1/stats": "read_stats",
    "/v1/stats/top-ips": "read_stats",
    "/v1/stats/export": "read_stats",
    "/v1/audit/recent": "manage_policy",
    "/v1/security/posture": "manage_policy",
    "/v1/security/policies": "manage_policy",
    "/v1/security/presets/sign": "manage_policy",
    "/v1/security/presets/verify": "manage_policy",
    "/v1/security/presets/keys": "manage_policy",
    "/v1/security/presets/keys/rotate": "manage_policy",
    "/v1/security/retention": "manage_policy",
    "/v1/security/retention/purge": "manage_policy",
    "/v1/admin/keys": "manage_policy",
}

PROTECTED_SCOPE_BY_PREFIX = {
    "/v1/admin/keys/": "manage_policy",
    "/v1/security/policies/": "manage_policy",
    "/v1/security/presets/keys/": "manage_policy",
    "/v1/security/retention/": "manage_policy",
}

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
security_logger = logging.getLogger("oculus.security")

STATE_STORE: RedisStateStore | None = None
SECURITY_POLICY_CACHE: dict[str, Any] = {"loaded_at": None, "policies": []}
SECURITY_POLICY_CACHE_LOCK = RLock()
PRESET_BUNDLE_SIGNING_STATE_LOCK = RLock()
PRESET_BUNDLE_SIGNING_STATE: dict[str, Any] = {}
RETENTION_WORKER_LOCK = RLock()
RETENTION_WORKER_STARTED = False


class VerifyRequest(BaseModel):
    payload: str = Field(..., min_length=1)
    challenge_id: str | None = None
    challenge_nonce: int | str | None = None
    challenge_token: str | None = None
    telemetry_nonce_id: str | None = None
    telemetry_nonce_token: str | None = None


class SignalDetail(BaseModel):
    code: str
    weight: float
    value: Any


class ChallengeDescriptor(BaseModel):
    challenge_id: str
    method: str
    difficulty: int
    target_prefix: str
    expires_at: datetime
    challenge_token: str


class VerifyResponse(BaseModel):
    score: float
    is_bot: bool
    reason: str
    confidence: float
    risk_tier: str
    recommended_action: str
    decision: str
    reputation_penalty: float
    challenge_required: bool
    challenge: ChallengeDescriptor | None
    signals: List[SignalDetail]


class ChallengeVerifyRequest(BaseModel):
    challenge_id: str = Field(..., min_length=1)
    nonce: int | str
    challenge_token: str = Field(..., min_length=16)


class ChallengeVerifyResponse(BaseModel):
    verified: bool
    status: str
    message: str
    challenge_id: str


class TelemetryNonceResponse(BaseModel):
    nonce_id: str
    nonce_token: str
    expires_at: datetime
    ttl_seconds: int


class RecentLog(BaseModel):
    id: int
    ip: str
    score: float
    is_bot: bool
    reason: str
    confidence: float
    risk_tier: str
    action: str
    policy_decision: str
    challenge_outcome: str | None
    reputation_penalty: float
    session_id: str | None
    fingerprint_hash: str | None
    created_at: datetime


class TimeseriesPoint(BaseModel):
    bucket: str
    traffic: int
    blocked: int
    avg_score: float


class ReasonCount(BaseModel):
    reason: str
    count: int


class RiskBands(BaseModel):
    critical: int
    high: int
    medium: int
    low: int


class PolicyCounts(BaseModel):
    allow: int
    challenge: int
    block: int


class ChallengeStats(BaseModel):
    issued: int
    solved: int
    expired: int
    failed: int


class StatsResponse(BaseModel):
    total_requests: int
    blocked_count: int
    avg_threat_score: float
    avg_confidence: float
    recent_logs: List[RecentLog]
    timeseries: List[TimeseriesPoint]
    reason_breakdown: List[ReasonCount]
    risk_bands: RiskBands
    policy_counts: PolicyCounts
    challenge_stats: ChallengeStats


class AuditEvent(BaseModel):
    ts: str
    event_type: str
    outcome: str
    ip: str
    details: dict[str, Any]


class AuditResponse(BaseModel):
    events: list[AuditEvent]


class SecurityPostureResponse(BaseModel):
    generated_at: datetime
    strict_mode: bool
    challenge_secret_hardened: bool
    admin_hash_secret_hardened: bool
    preset_bundle_secret_hardened: bool
    preset_bundle_rotation_required: bool
    preset_bundle_rotation_due: bool
    preset_bundle_rotation_due_soon: bool
    preset_bundle_previous_secret_active: bool
    default_admin_keys_present: bool
    trust_proxy_headers: bool
    request_body_limit_bytes: int
    admin_auth_lockout_enabled: bool
    admin_auth_max_failures: int
    admin_auth_window_seconds: int
    admin_auth_lock_seconds: int
    cors_origins: list[str]
    security_headers_enabled: bool
    policy_enforcement_enabled: bool
    active_security_policies: int
    security_policy_cache_ttl_seconds: int
    log_retention_days: int
    log_purge_interval_minutes: int
    log_retention_enabled: bool
    log_last_purge_at: datetime | None
    log_last_purge_count: int | None
    warnings: list[str]


class TopIPsResponseData(BaseModel):
    ip: str
    requests: int
    blocks: int
    block_rate_pct: float
    avg_score: float
    risk_tier: str


class WebhookConfigResponse(BaseModel):
    url: str
    events: list[str]
    enabled: bool
    has_secret: bool = False


class WebhookConfigRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=2048)
    events: list[str] = Field(..., min_length=1, max_length=20)
    hmac_secret: str | None = Field(default=None, max_length=256)
    enabled: bool = True


class WebhookTestResponse(BaseModel):
    success: bool
    status_code: int | None = None
    error: str | None = None


class CaptchaConfigResponse(BaseModel):
    provider: str
    site_key: str
    enabled: bool
    has_secret_key: bool = False


class CaptchaConfigRequest(BaseModel):
    provider: str = Field(default="turnstile", min_length=3, max_length=32)
    site_key: str = Field(..., min_length=3, max_length=256)
    secret_key: str = Field(..., min_length=3, max_length=256)
    enabled: bool = True


class CaptchaValidateRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=4096)
    ip: str | None = None


class CaptchaValidateResponse(BaseModel):
    success: bool
    provider: str
    error: str | None = None


class DashboardSyncResponse(BaseModel):
    stats: StatsResponse | None = None
    top_ips: list[TopIPsResponseData] | None = None
    health: dict[str, Any] | None = None
    audit: AuditResponse | None = None
    posture: SecurityPostureResponse | None = None
    policies: SecurityPolicyListResponse | None = None
    keys: AdminKeyInventoryResponse | None = None
    webhook: WebhookConfigResponse | None = None
    captcha: CaptchaConfigResponse | None = None


class RetentionStatusResponse(BaseModel):
    generated_at: datetime
    retention_days: int
    purge_interval_minutes: int
    retention_enabled: bool
    last_purged_at: datetime | None
    last_purged_count: int | None


class SecurityPolicyEntry(BaseModel):
    id: int
    policy_type: str
    value: str
    action: str
    status: str
    description: str | None
    created_by_key_id: str | None
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None
    match_hits: int
    last_hit_at: datetime | None


class SecurityPolicyListResponse(BaseModel):
    now: datetime
    policies: list[SecurityPolicyEntry]


class SecurityPolicyCreateRequest(BaseModel):
    policy_type: str = Field(..., min_length=3, max_length=24)
    value: str = Field(..., min_length=1, max_length=255)
    action: str = Field(default="block", min_length=3, max_length=24)
    status: str = Field(default="active", min_length=3, max_length=24)
    description: str | None = Field(default=None, max_length=160)
    expires_at: datetime | None = None


class SecurityPolicyUpdateRequest(BaseModel):
    action: str | None = Field(default=None, min_length=3, max_length=24)
    status: str | None = Field(default=None, min_length=3, max_length=24)
    description: str | None = Field(default=None, max_length=160)
    expires_at: datetime | None = None


class SecurityPolicyBulkUpdateRequest(BaseModel):
    policy_ids: list[int] = Field(..., min_length=1, max_length=200)
    action: str | None = Field(default=None, min_length=3, max_length=24)
    status: str | None = Field(default=None, min_length=3, max_length=24)


class SecurityPolicyBulkUpdateResponse(BaseModel):
    updated_count: int
    updated_ids: list[int]
    missing_ids: list[int]
    action: str | None
    status: str | None


class PresetBundleSignRequest(BaseModel):
    presets: list[dict[str, Any]] = Field(..., min_length=1, max_length=PRESET_BUNDLE_MAX_PRESETS)
    metadata: dict[str, Any] | None = None


class PresetBundleSignResponse(BaseModel):
    version: int
    issued_at: datetime
    bundle_hash: str
    signature: str
    presets: list[dict[str, Any]]
    metadata: dict[str, Any]


class PresetBundleVerifyRequest(BaseModel):
    version: int
    issued_at: datetime
    bundle_hash: str = Field(..., min_length=32, max_length=128)
    signature: str = Field(..., min_length=16, max_length=255)
    presets: list[dict[str, Any]] = Field(..., min_length=1, max_length=PRESET_BUNDLE_MAX_PRESETS)
    metadata: dict[str, Any] | None = None


class PresetBundleVerifyResponse(BaseModel):
    valid: bool
    reason: str
    verified_at: datetime


class PresetSigningKeyStateResponse(BaseModel):
    generated_at: datetime
    current_key_fingerprint: str
    previous_key_fingerprint: str | None
    rotated_at: datetime | None
    previous_not_after: datetime | None
    previous_overlap_seconds: int | None
    max_age_days: int
    warning_days: int
    age_days: int | None
    rotation_due: bool
    rotation_due_soon: bool
    rotation_required: bool


class PresetSigningKeyRotateRequest(BaseModel):
    new_secret: str | None = Field(default=None, min_length=PRESET_KEY_MIN_SECRET_LENGTH, max_length=256)
    overlap_seconds: int = Field(
        default=PRESET_KEY_ROTATION_DEFAULT_OVERLAP_SECONDS,
        ge=0,
        le=PRESET_KEY_ROTATION_MAX_OVERLAP_SECONDS,
    )
    retire_previous_immediately: bool = False


class PresetSigningKeyRotateResponse(BaseModel):
    state: PresetSigningKeyStateResponse
    new_secret: str


class AdminKeyMetadata(BaseModel):
    key_id: str
    status: str
    scopes: list[str]
    description: str | None
    key_fingerprint: str
    created_at: datetime | None
    not_before: datetime | None
    not_after: datetime | None
    expires_in_seconds: int | None
    rotation_due: bool


class AdminKeyInventoryResponse(BaseModel):
    now: datetime
    keys: list[AdminKeyMetadata]


class AdminKeyCreateRequest(BaseModel):
    key_id: str = Field(..., min_length=3, max_length=64)
    scopes: list[str] = Field(..., min_length=1, max_length=16)
    description: str | None = Field(default=None, max_length=160)
    status: str = Field(default="active")
    not_before: datetime | None = None
    not_after: datetime | None = None
    secret: str | None = Field(default=None, min_length=16, max_length=256)


class AdminKeyCreateResponse(BaseModel):
    key: AdminKeyMetadata
    secret: str


class AdminKeyUpdateRequest(BaseModel):
    status: str | None = None
    scopes: list[str] | None = Field(default=None, min_length=1, max_length=16)
    description: str | None = Field(default=None, max_length=160)
    not_before: datetime | None = None
    not_after: datetime | None = None


class AdminKeyRotateRequest(BaseModel):
    new_key_id: str | None = Field(default=None, min_length=3, max_length=64)
    overlap_seconds: int = Field(
        default=DEFAULT_ROTATION_OVERLAP_SECONDS,
        ge=0,
        le=MAX_ROTATION_OVERLAP_SECONDS,
    )
    new_not_after: datetime | None = None
    retire_old_immediately: bool = False
    description: str | None = Field(default=None, max_length=160)


class AdminKeyRotateResponse(BaseModel):
    old_key: AdminKeyMetadata
    new_key: AdminKeyMetadata
    new_secret: str
    cutover_at: datetime


def _parse_optional_datetime(raw: str | None) -> datetime | None:
    if raw is None:
        return None

    candidate = str(raw).strip()
    if not candidate:
        return None

    if candidate.endswith("Z"):
        candidate = f"{candidate[:-1]}+00:00"

    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def _generate_preset_bundle_signing_secret() -> str:
    return f"oculus_preset_{secrets.token_urlsafe(36)}"


def _preset_bundle_key_fingerprint(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return digest[:20]


def _normalize_preset_bundle_secret(raw: str | None, *, require_hardened: bool = False) -> str:
    secret = str(raw or "").strip()
    if len(secret) < 16:
        raise ValueError("invalid_preset_bundle_secret")

    if require_hardened:
        if len(secret) < PRESET_KEY_MIN_SECRET_LENGTH:
            raise ValueError("weak_preset_bundle_secret")
        if not _is_secret_hardened(secret):
            raise ValueError("weak_preset_bundle_secret")

    return secret


def _coerce_preset_bundle_datetime(raw: Any) -> datetime | None:
    if raw is None:
        return None

    if isinstance(raw, datetime):
        return _as_utc(raw)

    return _parse_optional_datetime(str(raw))


def _normalize_preset_bundle_signing_state(raw: dict[str, Any] | None) -> dict[str, Any]:
    source = raw if isinstance(raw, dict) else {}

    current_secret = _normalize_preset_bundle_secret(
        source.get("current_secret", PRESET_BUNDLE_SIGNING_SECRET)
    )

    rotated_at = _coerce_preset_bundle_datetime(
        source.get("rotated_at", PRESET_BUNDLE_SIGNING_SECRET_ROTATED_AT_RAW)
    )

    previous_secret_raw = source.get("previous_secret", PRESET_BUNDLE_PREVIOUS_SIGNING_SECRET)
    previous_secret = str(previous_secret_raw or "").strip()
    if previous_secret:
        previous_secret = _normalize_preset_bundle_secret(previous_secret)

    previous_not_after = _coerce_preset_bundle_datetime(
        source.get("previous_not_after", PRESET_BUNDLE_PREVIOUS_SIGNING_SECRET_NOT_AFTER_RAW)
    )

    if not previous_secret:
        previous_not_after = None

    if previous_not_after is not None and rotated_at is not None:
        rotated_at_utc = _as_utc(rotated_at)
        previous_not_after_utc = _as_utc(previous_not_after)
        if previous_not_after_utc <= rotated_at_utc:
            previous_not_after = rotated_at_utc + timedelta(seconds=PRESET_BUNDLE_SKEW_SECONDS)

    return {
        "current_secret": current_secret,
        "current_secret_bytes": current_secret.encode("utf-8"),
        "rotated_at": rotated_at,
        "previous_secret": previous_secret,
        "previous_secret_bytes": previous_secret.encode("utf-8") if previous_secret else b"",
        "previous_not_after": previous_not_after,
    }


def _default_preset_bundle_signing_state() -> dict[str, Any]:
    return _normalize_preset_bundle_signing_state(
        {
            "current_secret": PRESET_BUNDLE_SIGNING_SECRET,
            "rotated_at": PRESET_BUNDLE_SIGNING_SECRET_ROTATED_AT_RAW,
            "previous_secret": PRESET_BUNDLE_PREVIOUS_SIGNING_SECRET,
            "previous_not_after": PRESET_BUNDLE_PREVIOUS_SIGNING_SECRET_NOT_AFTER_RAW,
        }
    )


def _serialize_preset_bundle_signing_state(state: dict[str, Any]) -> dict[str, Any]:
    normalized = _normalize_preset_bundle_signing_state(state)
    rotated_at = normalized.get("rotated_at")
    previous_not_after = normalized.get("previous_not_after")
    return {
        "current_secret": str(normalized.get("current_secret") or ""),
        "rotated_at": _isoformat_z(rotated_at) if isinstance(rotated_at, datetime) else None,
        "previous_secret": str(normalized.get("previous_secret") or ""),
        "previous_not_after": _isoformat_z(previous_not_after) if isinstance(previous_not_after, datetime) else None,
    }


def _preset_bundle_signing_state_snapshot() -> dict[str, Any]:
    with PRESET_BUNDLE_SIGNING_STATE_LOCK:
        snapshot = dict(PRESET_BUNDLE_SIGNING_STATE)

    return _normalize_preset_bundle_signing_state(snapshot)


def _set_preset_bundle_signing_state(state: dict[str, Any]) -> None:
    global PRESET_BUNDLE_SIGNING_STATE
    normalized = _normalize_preset_bundle_signing_state(state)
    with PRESET_BUNDLE_SIGNING_STATE_LOCK:
        PRESET_BUNDLE_SIGNING_STATE = normalized


def _load_preset_bundle_signing_state_from_db(db: Session) -> dict[str, Any] | None:
    row = db.query(SecuritySetting).filter(SecuritySetting.key == PRESET_KEY_STATE_DB_KEY).one_or_none()
    if row is None:
        return None

    try:
        parsed = json.loads(str(row.value or "{}"))
    except json.JSONDecodeError:
        return None

    if not isinstance(parsed, dict):
        return None

    try:
        return _normalize_preset_bundle_signing_state(parsed)
    except ValueError:
        return None


def _save_preset_bundle_signing_state(db: Session, state: dict[str, Any]) -> None:
    serialized = _serialize_preset_bundle_signing_state(state)
    payload = json.dumps(serialized, sort_keys=True, separators=(",", ":"))
    now = _now_naive_utc()

    row = db.query(SecuritySetting).filter(SecuritySetting.key == PRESET_KEY_STATE_DB_KEY).one_or_none()
    if row is None:
        row = SecuritySetting(key=PRESET_KEY_STATE_DB_KEY, value=payload, updated_at=now)
        db.add(row)
    else:
        row.value = payload
        row.updated_at = now


def _bootstrap_preset_bundle_signing_state() -> None:
    default_state = _default_preset_bundle_signing_state()

    with SessionLocal() as db:
        loaded_state = _load_preset_bundle_signing_state_from_db(db)
        if loaded_state is None:
            _save_preset_bundle_signing_state(db, default_state)
            db.commit()
            _set_preset_bundle_signing_state(default_state)
            return

        _set_preset_bundle_signing_state(loaded_state)


def _load_log_retention_state_from_db(db: Session) -> dict[str, Any] | None:
    row = db.query(SecuritySetting).filter(SecuritySetting.key == LOG_RETENTION_STATE_DB_KEY).one_or_none()
    if row is None:
        return None

    try:
        parsed = json.loads(str(row.value or "{}"))
    except json.JSONDecodeError:
        return None

    if not isinstance(parsed, dict):
        return None

    return parsed


def _save_log_retention_state(
    db: Session,
    *,
    last_purged_at: datetime,
    last_purged_count: int,
) -> None:
    payload = json.dumps(
        {
            "last_purged_at": _isoformat_z(last_purged_at),
            "last_purged_count": int(last_purged_count),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    now = _now_naive_utc()

    row = db.query(SecuritySetting).filter(SecuritySetting.key == LOG_RETENTION_STATE_DB_KEY).one_or_none()
    if row is None:
        row = SecuritySetting(key=LOG_RETENTION_STATE_DB_KEY, value=payload, updated_at=now)
        db.add(row)
    else:
        row.value = payload
        row.updated_at = now


def _read_log_retention_state() -> tuple[datetime | None, int | None]:
    with SessionLocal() as db:
        state = _load_log_retention_state_from_db(db)

    if not state:
        return None, None

    last_at_raw = state.get("last_purged_at")
    last_at = _parse_optional_datetime(str(last_at_raw)) if last_at_raw else None

    count_raw = state.get("last_purged_count")
    try:
        last_count = int(count_raw) if count_raw is not None else None
    except (TypeError, ValueError):
        last_count = None

    return last_at, last_count


def _build_retention_status(now: datetime) -> RetentionStatusResponse:
    last_at, last_count = _read_log_retention_state()
    return RetentionStatusResponse(
        generated_at=_as_utc(now),
        retention_days=int(LOG_RETENTION_DAYS),
        purge_interval_minutes=int(LOG_PURGE_INTERVAL_MINUTES),
        retention_enabled=LOG_RETENTION_DAYS > 0,
        last_purged_at=last_at,
        last_purged_count=last_count,
    )


def _purge_request_logs(now: datetime) -> dict[str, Any]:
    if LOG_RETENTION_DAYS <= 0:
        return {"enabled": False, "purged": 0}

    cutoff = _as_utc(now) - timedelta(days=LOG_RETENTION_DAYS)
    with SessionLocal() as db:
        purged = (
            db.query(RequestLog)
            .filter(RequestLog.created_at < cutoff)
            .delete(synchronize_session=False)
        )
        _save_log_retention_state(db, last_purged_at=_as_utc(now), last_purged_count=int(purged or 0))
        db.commit()

    return {
        "enabled": True,
        "purged": int(purged or 0),
        "cutoff": cutoff,
    }


def _retention_worker() -> None:
    while True:
        time.sleep(LOG_PURGE_INTERVAL_SECONDS)
        try:
            _purge_request_logs(datetime.now(timezone.utc))
        except Exception:
            security_logger.exception("log_retention_purge_failed")


def _start_retention_worker() -> None:
    global RETENTION_WORKER_STARTED
    if LOG_RETENTION_DAYS <= 0:
        return

    with RETENTION_WORKER_LOCK:
        if RETENTION_WORKER_STARTED:
            return
        worker = Thread(target=_retention_worker, daemon=True)
        worker.start()
        RETENTION_WORKER_STARTED = True


def _preset_bundle_previous_secret_not_after(state: dict[str, Any] | None = None) -> datetime | None:
    snapshot = state if isinstance(state, dict) else _preset_bundle_signing_state_snapshot()
    previous_not_after = snapshot.get("previous_not_after")
    return previous_not_after if isinstance(previous_not_after, datetime) else None


def _preset_bundle_rotation_state(now: datetime, state: dict[str, Any] | None = None) -> dict[str, Any]:
    now_utc = _as_utc(now)
    snapshot = state if isinstance(state, dict) else _preset_bundle_signing_state_snapshot()
    rotated_at = snapshot.get("rotated_at")
    if not isinstance(rotated_at, datetime):
        rotated_at = None

    result: dict[str, Any] = {
        "rotated_at": rotated_at,
        "age_days": None,
        "max_age_days": PRESET_BUNDLE_ROTATION_MAX_AGE_DAYS,
        "warning_days": PRESET_BUNDLE_ROTATION_WARNING_DAYS,
        "rotation_due": False,
        "rotation_due_soon": False,
        "rotation_required": False,
        "reason": "ok",
    }

    if rotated_at is None:
        result["reason"] = "rotation_timestamp_missing"
        return result

    age_seconds = int((now_utc - _as_utc(rotated_at)).total_seconds())
    if age_seconds < -PRESET_BUNDLE_SKEW_SECONDS:
        result["reason"] = "rotation_timestamp_invalid"
        result["rotation_required"] = True
        return result

    age_days = max(0, age_seconds // 86400)
    result["age_days"] = age_days

    max_age_seconds = PRESET_BUNDLE_ROTATION_MAX_AGE_DAYS * 86400
    warning_seconds = max(
        0,
        (PRESET_BUNDLE_ROTATION_MAX_AGE_DAYS - PRESET_BUNDLE_ROTATION_WARNING_DAYS) * 86400,
    )

    if age_seconds > max_age_seconds:
        result["rotation_due"] = True
        result["rotation_required"] = True
        result["reason"] = "rotation_due"
    elif age_seconds >= warning_seconds:
        result["rotation_due_soon"] = True
        result["reason"] = "rotation_due_soon"

    return result


def _preset_bundle_signing_allowed(now: datetime) -> tuple[bool, str]:
    state = _preset_bundle_rotation_state(now)
    if state.get("rotation_required"):
        return False, "preset_bundle_signing_rotation_required"
    return True, "ok"


def _preset_bundle_verification_secret_candidates(now: datetime) -> list[bytes]:
    snapshot = _preset_bundle_signing_state_snapshot()
    current_secret = snapshot.get("current_secret_bytes")
    candidates: list[bytes] = [current_secret] if isinstance(current_secret, bytes) and current_secret else []

    previous_secret = snapshot.get("previous_secret_bytes")
    if isinstance(previous_secret, bytes) and previous_secret:
        not_after = _preset_bundle_previous_secret_not_after(snapshot)
        if not_after is not None:
            if _as_utc(now) <= (_as_utc(not_after) + timedelta(seconds=PRESET_BUNDLE_SKEW_SECONDS)):
                candidates.append(previous_secret)

    return candidates


def _build_preset_signing_key_state(now: datetime) -> PresetSigningKeyStateResponse:
    snapshot = _preset_bundle_signing_state_snapshot()
    rotation_state = _preset_bundle_rotation_state(now, snapshot)

    previous_not_after = _preset_bundle_previous_secret_not_after(snapshot)
    previous_overlap_seconds: int | None = None
    if isinstance(previous_not_after, datetime):
        remaining = int((_as_utc(previous_not_after) - _as_utc(now)).total_seconds())
        previous_overlap_seconds = max(0, remaining)

    current_secret = str(snapshot.get("current_secret") or "")
    previous_secret = str(snapshot.get("previous_secret") or "")

    return PresetSigningKeyStateResponse(
        generated_at=_as_utc(now),
        current_key_fingerprint=_preset_bundle_key_fingerprint(current_secret),
        previous_key_fingerprint=_preset_bundle_key_fingerprint(previous_secret) if previous_secret else None,
        rotated_at=rotation_state.get("rotated_at"),
        previous_not_after=previous_not_after,
        previous_overlap_seconds=previous_overlap_seconds,
        max_age_days=int(rotation_state.get("max_age_days") or PRESET_BUNDLE_ROTATION_MAX_AGE_DAYS),
        warning_days=int(rotation_state.get("warning_days") or PRESET_BUNDLE_ROTATION_WARNING_DAYS),
        age_days=int(rotation_state.get("age_days")) if isinstance(rotation_state.get("age_days"), int) else None,
        rotation_due=bool(rotation_state.get("rotation_due")),
        rotation_due_soon=bool(rotation_state.get("rotation_due_soon")),
        rotation_required=bool(rotation_state.get("rotation_required")),
    )


def _rotate_preset_bundle_signing_state(
    *,
    new_secret: str,
    overlap_seconds: int,
    retire_previous_immediately: bool,
) -> dict[str, Any]:
    normalized_secret = _normalize_preset_bundle_secret(new_secret, require_hardened=True)
    overlap_seconds = max(0, int(overlap_seconds))
    now = _as_utc(datetime.now(timezone.utc))

    with PRESET_BUNDLE_SIGNING_STATE_LOCK:
        current_state = _normalize_preset_bundle_signing_state(PRESET_BUNDLE_SIGNING_STATE)
        current_secret = str(current_state.get("current_secret") or "")
        previous_secret_existing = str(current_state.get("previous_secret") or "")

        if hmac.compare_digest(current_secret, normalized_secret):
            raise ValueError("preset_bundle_secret_reuse")

        if previous_secret_existing and hmac.compare_digest(previous_secret_existing, normalized_secret):
            raise ValueError("preset_bundle_secret_reuse")

        previous_secret = ""
        previous_not_after: datetime | None = None
        if not retire_previous_immediately and overlap_seconds > 0:
            previous_secret = current_secret
            previous_not_after = now + timedelta(seconds=overlap_seconds)

        next_state = {
            "current_secret": normalized_secret,
            "rotated_at": now,
            "previous_secret": previous_secret,
            "previous_not_after": previous_not_after,
        }

        with SessionLocal() as db:
            _save_preset_bundle_signing_state(db, next_state)
            db.commit()

        PRESET_BUNDLE_SIGNING_STATE.clear()
        PRESET_BUNDLE_SIGNING_STATE.update(_normalize_preset_bundle_signing_state(next_state))

    return {
        "new_secret": normalized_secret,
        "state": _preset_bundle_signing_state_snapshot(),
    }

PRESET_BUNDLE_SIGNING_STATE = _default_preset_bundle_signing_state()
def _hash_admin_secret(secret: str) -> str:
    return hmac.new(ADMIN_KEY_HASH_SECRET_BYTES, secret.encode("utf-8"), hashlib.sha256).hexdigest()


def _key_fingerprint(secret_hash: str) -> str:
    return str(secret_hash)[:20]


def _normalize_key_id(raw: str) -> str:
    candidate = str(raw or "").strip()
    if not ADMIN_KEY_ID_PATTERN.fullmatch(candidate):
        raise ValueError("invalid_key_id")
    return candidate


def _normalize_key_status(raw: str | None) -> str:
    candidate = str(raw or "").strip().lower()
    if candidate not in ADMIN_KEY_STATUSES:
        raise ValueError("invalid_key_status")
    return candidate


def _normalize_scopes(raw_scopes: list[str] | set[str] | tuple[str, ...] | None) -> list[str]:
    if not isinstance(raw_scopes, (list, set, tuple)):
        raise ValueError("invalid_scope_set")

    normalized: set[str] = set()
    for scope in raw_scopes:
        token = str(scope or "").strip().lower()
        if not token:
            continue
        if not ADMIN_SCOPE_PATTERN.fullmatch(token):
            raise ValueError("invalid_scope")
        normalized.add(token)

    if not normalized:
        raise ValueError("empty_scopes")

    return sorted(normalized)


def _normalize_description(raw: str | None) -> str | None:
    if raw is None:
        return None
    candidate = str(raw).strip()
    if not candidate:
        return None
    return candidate[:160]


def _normalize_optional_datetime(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return _as_utc(value)


def _validate_key_window(not_before: datetime | None, not_after: datetime | None) -> None:
    if not_before is None or not_after is None:
        return
    if _as_utc(not_after) <= _as_utc(not_before):
        raise ValueError("invalid_key_window")


def _copy_admin_key_record(key_data: dict[str, Any]) -> dict[str, Any]:
    scopes_raw = key_data.get("scopes", [])
    scopes = [
        str(scope_name).strip().lower()
        for scope_name in scopes_raw
        if str(scope_name).strip()
    ]

    created_at_raw = key_data.get("created_at")
    not_before_raw = key_data.get("not_before")
    not_after_raw = key_data.get("not_after")

    return {
        "id": str(key_data.get("id") or ""),
        "status": str(key_data.get("status") or "active").strip().lower(),
        "scopes": sorted(set(scopes)) or sorted(DEFAULT_ADMIN_SCOPES),
        "description": _normalize_description(key_data.get("description")),
        "created_at": _normalize_optional_datetime(created_at_raw) if isinstance(created_at_raw, datetime) else None,
        "not_before": _normalize_optional_datetime(not_before_raw) if isinstance(not_before_raw, datetime) else None,
        "not_after": _normalize_optional_datetime(not_after_raw) if isinstance(not_after_raw, datetime) else None,
        "rotated_from_key_id": (
            str(key_data.get("rotated_from_key_id")).strip()
            if key_data.get("rotated_from_key_id")
            else None
        ),
    }


def _to_naive_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return _as_utc(value).replace(tzinfo=None)


def _scopes_to_json(scopes: list[str]) -> str:
    return json.dumps(sorted(set(scopes)), separators=(",", ":"))


def _scopes_from_json(raw: str | None) -> list[str]:
    if raw is None:
        return sorted(DEFAULT_ADMIN_SCOPES)

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return sorted(DEFAULT_ADMIN_SCOPES)

    if not isinstance(parsed, list):
        return sorted(DEFAULT_ADMIN_SCOPES)

    try:
        return _normalize_scopes([str(item) for item in parsed])
    except ValueError:
        return sorted(DEFAULT_ADMIN_SCOPES)


def _admin_key_from_row(row: AdminAPIKey) -> dict[str, Any]:
    return {
        "id": str(row.key_id),
        "status": str(row.status or "active").lower(),
        "scopes": _scopes_from_json(row.scopes_json),
        "description": _normalize_description(row.description),
        "created_at": _as_utc(row.created_at) if isinstance(row.created_at, datetime) else None,
        "not_before": _as_utc(row.not_before) if isinstance(row.not_before, datetime) else None,
        "not_after": _as_utc(row.not_after) if isinstance(row.not_after, datetime) else None,
        "rotated_from_key_id": (
            str(row.rotated_from_key_id).strip() if row.rotated_from_key_id else None
        ),
    }


def _upsert_admin_key_row(
    db: Session,
    *,
    secret_hash: str,
    key_data: dict[str, Any],
    rotated_from_key_id: str | None = None,
    last_rotated_at: datetime | None = None,
) -> None:
    key_id = str(key_data.get("id") or "").strip()
    if not key_id:
        raise ValueError("invalid_key_id")

    row = db.query(AdminAPIKey).filter(AdminAPIKey.key_id == key_id).one_or_none()
    if row is None:
        row = AdminAPIKey(
            key_id=key_id,
            secret_hash=secret_hash,
            created_at=_to_naive_utc(key_data.get("created_at")) or _now_naive_utc(),
        )
        db.add(row)

    row.secret_hash = secret_hash
    row.status = str(key_data.get("status") or "active").lower()
    row.scopes_json = _scopes_to_json(
        _normalize_scopes(list(key_data.get("scopes") or sorted(DEFAULT_ADMIN_SCOPES)))
    )
    row.description = _normalize_description(key_data.get("description"))
    row.not_before = _to_naive_utc(key_data.get("not_before"))
    row.not_after = _to_naive_utc(key_data.get("not_after"))

    if rotated_from_key_id is not None:
        row.rotated_from_key_id = rotated_from_key_id
    if last_rotated_at is not None:
        row.last_rotated_at = _to_naive_utc(last_rotated_at)

    row.updated_at = _now_naive_utc()


def _load_admin_keys_from_db(db: Session) -> dict[str, dict[str, Any]]:
    loaded: dict[str, dict[str, Any]] = {}
    rows = db.query(AdminAPIKey).all()
    for row in rows:
        loaded[str(row.secret_hash)] = _admin_key_from_row(row)
    return loaded


def _refresh_admin_keys_cache_from_db(db: Session | None = None) -> None:
    owns_session = db is None
    session = db or SessionLocal()
    try:
        loaded = _load_admin_keys_from_db(session)
    finally:
        if owns_session:
            session.close()

    global ADMIN_KEYS
    with ADMIN_KEYS_LOCK:
        ADMIN_KEYS = loaded


def _admin_key_metadata(secret_hash: str, key_data: dict[str, Any], now: datetime) -> AdminKeyMetadata:
    not_before_utc = key_data.get("not_before") if isinstance(key_data.get("not_before"), datetime) else None
    not_after_utc = key_data.get("not_after") if isinstance(key_data.get("not_after"), datetime) else None
    created_at_utc = key_data.get("created_at") if isinstance(key_data.get("created_at"), datetime) else None

    expires_in_seconds: int | None = None
    rotation_due = False
    if not_after_utc is not None:
        expires_in_seconds = int((_as_utc(not_after_utc) - now).total_seconds())
        rotation_due = expires_in_seconds <= (ADMIN_ROTATION_WARNING_DAYS * 86400)

    return AdminKeyMetadata(
        key_id=str(key_data.get("id") or "unknown"),
        status=str(key_data.get("status") or "active"),
        scopes=[
            str(scope_name)
            for scope_name in key_data.get("scopes", [])
            if str(scope_name).strip()
        ],
        description=(
            str(key_data.get("description"))
            if key_data.get("description") is not None
            else None
        ),
        key_fingerprint=_key_fingerprint(secret_hash),
        created_at=_as_utc(created_at_utc) if created_at_utc is not None else None,
        not_before=_as_utc(not_before_utc) if not_before_utc is not None else None,
        not_after=_as_utc(not_after_utc) if not_after_utc is not None else None,
        expires_in_seconds=expires_in_seconds,
        rotation_due=rotation_due,
    )



def _normalize_policy_type(raw: str | None) -> str:
    token = str(raw or "").strip().lower()
    if token not in SECURITY_POLICY_TYPES:
        raise ValueError("invalid_policy_type")
    return token


def _normalize_policy_action(raw: str | None) -> str:
    token = str(raw or "").strip().lower()
    if token not in SECURITY_POLICY_ACTIONS:
        raise ValueError("invalid_policy_action")
    return token


def _normalize_policy_status(raw: str | None) -> str:
    token = str(raw or "").strip().lower()
    if token not in SECURITY_POLICY_STATUSES:
        raise ValueError("invalid_policy_status")
    return token


def _normalize_policy_value(policy_type: str, raw: str | None) -> str:
    candidate = str(raw or "").strip()
    if not candidate:
        raise ValueError("invalid_policy_value")

    if policy_type == "ip_cidr":
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError as exc:
            raise ValueError("invalid_ip_cidr") from exc
        return str(network)

    if policy_type == "ua_pattern":
        if len(candidate) > 200:
            raise ValueError("ua_pattern_too_long")
        try:
            re.compile(candidate, flags=re.IGNORECASE)
        except re.error as exc:
            raise ValueError("invalid_ua_pattern") from exc
        return candidate

    if policy_type == "rate_limit_ip":
        try:
            parts = candidate.split("/")
            limit = int(parts[0])
            window_seconds = int(parts[1]) if len(parts) > 1 else 60
            if limit <= 0 or window_seconds <= 0:
                raise ValueError("invalid_rate_limit_values")
            return f"{limit}/{window_seconds}"
        except (ValueError, IndexError) as exc:
            raise ValueError("invalid_rate_limit_format") from exc

    raise ValueError("invalid_policy_type")


def _security_policy_entry_from_row(row: SecurityPolicy) -> SecurityPolicyEntry:
    created_at = _as_utc(row.created_at) if isinstance(row.created_at, datetime) else datetime.now(timezone.utc)
    updated_at = _as_utc(row.updated_at) if isinstance(row.updated_at, datetime) else created_at
    expires_at = _as_utc(row.expires_at) if isinstance(row.expires_at, datetime) else None
    last_hit_at = _as_utc(row.last_hit_at) if isinstance(row.last_hit_at, datetime) else None

    return SecurityPolicyEntry(
        id=int(row.id),
        policy_type=str(row.policy_type or "unknown"),
        value=str(row.value or ""),
        action=str(row.action or "block"),
        status=str(row.status or "active"),
        description=_normalize_description(row.description),
        created_by_key_id=(str(row.created_by_key_id) if row.created_by_key_id else None),
        created_at=created_at,
        updated_at=updated_at,
        expires_at=expires_at,
        match_hits=int(row.match_hits or 0),
        last_hit_at=last_hit_at,
    )


def _invalidate_security_policy_cache() -> None:
    with SECURITY_POLICY_CACHE_LOCK:
        SECURITY_POLICY_CACHE["loaded_at"] = None
        SECURITY_POLICY_CACHE["policies"] = []


def _load_active_security_policies(*, force: bool = False) -> list[dict[str, Any]]:
    now_utc = datetime.now(timezone.utc)
    with SECURITY_POLICY_CACHE_LOCK:
        loaded_at = SECURITY_POLICY_CACHE.get("loaded_at")
        cached = SECURITY_POLICY_CACHE.get("policies")
        if (
            not force
            and isinstance(loaded_at, datetime)
            and isinstance(cached, list)
            and (now_utc - loaded_at).total_seconds() <= SECURITY_POLICY_CACHE_TTL_SECONDS
        ):
            return [dict(item) for item in cached if isinstance(item, dict)]

    now_naive = now_utc.replace(tzinfo=None)
    rows: list[SecurityPolicy] = []
    try:
        with SessionLocal() as db:
            rows = (
                db.query(SecurityPolicy)
                .filter(
                    SecurityPolicy.status == "active",
                    or_(SecurityPolicy.expires_at.is_(None), SecurityPolicy.expires_at > now_naive),
                )
                .order_by(SecurityPolicy.id.asc())
                .all()
            )
    except Exception:
        security_logger.error("security_policy_cache_refresh_failed")
        return []

    serialized: list[dict[str, Any]] = []
    for row in rows:
        entry = _security_policy_entry_from_row(row)
        serialized.append(entry.model_dump())

    with SECURITY_POLICY_CACHE_LOCK:
        SECURITY_POLICY_CACHE["loaded_at"] = now_utc
        SECURITY_POLICY_CACHE["policies"] = [dict(item) for item in serialized]

    return serialized


def _active_security_policy_count() -> int:
    try:
        return len(_load_active_security_policies())
    except Exception:
        return 0


def _evaluate_custom_rule(condition: dict[str, Any], context: dict[str, str]) -> bool:
    if not isinstance(condition, dict):
        return False

    if "and" in condition:
        clauses = condition["and"]
        if not isinstance(clauses, list):
            return False
        return all(_evaluate_custom_rule(c, context) for c in clauses)

    if "or" in condition:
        clauses = condition["or"]
        if not isinstance(clauses, list):
            return False
        return any(_evaluate_custom_rule(c, context) for c in clauses)

    if "not" in condition:
        return not _evaluate_custom_rule(condition["not"], context)

    field = str(condition.get("field") or "").strip().lower()
    op = str(condition.get("op") or "").strip().lower()
    raw_value = condition.get("value", "")
    raw_values = condition.get("values", [])
    if not isinstance(raw_values, list):
        raw_values = []

    actual = str(context.get(field, "")).strip().lower()
    compare = str(raw_value).strip().lower()
    compare_set = {str(v).strip().lower() for v in raw_values if v}

    if op == "eq":
        return actual == compare
    if op == "neq":
        return actual != compare
    if op == "in":
        return actual in compare_set
    if op == "not_in":
        return actual not in compare_set
    if op == "contains":
        return compare in actual
    if op == "not_contains":
        return compare not in actual
    if op == "starts_with":
        return actual.startswith(compare)
    if op == "ends_with":
        return actual.endswith(compare)
    if op == "regex":
        try:
            return bool(re.search(str(raw_value), context.get(field, ""), flags=re.IGNORECASE))
        except re.error:
            return False

    return False


def _resolve_country_from_headers(request_headers: dict[str, str] | None) -> str:
    if not request_headers:
        return ""
    for header_name in GEO_COUNTRY_HEADERS:
        raw = request_headers.get(header_name, "")
        candidate = str(raw).strip().upper()
        if len(candidate) == 2 and candidate.isalpha() and candidate != "XX":
            return candidate
    return ""


def _policy_matches_context(
    policy: dict[str, Any],
    *,
    store: RedisStateStore | None = None,
    ip: str = "unknown",
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    user_agent: str,
    country_code: str = "",
    request_path: str = "",
    request_method: str = "",
) -> bool:
    policy_type = str(policy.get("policy_type") or "")
    value = str(policy.get("value") or "")
    if not policy_type or not value:
        return False

    if policy_type == "rate_limit_ip":
        if store is None or not ip or ip == "unknown":
            return False
        try:
            parts = value.split("/")
            limit = int(parts[0])
            window_seconds = int(parts[1]) if len(parts) > 1 else 60
            result = store.enforce_rate_limit(
                scope=f"custom_policy_{policy.get('id', 0)}",
                identifier=ip,
                limit=limit,
                window_seconds=window_seconds,
            )
            return not result["allowed"]
        except (ValueError, IndexError, StateStoreError):
            return False

    if policy_type == "ip_cidr":
        if ip_obj is None:
            return False
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        return ip_obj in network

    if policy_type == "ua_pattern":
        try:
            pattern = re.compile(value, flags=re.IGNORECASE)
        except re.error:
            return False
        return bool(pattern.search(user_agent))

    if policy_type == "geo_country":
        if not country_code:
            return False
        allowed_codes = {c.strip().upper() for c in value.split(",") if c.strip()}
        return country_code.upper() in allowed_codes

    if policy_type == "custom_rule":
        try:
            condition = json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return False
        if not isinstance(condition, dict):
            return False
        context = {
            "ip": ip,
            "user_agent": user_agent,
            "country": country_code,
            "path": request_path,
            "method": request_method,
        }
        return _evaluate_custom_rule(condition, context)

    return False


def _match_security_policy(*, store: RedisStateStore | None = None, ip: str, user_agent: str, now: datetime | None = None, request_headers: dict[str, str] | None = None, request_path: str = "", request_method: str = "") -> dict[str, Any]:
    _ = now
    policies = _load_active_security_policies()
    matches: dict[str, Any] = {"allow": None, "block": None, "simulate": []}
    if not policies:
        return matches

    ip_obj = None
    if ip and ip != "unknown":
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            ip_obj = None

    ua = str(user_agent or "")
    country_code = _resolve_country_from_headers(request_headers)

    for policy in policies:
        if not _policy_matches_context(policy, store=store, ip=ip, ip_obj=ip_obj, user_agent=ua, country_code=country_code, request_path=request_path, request_method=request_method):
            continue

        action = str(policy.get("action") or "block").strip().lower()
        normalized = dict(policy)

        if action == "allow" and matches["allow"] is None:
            matches["allow"] = normalized
        elif action == "block" and matches["block"] is None:
            matches["block"] = normalized
        elif action == "simulate":
            matches["simulate"].append(normalized)

    return matches


def _record_security_policy_hit(policy_id: int) -> None:
    now_naive = _now_naive_utc()
    try:
        with SessionLocal() as db:
            row = db.query(SecurityPolicy).filter(SecurityPolicy.id == int(policy_id)).one_or_none()
            if row is None:
                return
            row.match_hits = int(row.match_hits or 0) + 1
            row.last_hit_at = now_naive
            row.updated_at = now_naive
            db.commit()
    except Exception:
        security_logger.error("security_policy_hit_update_failed policy_id=%s", policy_id)
def _resolve_path_mapping(path: str, exact: dict[str, Any], prefix: dict[str, Any]) -> Any:
    if path in exact:
        return exact[path]

    for candidate_prefix in sorted(prefix.keys(), key=len, reverse=True):
        if path.startswith(candidate_prefix):
            return prefix[candidate_prefix]

    return None


def _resolve_rate_limit_policy(path: str) -> dict[str, Any] | None:
    return _resolve_path_mapping(path, IP_RATE_LIMIT_POLICIES, IP_RATE_LIMIT_PREFIX_POLICIES)


def _resolve_required_scope(path: str) -> str | None:
    return _resolve_path_mapping(path, PROTECTED_SCOPE_BY_PATH, PROTECTED_SCOPE_BY_PREFIX)


def _find_admin_key_by_id_unlocked(key_id: str) -> tuple[str, dict[str, Any]] | None:
    for key_secret, key_data in ADMIN_KEYS.items():
        if str(key_data.get("id") or "") == key_id:
            return key_secret, key_data
    return None


def _actor_admin_key_id(request: Request) -> str:
    actor_secret = _extract_api_key(request)
    if not actor_secret:
        return "unknown"

    actor_hash = _hash_admin_secret(actor_secret)
    with ADMIN_KEYS_LOCK:
        actor_data = ADMIN_KEYS.get(actor_hash)
        if not actor_data:
            return "unknown"
        return str(actor_data.get("id") or "unknown")


def _generate_admin_key_secret() -> str:
    return f"oculus_{secrets.token_urlsafe(32)}"


def _snapshot_admin_inventory(now: datetime) -> list[AdminKeyMetadata]:
    with ADMIN_KEYS_LOCK:
        snapshot = [
            (key_secret, _copy_admin_key_record(key_data))
            for key_secret, key_data in ADMIN_KEYS.items()
        ]

    keys = [_admin_key_metadata(secret, key_data, now) for secret, key_data in snapshot]
    keys.sort(key=lambda entry: entry.key_id)
    return keys


def _parse_admin_keys(raw: str) -> dict[str, dict[str, Any]]:
    parsed: dict[str, dict[str, Any]] = {}

    for index, entry in enumerate((raw or "").split(";"), start=1):
        token = entry.strip()
        if not token:
            continue

        parts = [part.strip() for part in token.split("|") if part.strip()]
        if not parts:
            continue

        key_secret = parts[0]
        if not key_secret:
            continue

        secret_hash = _hash_admin_secret(key_secret)

        key_data: dict[str, Any] = {
            "id": f"key_{index}",
            "status": "active",
            "scopes": sorted(DEFAULT_ADMIN_SCOPES),
            "description": None,
            "created_at": None,
            "not_before": None,
            "not_after": None,
            "rotated_from_key_id": None,
        }

        cursor = 1
        if len(parts) > 1 and "=" not in parts[1]:
            declared_scopes = {
                scope.strip().lower()
                for scope in parts[1].split(",")
                if scope.strip()
            }
            if declared_scopes:
                key_data["scopes"] = sorted(declared_scopes)
            cursor = 2

        for option in parts[cursor:]:
            if "=" not in option:
                continue

            option_key, option_value = option.split("=", 1)
            option_key = option_key.strip().lower()
            option_value = option_value.strip()
            if not option_value:
                continue

            if option_key in {"id", "key_id"}:
                key_data["id"] = option_value[:64]
            elif option_key == "status":
                normalized_status = option_value.lower()
                if normalized_status in ADMIN_KEY_STATUSES:
                    key_data["status"] = normalized_status
            elif option_key in {"scope", "scopes"}:
                option_scopes = {
                    scope.strip().lower()
                    for scope in option_value.split(",")
                    if scope.strip()
                }
                if option_scopes:
                    key_data["scopes"] = sorted(option_scopes)
            elif option_key in {"description", "desc"}:
                key_data["description"] = option_value[:160]
            elif option_key in {"created", "created_at"}:
                key_data["created_at"] = _parse_optional_datetime(option_value)
            elif option_key in {"not_before", "nbf", "starts_at"}:
                key_data["not_before"] = _parse_optional_datetime(option_value)
            elif option_key in {"not_after", "expires_at", "exp"}:
                key_data["not_after"] = _parse_optional_datetime(option_value)

        if not key_data["scopes"]:
            key_data["scopes"] = sorted(DEFAULT_ADMIN_SCOPES)

        parsed[secret_hash] = key_data

    if not parsed:
        parsed = {
            _hash_admin_secret("oculus-dashboard-read-key"): {
                "id": "dashboard_read",
                "status": "active",
                "scopes": ["read_stats"],
                "description": "Fallback dashboard read key",
                "created_at": _parse_optional_datetime("2026-02-01T00:00:00Z"),
                "not_before": None,
                "not_after": _parse_optional_datetime("2030-02-01T00:00:00Z"),
                "rotated_from_key_id": None,
            },
            _hash_admin_secret("oculus-ops-manage-key"): {
                "id": "ops_manage",
                "status": "active",
                "scopes": ["read_stats", "manage_policy"],
                "description": "Fallback operations key",
                "created_at": _parse_optional_datetime("2026-02-01T00:00:00Z"),
                "not_before": None,
                "not_after": _parse_optional_datetime("2030-02-01T00:00:00Z"),
                "rotated_from_key_id": None,
            },
        }

    return parsed


ADMIN_KEYS = _parse_admin_keys(ADMIN_API_KEYS_RAW)
ADMIN_KEYS_LOCK = RLock()


def _seed_admin_keys_from_env_to_db(db: Session) -> None:
    env_keys = _parse_admin_keys(ADMIN_API_KEYS_RAW)
    for secret_hash, key_data in env_keys.items():
        key_id = str(key_data.get("id") or "").strip()
        if not key_id:
            continue

        existing_by_id = db.query(AdminAPIKey).filter(AdminAPIKey.key_id == key_id).one_or_none()
        if existing_by_id is not None:
            continue

        existing_by_hash = (
            db.query(AdminAPIKey).filter(AdminAPIKey.secret_hash == secret_hash).one_or_none()
        )
        if existing_by_hash is not None:
            continue

        _upsert_admin_key_row(db, secret_hash=secret_hash, key_data=key_data)


def _bootstrap_admin_keys_store() -> None:
    with SessionLocal() as db:
        _seed_admin_keys_from_env_to_db(db)
        db.commit()
        _refresh_admin_keys_cache_from_db(db)


def _is_secret_hardened(secret: str) -> bool:
    candidate = str(secret or "").strip()
    if len(candidate) < 32:
        return False

    lowered = candidate.lower()
    return all(marker not in lowered for marker in INSECURE_SECRET_MARKERS)


def _default_admin_keys_present() -> bool:
    with ADMIN_KEYS_LOCK:
        snapshot = [
            _copy_admin_key_record(key_data)
            for key_data in ADMIN_KEYS.values()
        ]

    for key_data in snapshot:
        key_id = str(key_data.get("id") or "").strip().lower()
        if key_id in DEFAULT_ADMIN_KEY_IDS:
            return True
    return False


def _build_security_posture() -> SecurityPostureResponse:
    now = datetime.now(timezone.utc)
    challenge_secret_hardened = _is_secret_hardened(CHALLENGE_SIGNING_SECRET)
    admin_hash_secret_hardened = _is_secret_hardened(ADMIN_KEY_HASH_SECRET)
    preset_state = _preset_bundle_signing_state_snapshot()
    preset_bundle_secret_hardened = _is_secret_hardened(str(preset_state.get("current_secret") or ""))
    default_admin_keys_present = _default_admin_keys_present()
    active_security_policies = _active_security_policy_count()
    preset_rotation_state = _preset_bundle_rotation_state(now, preset_state)
    preset_previous_not_after = _preset_bundle_previous_secret_not_after(preset_state)
    preset_rotation_required = bool(preset_rotation_state.get("rotation_required"))
    preset_rotation_due = bool(preset_rotation_state.get("rotation_due"))
    preset_rotation_due_soon = bool(preset_rotation_state.get("rotation_due_soon"))
    preset_previous_secret_active = bool(str(preset_state.get("previous_secret") or ""))
    log_retention_enabled = LOG_RETENTION_DAYS > 0
    log_last_purge_at, log_last_purge_count = _read_log_retention_state()

    warnings: list[str] = []
    if not challenge_secret_hardened:
        warnings.append("challenge_signing_secret_weak")
    if not admin_hash_secret_hardened:
        warnings.append("admin_hash_secret_weak")
    if default_admin_keys_present:
        warnings.append("default_admin_key_ids_present")
    if not preset_bundle_secret_hardened:
        warnings.append("preset_bundle_signing_secret_weak")

    rotation_reason = str(preset_rotation_state.get("reason") or "")
    if rotation_reason == "rotation_timestamp_missing":
        warnings.append("preset_bundle_signing_rotation_timestamp_missing")
    elif rotation_reason == "rotation_timestamp_invalid":
        warnings.append("preset_bundle_signing_rotation_timestamp_invalid")

    if preset_rotation_due:
        warnings.append("preset_bundle_signing_rotation_due")
    elif preset_rotation_due_soon:
        warnings.append("preset_bundle_signing_rotation_due_soon")

    if preset_previous_secret_active:
        if preset_previous_not_after is None:
            warnings.append("preset_bundle_previous_secret_no_expiry")
        else:
            previous_not_after_utc = _as_utc(preset_previous_not_after)
            if now > previous_not_after_utc + timedelta(seconds=PRESET_BUNDLE_SKEW_SECONDS):
                warnings.append("preset_bundle_previous_secret_expired")
            else:
                overlap_seconds = int((previous_not_after_utc - now).total_seconds())
                if overlap_seconds > max(86400, PRESET_BUNDLE_ROTATION_WARNING_DAYS * 86400):
                    warnings.append("preset_bundle_previous_secret_overlap_too_long")

    if MAX_REQUEST_BODY_BYTES > (512 * 1024):
        warnings.append("request_body_limit_too_large")
    if not TRUST_PROXY_HEADERS:
        warnings.append("proxy_header_trust_disabled")
    if not TELEMETRY_NONCE_REQUIRED:
        warnings.append("telemetry_nonce_not_required")
    if TELEMETRY_NONCE_TTL_SECONDS > 300:
        warnings.append("telemetry_nonce_ttl_too_long")

    if not log_retention_enabled:
        warnings.append("log_retention_disabled")
    elif LOG_RETENTION_DAYS > 180:
        warnings.append("log_retention_too_long")
    if LOG_PURGE_INTERVAL_MINUTES > 1440:
        warnings.append("log_purge_interval_too_long")

    return SecurityPostureResponse(
        generated_at=now,
        strict_mode=SECURITY_STRICT_MODE,
        challenge_secret_hardened=challenge_secret_hardened,
        admin_hash_secret_hardened=admin_hash_secret_hardened,
        preset_bundle_secret_hardened=preset_bundle_secret_hardened,
        preset_bundle_rotation_required=preset_rotation_required,
        preset_bundle_rotation_due=preset_rotation_due,
        preset_bundle_rotation_due_soon=preset_rotation_due_soon,
        preset_bundle_previous_secret_active=preset_previous_secret_active,
        default_admin_keys_present=default_admin_keys_present,
        trust_proxy_headers=TRUST_PROXY_HEADERS,
        request_body_limit_bytes=MAX_REQUEST_BODY_BYTES,
        admin_auth_lockout_enabled=True,
        admin_auth_max_failures=ADMIN_AUTH_MAX_FAILURES,
        admin_auth_window_seconds=ADMIN_AUTH_FAILURE_WINDOW_SECONDS,
        admin_auth_lock_seconds=ADMIN_AUTH_LOCK_SECONDS,
        cors_origins=list(CORS_ALLOW_ORIGINS),
        security_headers_enabled=bool(SECURITY_HEADERS),
        policy_enforcement_enabled=True,
        active_security_policies=active_security_policies,
        security_policy_cache_ttl_seconds=SECURITY_POLICY_CACHE_TTL_SECONDS,
        log_retention_days=LOG_RETENTION_DAYS,
        log_purge_interval_minutes=LOG_PURGE_INTERVAL_MINUTES,
        log_retention_enabled=log_retention_enabled,
        log_last_purge_at=log_last_purge_at,
        log_last_purge_count=log_last_purge_count,
        warnings=warnings,
    )


def _validate_security_configuration() -> None:
    posture = _build_security_posture()
    if posture.strict_mode and posture.warnings:
        raise RuntimeError(f"strict_security_bootstrap_failed:{','.join(posture.warnings)}")

    if posture.warnings:
        security_logger.warning(
            "security_posture_warnings %s",
            json.dumps(
                {
                    "strict_mode": posture.strict_mode,
                    "warnings": posture.warnings,
                },
                separators=(",", ":"),
            ),
        )


app = FastAPI(title="Oculus Core", version="2.9.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOW_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup() -> None:
    global STATE_STORE
    ensure_schema()
    _bootstrap_admin_keys_store()
    _bootstrap_preset_bundle_signing_state()
    _start_retention_worker()
    _invalidate_security_policy_cache()
    _validate_security_configuration()
    _load_active_security_policies(force=True)
    STATE_STORE = RedisStateStore(redis_url=REDIS_URL, namespace=REDIS_NAMESPACE)
    try:
        STATE_STORE.ping()
    except Exception:
        pass


def _state_store() -> RedisStateStore:
    if STATE_STORE is None:
        raise HTTPException(status_code=503, detail="state_store_unavailable")
    return STATE_STORE


def _now_naive_utc() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _normalize_ip(candidate: str | None) -> str | None:
    token = str(candidate or "").strip()
    if not token:
        return None

    if token.startswith("[") and "]" in token:
        token = token[1 : token.index("]")]

    if token.count(":") == 1:
        host_part, port_part = token.rsplit(":", 1)
        if host_part.replace(".", "").isdigit() and port_part.isdigit():
            token = host_part

    try:
        parsed = ipaddress.ip_address(token)
    except ValueError:
        return None

    return str(parsed)


def _extract_ip(request: Request) -> str:
    if TRUST_PROXY_HEADERS:
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            candidate = forwarded_for.split(",")[0].strip()
            normalized = _normalize_ip(candidate)
            if normalized:
                return normalized

    if request.client and request.client.host:
        normalized = _normalize_ip(request.client.host)
        if normalized:
            return normalized

    return "unknown"


def _apply_security_headers(response: Response, *, request: Request, is_api: bool) -> Response:
    for header_name, header_value in SECURITY_HEADERS.items():
        if header_value:
            response.headers.setdefault(header_name, header_value)

    if is_api:
        response.headers.setdefault("Content-Security-Policy", API_CONTENT_SECURITY_POLICY)

    if request.url.scheme.lower() == "https":
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains; preload",
        )

    return response


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _context_digest(value: str) -> str:
    if not value:
        return ""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    padded = text + ("=" * (-len(text) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _isoformat_z(value: datetime) -> str:
    return _as_utc(value).isoformat().replace("+00:00", "Z")


def _sanitize_preset_filter_map(raw: Any) -> dict[str, str]:
    source = raw if isinstance(raw, dict) else {}
    query = str(source.get("query") or "")[:120]

    policy_type = str(source.get("policyType") or "all").strip().lower()
    if policy_type not in SECURITY_POLICY_TYPES:
        policy_type = "all"

    action = str(source.get("action") or "all").strip().lower()
    if action not in SECURITY_POLICY_ACTIONS:
        action = "all"

    status = str(source.get("status") or "all").strip().lower()
    if status not in SECURITY_POLICY_STATUSES:
        status = "all"

    return {
        "query": query,
        "policyType": policy_type,
        "action": action,
        "status": status,
    }


def _sanitize_preset_metadata(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}

    normalized: dict[str, Any] = {}
    for key_raw, value in raw.items():
        key = str(key_raw or "").strip()
        if not key:
            continue
        if len(key) > 64:
            key = key[:64]

        if isinstance(value, (str, int, float, bool)) or value is None:
            if isinstance(value, str):
                normalized[key] = value[:300]
            else:
                normalized[key] = value

        if len(normalized) >= 32:
            break

    return normalized


def _sanitize_preset_bundle_entries(raw_presets: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_presets, list):
        raise ValueError("invalid_preset_bundle")

    if not raw_presets:
        raise ValueError("empty_preset_bundle")

    if len(raw_presets) > PRESET_BUNDLE_MAX_PRESETS:
        raise ValueError("too_many_presets")

    normalized: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    for entry in raw_presets:
        if not isinstance(entry, dict):
            raise ValueError("invalid_preset_bundle")

        name = str(entry.get("name") or "").strip()
        if not name:
            raise ValueError("invalid_preset_name")
        if len(name) > 64:
            name = name[:64]

        key = name.lower()
        if key in seen_names:
            continue
        seen_names.add(key)

        updated_at_raw = entry.get("updated_at")
        updated_at = _now_naive_utc()
        if updated_at_raw:
            parsed = _parse_optional_datetime(str(updated_at_raw))
            if parsed is not None:
                updated_at = parsed.replace(tzinfo=None)

        normalized.append(
            {
                "name": name,
                "filters": _sanitize_preset_filter_map(entry.get("filters")),
                "updated_at": _isoformat_z(updated_at),
            }
        )

        if len(normalized) >= PRESET_BUNDLE_MAX_PRESETS:
            break

    if not normalized:
        raise ValueError("empty_preset_bundle")

    return normalized


def _canonical_preset_bundle_payload(
    *,
    version: int,
    issued_at: datetime,
    presets: list[dict[str, Any]],
    metadata: dict[str, Any],
) -> bytes:
    payload = {
        "version": int(version),
        "issued_at": _isoformat_z(issued_at),
        "presets": presets,
        "metadata": metadata,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sign_preset_bundle_payload(payload_raw: bytes, *, secret_bytes: bytes | None = None) -> str:
    if secret_bytes is None:
        snapshot = _preset_bundle_signing_state_snapshot()
        signing_secret = snapshot.get("current_secret_bytes")
        if not isinstance(signing_secret, bytes) or not signing_secret:
            raise ValueError("invalid_preset_bundle_secret")
    else:
        signing_secret = secret_bytes

    signature = hmac.new(signing_secret, payload_raw, hashlib.sha256).digest()
    return _b64url_encode(signature)

def _build_signed_preset_bundle(*, presets_raw: Any, metadata_raw: Any, now: datetime) -> dict[str, Any]:
    presets = _sanitize_preset_bundle_entries(presets_raw)
    metadata = _sanitize_preset_metadata(metadata_raw)
    issued_at = _as_utc(now)
    payload_raw = _canonical_preset_bundle_payload(
        version=PRESET_BUNDLE_SIGNATURE_VERSION,
        issued_at=issued_at,
        presets=presets,
        metadata=metadata,
    )
    bundle_hash = hashlib.sha256(payload_raw).hexdigest()
    signature = _sign_preset_bundle_payload(payload_raw)

    return {
        "version": PRESET_BUNDLE_SIGNATURE_VERSION,
        "issued_at": issued_at,
        "bundle_hash": bundle_hash,
        "signature": signature,
        "presets": presets,
        "metadata": metadata,
    }


def _verify_signed_preset_bundle(
    *,
    version: int,
    issued_at: datetime,
    bundle_hash: str,
    signature: str,
    presets_raw: Any,
    metadata_raw: Any,
    now: datetime,
) -> tuple[bool, str, dict[str, Any] | None]:
    if int(version) != PRESET_BUNDLE_SIGNATURE_VERSION:
        return False, "invalid_preset_bundle_version", None

    issued_at_utc = _as_utc(issued_at)
    now_utc = _as_utc(now)
    if int(issued_at_utc.timestamp()) > int(now_utc.timestamp()) + PRESET_BUNDLE_SKEW_SECONDS:
        return False, "preset_bundle_not_yet_valid", None

    age_seconds = int((now_utc - issued_at_utc).total_seconds())
    if age_seconds > PRESET_BUNDLE_MAX_AGE_SECONDS:
        return False, "preset_bundle_expired", None

    try:
        presets = _sanitize_preset_bundle_entries(presets_raw)
        metadata = _sanitize_preset_metadata(metadata_raw)
    except ValueError as exc:
        return False, str(exc), None

    payload_raw = _canonical_preset_bundle_payload(
        version=PRESET_BUNDLE_SIGNATURE_VERSION,
        issued_at=issued_at_utc,
        presets=presets,
        metadata=metadata,
    )

    expected_hash = hashlib.sha256(payload_raw).hexdigest()
    provided_hash = str(bundle_hash or "").strip().lower()
    if expected_hash != provided_hash:
        return False, "preset_bundle_hash_mismatch", None

    provided_signature = str(signature or "").strip()
    if not provided_signature:
        return False, "invalid_preset_bundle_signature", None

    matched_signature = ""
    for candidate_secret in _preset_bundle_verification_secret_candidates(now_utc):
        expected_signature = _sign_preset_bundle_payload(payload_raw, secret_bytes=candidate_secret)
        if hmac.compare_digest(expected_signature, provided_signature):
            matched_signature = expected_signature
            break

    if not matched_signature:
        return False, "invalid_preset_bundle_signature", None

    return (
        True,
        "preset_bundle_verified",
        {
            "version": PRESET_BUNDLE_SIGNATURE_VERSION,
            "issued_at": issued_at_utc,
            "bundle_hash": expected_hash,
            "signature": matched_signature,
            "presets": presets,
            "metadata": metadata,
        },
    )


def _issue_challenge_token(
    *,
    challenge_id: str,
    ip: str,
    fingerprint_hash: str,
    difficulty: int,
    now: datetime,
    expires_at: datetime,
) -> str:
    payload = {
        "v": CHALLENGE_TOKEN_VERSION,
        "cid": challenge_id,
        "iat": int(_as_utc(now).timestamp()),
        "exp": int(_as_utc(expires_at).timestamp()),
        "iph": _context_digest(ip),
        "fph": _context_digest(fingerprint_hash),
        "dif": int(max(1, difficulty)),
    }
    payload_raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = hmac.new(CHALLENGE_SIGNING_SECRET_BYTES, payload_raw, hashlib.sha256).digest()
    return f"{_b64url_encode(payload_raw)}.{_b64url_encode(signature)}"


def _decode_challenge_token(token: str, now: datetime) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 2:
        raise ValueError("invalid_challenge_token")

    try:
        payload_raw = _b64url_decode(parts[0])
        signature = _b64url_decode(parts[1])
    except (ValueError, binascii.Error):
        raise ValueError("invalid_challenge_token")

    expected_signature = hmac.new(CHALLENGE_SIGNING_SECRET_BYTES, payload_raw, hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected_signature):
        raise ValueError("invalid_challenge_token")

    try:
        payload = json.loads(payload_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("invalid_challenge_token")

    if not isinstance(payload, dict):
        raise ValueError("invalid_challenge_token")

    token_version = int(payload.get("v", -1))
    if token_version != CHALLENGE_TOKEN_VERSION:
        raise ValueError("invalid_challenge_token_version")

    cid = payload.get("cid")
    if not isinstance(cid, str) or not cid:
        raise ValueError("invalid_challenge_token")

    now_ts = int(_as_utc(now).timestamp())
    iat = int(payload.get("iat", 0))
    exp = int(payload.get("exp", 0))

    if iat > now_ts + CHALLENGE_TOKEN_SKEW_SECONDS:
        raise ValueError("challenge_token_not_yet_valid")
    if exp <= 0 or exp <= iat:
        raise ValueError("invalid_challenge_token")
    if now_ts > exp:
        raise ValueError("challenge_token_expired")

    return payload


def _issue_telemetry_nonce_token(
    *,
    nonce_id: str,
    ip: str,
    user_agent: str,
    now: datetime,
    expires_at: datetime,
) -> str:
    payload = {
        "v": TELEMETRY_NONCE_TOKEN_VERSION,
        "nid": nonce_id,
        "iat": int(_as_utc(now).timestamp()),
        "exp": int(_as_utc(expires_at).timestamp()),
        "iph": _context_digest(ip),
        "uah": _context_digest((user_agent or "")[:255]),
    }
    payload_raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = hmac.new(TELEMETRY_NONCE_SIGNING_SECRET_BYTES, payload_raw, hashlib.sha256).digest()
    return f"{_b64url_encode(payload_raw)}.{_b64url_encode(signature)}"


def _decode_telemetry_nonce_token(token: str, now: datetime) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 2:
        raise ValueError("invalid_telemetry_nonce_token")

    try:
        payload_raw = _b64url_decode(parts[0])
        signature = _b64url_decode(parts[1])
    except (ValueError, binascii.Error):
        raise ValueError("invalid_telemetry_nonce_token")

    expected_signature = hmac.new(TELEMETRY_NONCE_SIGNING_SECRET_BYTES, payload_raw, hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected_signature):
        raise ValueError("invalid_telemetry_nonce_token")

    try:
        payload = json.loads(payload_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("invalid_telemetry_nonce_token")

    if not isinstance(payload, dict):
        raise ValueError("invalid_telemetry_nonce_token")

    token_version = int(payload.get("v", -1))
    if token_version != TELEMETRY_NONCE_TOKEN_VERSION:
        raise ValueError("invalid_telemetry_nonce_token_version")

    nonce_id = payload.get("nid")
    if not isinstance(nonce_id, str) or not nonce_id:
        raise ValueError("invalid_telemetry_nonce_token")

    now_ts = int(_as_utc(now).timestamp())
    iat = int(payload.get("iat", 0))
    exp = int(payload.get("exp", 0))

    if iat > now_ts + TELEMETRY_NONCE_SKEW_SECONDS:
        raise ValueError("telemetry_nonce_token_not_yet_valid")
    if exp <= 0 or exp <= iat:
        raise ValueError("invalid_telemetry_nonce_token")
    if now_ts > exp:
        raise ValueError("telemetry_nonce_token_expired")

    return payload


def _validate_telemetry_nonce_token(
    *,
    token: str,
    expected_nonce_id: str,
    request_ip: str,
    request_user_agent: str,
    now: datetime,
) -> tuple[bool, str, dict[str, Any] | None]:
    try:
        payload = _decode_telemetry_nonce_token(token, now)
    except ValueError as exc:
        return False, str(exc), None

    if payload.get("nid") != expected_nonce_id:
        return False, "telemetry_nonce_token_mismatch", None

    expected_ip_hash = _context_digest(request_ip)
    token_ip_hash = str(payload.get("iph") or "")
    if token_ip_hash and token_ip_hash != expected_ip_hash:
        return False, "telemetry_nonce_token_ip_mismatch", None

    expected_ua_hash = _context_digest((request_user_agent or "")[:255])
    token_ua_hash = str(payload.get("uah") or "")
    if token_ua_hash and token_ua_hash != expected_ua_hash:
        return False, "telemetry_nonce_token_ua_mismatch", None

    return True, "telemetry_nonce_token_valid", payload


def _audit_security(
    store: RedisStateStore | None,
    *,
    event_type: str,
    outcome: str,
    ip: str,
    details: dict[str, Any] | None = None,
) -> None:
    details = details or {}
    event = {
        "event_type": event_type,
        "outcome": outcome,
        "ip": ip,
        "details": details,
    }
    security_logger.warning("security_event %s", json.dumps(event, separators=(",", ":")))

    if store is None:
        return

    try:
        store.audit_event(
            event_type=event_type,
            outcome=outcome,
            ip=ip,
            details=details,
        )
    except StateStoreError:
        security_logger.error("security_audit_store_failure event_type=%s ip=%s", event_type, ip)

    # Dispatch webhook notification for matching events
    try:
        _maybe_dispatch_webhook(event_type, {"outcome": outcome, "ip": ip, **details})
    except Exception:
        pass  # webhook dispatch must never break the main flow


def _extract_api_key(request: Request) -> str:
    x_api_key = (request.headers.get("x-api-key") or "").strip()
    if x_api_key:
        return x_api_key

    authorization = (request.headers.get("authorization") or "").strip()
    if not authorization:
        return ""

    parts = authorization.split(" ", 1)
    if len(parts) != 2:
        return ""

    prefix = parts[0].strip().lower()
    token = parts[1].strip()
    if prefix in {"apikey", "api-key"} and token:
        return token

    return ""


def _extract_bearer_token(request: Request) -> str:
    """Extract a JWT Bearer token from the Authorization header."""
    authorization = (request.headers.get("authorization") or "").strip()
    if not authorization:
        return ""
    parts = authorization.split(" ", 1)
    if len(parts) != 2:
        return ""
    if parts[0].strip().lower() != "bearer":
        return ""
    return parts[1].strip()


def _try_jwt_auth(request: Request, *, scope: str) -> dict[str, Any] | None:
    """Attempt to authenticate using a JWT Bearer token.

    Returns a dict with user info (username, role, scopes, auth_method) if
    the JWT is valid and the user has the required scope.  Returns None if
    no Bearer token is present or if the token is invalid/insufficient.
    """
    token = _extract_bearer_token(request)
    if not token:
        return None

    payload = _verify_jwt_token(token, "access")
    if not payload:
        return None

    username = str(payload.get("sub") or "")
    role = str(payload.get("role") or "viewer")
    user_scopes = ROLE_SCOPES.get(role, set())

    normalized_scope = scope.strip().lower()
    if normalized_scope not in user_scopes and "*" not in user_scopes:
        return None

    return {
        "id": f"jwt:{username}",
        "username": username,
        "role": role,
        "scopes": sorted(user_scopes),
        "auth_method": "jwt",
        "status": "active",
    }


def _require_admin_scope(
    request: Request,
    *,
    scope: str,
    store: RedisStateStore,
    ip: str,
) -> dict[str, Any]:
    # Try JWT auth first - dashboard login uses JWT Bearer tokens
    jwt_result = _try_jwt_auth(request, scope=scope)
    if jwt_result is not None:
        try:
            store.clear_admin_auth_failures(ip)
        except StateStoreError:
            pass
        return jwt_result

    lock_seconds = 0
    try:
        lock_seconds = store.get_admin_auth_lock_seconds(ip)
    except StateStoreError as exc:
        _audit_security(
            store,
            event_type="admin_auth_guard_unavailable",
            outcome="denied",
            ip=ip,
            details={"scope": scope, "path": request.url.path, "phase": "lock_check"},
        )
        raise HTTPException(status_code=503, detail="state_store_unavailable") from exc

    if lock_seconds > 0:
        _audit_security(
            store,
            event_type="admin_auth_locked",
            outcome="denied",
            ip=ip,
            details={"scope": scope, "path": request.url.path, "retry_after": lock_seconds},
        )
        raise HTTPException(
            status_code=429,
            detail="admin_auth_locked",
            headers={"Retry-After": str(lock_seconds)},
        )

    path = request.url.path

    # Check if there's a Bearer token that was present but failed JWT validation.
    # In that case, return 401 immediately rather than trying API key auth.
    bearer_token = _extract_bearer_token(request)
    if bearer_token:
        # A Bearer token was sent but JWT validation failed or scope was insufficient
        _audit_security(
            store,
            event_type="jwt_auth_failed",
            outcome="denied",
            ip=ip,
            details={"scope": scope, "path": path},
        )
        raise HTTPException(status_code=401, detail="invalid_or_expired_token")

    def fail(event_type: str, detail: str, status_code: int, extra: dict[str, Any] | None = None) -> None:
        details = {"scope": scope, "path": path}
        if extra:
            details.update(extra)

        try:
            guard = store.record_admin_auth_failure(
                ip=ip,
                max_failures=ADMIN_AUTH_MAX_FAILURES,
                failure_window_seconds=ADMIN_AUTH_FAILURE_WINDOW_SECONDS,
                lock_seconds=ADMIN_AUTH_LOCK_SECONDS,
            )
        except StateStoreError as exc:
            _audit_security(
                store,
                event_type="admin_auth_guard_unavailable",
                outcome="denied",
                ip=ip,
                details={"scope": scope, "path": path, "phase": "failure_record"},
            )
            raise HTTPException(status_code=503, detail="state_store_unavailable") from exc

        details["failures"] = int(guard.get("failures", 0))
        if guard.get("locked"):
            retry_after = int(guard.get("lock_remaining_seconds", ADMIN_AUTH_LOCK_SECONDS))
            details["retry_after"] = retry_after
            _audit_security(
                store,
                event_type="admin_auth_locked",
                outcome="denied",
                ip=ip,
                details=details,
            )
            raise HTTPException(
                status_code=429,
                detail="admin_auth_locked",
                headers={"Retry-After": str(retry_after)},
            )

        _audit_security(
            store,
            event_type=event_type,
            outcome="denied",
            ip=ip,
            details=details,
        )
        raise HTTPException(status_code=status_code, detail=detail)

    key = _extract_api_key(request)
    if not key:
        fail("admin_auth_missing", "missing_api_key", 401)

    key_hash = _hash_admin_secret(key)
    with ADMIN_KEYS_LOCK:
        raw_key_data = ADMIN_KEYS.get(key_hash)
        key_data = _copy_admin_key_record(raw_key_data) if raw_key_data else None

    if not key_data:
        fail("admin_auth_invalid", "invalid_api_key", 401)

    key_id = str(key_data.get("id") or "unknown")
    status = str(key_data.get("status") or "active").lower()
    if status != "active":
        fail(
            "admin_auth_inactive",
            "inactive_api_key",
            401,
            {"key_id": key_id, "status": status},
        )

    now_utc = datetime.now(timezone.utc)
    not_before = key_data.get("not_before")
    if isinstance(not_before, datetime) and _as_utc(not_before) > now_utc:
        fail("admin_auth_not_yet_valid", "key_not_yet_valid", 401, {"key_id": key_id})

    not_after = key_data.get("not_after")
    if isinstance(not_after, datetime) and _as_utc(not_after) <= now_utc:
        fail("admin_auth_expired", "key_expired", 401, {"key_id": key_id})

    scopes = {
        str(scope_name).strip().lower()
        for scope_name in key_data.get("scopes", [])
        if str(scope_name).strip()
    }
    if not scopes:
        scopes = set(DEFAULT_ADMIN_SCOPES)

    normalized_scope = scope.strip().lower()
    if normalized_scope not in scopes and "*" not in scopes:
        fail(
            "admin_auth_scope_denied",
            "insufficient_scope",
            403,
            {"scope": normalized_scope, "key_id": key_id},
        )

    try:
        store.clear_admin_auth_failures(ip)
    except StateStoreError:
        _audit_security(
            store,
            event_type="admin_auth_guard_unavailable",
            outcome="denied",
            ip=ip,
            details={"scope": scope, "path": path, "phase": "failure_clear"},
        )

    return key_data

def _validate_challenge_token(
    *,
    token: str,
    expected_challenge_id: str,
    request_ip: str,
    fingerprint_hash: str | None,
    now: datetime,
) -> tuple[bool, str, dict[str, Any] | None]:
    try:
        payload = _decode_challenge_token(token, now)
    except ValueError as exc:
        return False, str(exc), None

    if payload.get("cid") != expected_challenge_id:
        return False, "challenge_token_mismatch", None

    expected_ip_hash = _context_digest(request_ip)
    token_ip_hash = str(payload.get("iph") or "")
    if token_ip_hash and token_ip_hash != expected_ip_hash:
        return False, "challenge_token_ip_mismatch", None

    if fingerprint_hash is not None:
        token_fp_hash = str(payload.get("fph") or "")
        expected_fp_hash = _context_digest(fingerprint_hash)
        if token_fp_hash and token_fp_hash != expected_fp_hash:
            return False, "challenge_token_fingerprint_mismatch", None

    return True, "challenge_token_valid", payload


def _new_challenge(
    store: RedisStateStore,
    *,
    ip: str,
    fingerprint_hash: str,
    difficulty: int,
    now: datetime,
) -> ChallengeDescriptor:
    normalized_difficulty = max(1, int(difficulty))
    challenge_id = uuid.uuid4().hex
    expires_at = now + timedelta(seconds=CHALLENGE_TTL_SECONDS)

    store.create_challenge(
        challenge_id=challenge_id,
        ip=ip,
        fingerprint_hash=fingerprint_hash,
        difficulty=normalized_difficulty,
        now=now,
        expires_at=expires_at,
    )

    challenge_token = _issue_challenge_token(
        challenge_id=challenge_id,
        ip=ip,
        fingerprint_hash=fingerprint_hash,
        difficulty=normalized_difficulty,
        now=now,
        expires_at=expires_at,
    )

    return ChallengeDescriptor(
        challenge_id=challenge_id,
        method="pow_sha256_prefix",
        difficulty=normalized_difficulty,
        target_prefix="0" * normalized_difficulty,
        expires_at=_as_utc(expires_at),
        challenge_token=challenge_token,
    )


def _consume_challenge_proof(
    store: RedisStateStore,
    *,
    challenge_id: str,
    nonce_raw: int | str | None,
    ip: str,
    fingerprint_hash: str,
    consume: bool,
) -> tuple[bool, str, dict[str, Any] | None]:
    return store.consume_challenge_proof(
        challenge_id=challenge_id,
        nonce_raw=nonce_raw,
        ip=ip,
        fingerprint_hash=fingerprint_hash,
        consume=consume,
    )


def _request_rate_last_minute(db: Session, ip: str, fingerprint_hash: str) -> tuple[int, int]:
    window_start = _now_naive_utc() - timedelta(minutes=1)
    ip_count = int(
        db.query(func.count(RequestLog.id))
        .filter(RequestLog.ip == ip, RequestLog.created_at >= window_start)
        .scalar()
        or 0
    )

    fp_count = 0
    if fingerprint_hash:
        fp_count = int(
            db.query(func.count(RequestLog.id))
            .filter(
                RequestLog.fingerprint_hash == fingerprint_hash,
                RequestLog.created_at >= window_start,
            )
            .scalar()
            or 0
        )

    return ip_count, fp_count


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    path = request.url.path
    is_api_path = path.startswith("/v1/")

    if not is_api_path:
        response = await call_next(request)
        return _apply_security_headers(response, request=request, is_api=False)

    ip = _extract_ip(request)

    if request.method.upper() in {"POST", "PUT", "PATCH"}:
        content_length_raw = (request.headers.get("content-length") or "").strip()
        if content_length_raw:
            try:
                content_length = int(content_length_raw)
            except ValueError:
                response = JSONResponse(status_code=400, content={"detail": "invalid_content_length"})
                return _apply_security_headers(response, request=request, is_api=True)

            if content_length > MAX_REQUEST_BODY_BYTES:
                _audit_security(
                    None,
                    event_type="request_body_too_large",
                    outcome="denied",
                    ip=ip,
                    details={
                        "path": path,
                        "content_length": content_length,
                        "limit": MAX_REQUEST_BODY_BYTES,
                    },
                )
                response = JSONResponse(status_code=413, content={"detail": "payload_too_large"})
                return _apply_security_headers(response, request=request, is_api=True)

    try:
        store = _state_store()
    except HTTPException:
        _audit_security(
            None,
            event_type="state_store_unavailable",
            outcome="denied",
            ip=ip,
            details={"path": path, "phase": "middleware_init"},
        )
        response = JSONResponse(status_code=503, content={"detail": "state_store_unavailable"})
        return _apply_security_headers(response, request=request, is_api=True)

    request_ua = request.headers.get("user-agent", "")
    request_headers_dict = {k.lower(): v for k, v in request.headers.items()}
    policy_matches = _match_security_policy(store=store, ip=ip, user_agent=request_ua, request_headers=request_headers_dict, request_path=path, request_method=request.method)

    simulate_matches = policy_matches.get("simulate") if isinstance(policy_matches, dict) else []
    if isinstance(simulate_matches, list):
        for simulated_policy in simulate_matches:
            if not isinstance(simulated_policy, dict):
                continue
            simulated_policy_id = int(simulated_policy.get("id") or 0)
            if simulated_policy_id > 0:
                _record_security_policy_hit(simulated_policy_id)

            _audit_security(
                store,
                event_type="security_policy_simulate",
                outcome="ok",
                ip=ip,
                details={
                    "path": path,
                    "policy_id": simulated_policy_id,
                    "policy_type": str(simulated_policy.get("policy_type") or "unknown"),
                    "action": "simulate",
                },
            )

    allow_policy = policy_matches.get("allow") if isinstance(policy_matches, dict) else None
    block_policy = policy_matches.get("block") if isinstance(policy_matches, dict) else None

    if isinstance(allow_policy, dict):
        allow_policy_id = int(allow_policy.get("id") or 0)
        if allow_policy_id > 0:
            _record_security_policy_hit(allow_policy_id)

        audit_details = {
            "path": path,
            "policy_id": allow_policy_id,
            "policy_type": str(allow_policy.get("policy_type") or "unknown"),
            "action": "allow",
        }
        if isinstance(block_policy, dict):
            audit_details["overridden_block_policy_id"] = int(block_policy.get("id") or 0)

        _audit_security(
            store,
            event_type="security_policy_allow",
            outcome="ok",
            ip=ip,
            details=audit_details,
        )

    elif isinstance(block_policy, dict):
        block_policy_id = int(block_policy.get("id") or 0)
        if block_policy_id > 0:
            _record_security_policy_hit(block_policy_id)

        _audit_security(
            store,
            event_type="security_policy_block",
            outcome="denied",
            ip=ip,
            details={
                "path": path,
                "policy_id": block_policy_id,
                "policy_type": str(block_policy.get("policy_type") or "unknown"),
                "action": "block",
            },
        )
        response = JSONResponse(
            status_code=403,
            content={
                "detail": "policy_blocked",
                "policy_id": block_policy_id,
                "policy_type": str(block_policy.get("policy_type") or "unknown"),
            },
            headers={"X-Oculus-Policy-ID": str(block_policy_id)} if block_policy_id > 0 else None,
        )
        return _apply_security_headers(response, request=request, is_api=True)

    policy = _resolve_rate_limit_policy(path)
    if policy:
        try:
            rl = store.enforce_rate_limit(
                scope=str(policy["scope"]),
                identifier=ip,
                limit=int(policy["limit"]),
                window_seconds=int(policy["window_seconds"]),
                now=_now_naive_utc(),
            )
        except StateStoreError:
            _audit_security(
                store,
                event_type="state_store_unavailable",
                outcome="denied",
                ip=ip,
                details={"path": path, "phase": "ip_rate_limit"},
            )
            response = JSONResponse(status_code=503, content={"detail": "state_store_unavailable"})
            return _apply_security_headers(response, request=request, is_api=True)

        if not rl["allowed"]:
            _audit_security(
                store,
                event_type="rate_limit_ip",
                outcome="denied",
                ip=ip,
                details={
                    "path": path,
                    "scope": rl["scope"],
                    "limit": rl["limit"],
                    "count": rl["count"],
                    "reset_in_seconds": rl["reset_in_seconds"],
                },
            )
            response = JSONResponse(
                status_code=429,
                content={
                    "detail": "rate_limited",
                    "scope": "ip",
                    "path": path,
                    "reset_in_seconds": rl["reset_in_seconds"],
                },
                headers={"Retry-After": str(rl["reset_in_seconds"])},
            )
            return _apply_security_headers(response, request=request, is_api=True)

    required_scope = _resolve_required_scope(path)
    if required_scope:
        try:
            _require_admin_scope(request, scope=required_scope, store=store, ip=ip)
        except HTTPException as exc:
            response = JSONResponse(
                status_code=exc.status_code,
                content={"detail": exc.detail},
                headers=exc.headers,
            )
            return _apply_security_headers(response, request=request, is_api=True)

    response = await call_next(request)
    return _apply_security_headers(response, request=request, is_api=True)

@app.get("/healthz")
def healthz() -> dict:
    store = _state_store()
    try:
        redis_ok = store.ping()
    except StateStoreError:
        redis_ok = False
    return {"status": "ok", "redis": "ok" if redis_ok else "degraded"}


class AuthLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class AuthTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    role: str
    username: str


class AuthRefreshRequest(BaseModel):
    refresh_token: str = Field(..., min_length=16)


def _create_jwt_token(subject: str, role: str, token_type: str, expires_delta: timedelta) -> str:
    now_utc = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "role": role,
        "type": token_type,
        "iat": now_utc,
        "exp": now_utc + expires_delta,
        "jti": uuid.uuid4().hex,
    }
    return pyjwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def _verify_jwt_token(token: str, expected_type: str = "access") -> dict[str, Any] | None:
    try:
        payload = pyjwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except (pyjwt.ExpiredSignatureError, pyjwt.InvalidTokenError):
        return None
    if str(payload.get("type") or "") != expected_type:
        return None
    return payload


def _verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False


def _store_refresh_token(store: RedisStateStore, jti: str, username: str, ttl_seconds: int) -> None:
    key = f"{store.namespace}:refresh:{jti}"
    try:
        store.client.setex(key, max(60, ttl_seconds), username)
    except Exception:
        pass


def _validate_refresh_token(store: RedisStateStore, jti: str) -> str | None:
    key = f"{store.namespace}:refresh:{jti}"
    try:
        username = store.client.get(key)
        return str(username) if username else None
    except Exception:
        return None


def _revoke_refresh_token(store: RedisStateStore, jti: str) -> None:
    key = f"{store.namespace}:refresh:{jti}"
    try:
        store.client.delete(key)
    except Exception:
        pass


@app.post("/v1/auth/login", response_model=AuthTokenResponse)
def auth_login(body: AuthLoginRequest, request: Request) -> AuthTokenResponse:
    username = body.username.strip().lower()
    user = DASHBOARD_USERS.get(username)
    if not user or not _verify_password(body.password, user["password_hash"]):
        ip = _extract_ip(request)
        store = None
        try:
            store = _state_store()
        except HTTPException:
            pass
        _audit_security(
            store,
            event_type="auth_login_failed",
            outcome="denied",
            ip=ip,
            details={"username": username},
        )
        raise HTTPException(status_code=401, detail="invalid_credentials")

    role = user["role"]
    access_delta = timedelta(minutes=JWT_ACCESS_TOKEN_EXPIRE_MINUTES)
    refresh_delta = timedelta(days=JWT_REFRESH_TOKEN_EXPIRE_DAYS)
    access_token = _create_jwt_token(username, role, "access", access_delta)
    refresh_token = _create_jwt_token(username, role, "refresh", refresh_delta)

    refresh_payload = _verify_jwt_token(refresh_token, "refresh")
    if refresh_payload:
        try:
            store = _state_store()
            _store_refresh_token(
                store,
                str(refresh_payload["jti"]),
                username,
                int(JWT_REFRESH_TOKEN_EXPIRE_DAYS * 86400),
            )
            _audit_security(
                store,
                event_type="auth_login_success",
                outcome="ok",
                ip=_extract_ip(request),
                details={"username": username, "role": role},
            )
        except HTTPException:
            pass

    return AuthTokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type="bearer",
        expires_in=int(access_delta.total_seconds()),
        role=role,
        username=username,
    )


@app.post("/v1/auth/refresh", response_model=AuthTokenResponse)
def auth_refresh(body: AuthRefreshRequest, request: Request) -> AuthTokenResponse:
    payload = _verify_jwt_token(body.refresh_token, "refresh")
    if not payload:
        raise HTTPException(status_code=401, detail="invalid_refresh_token")

    jti = str(payload.get("jti") or "")
    username = str(payload.get("sub") or "")

    try:
        store = _state_store()
        stored_username = _validate_refresh_token(store, jti)
        if not stored_username or stored_username != username:
            raise HTTPException(status_code=401, detail="refresh_token_revoked")
        _revoke_refresh_token(store, jti)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=503, detail="state_store_unavailable")

    user = DASHBOARD_USERS.get(username)
    if not user:
        raise HTTPException(status_code=401, detail="user_not_found")

    role = user["role"]
    access_delta = timedelta(minutes=JWT_ACCESS_TOKEN_EXPIRE_MINUTES)
    refresh_delta = timedelta(days=JWT_REFRESH_TOKEN_EXPIRE_DAYS)
    new_access = _create_jwt_token(username, role, "access", access_delta)
    new_refresh = _create_jwt_token(username, role, "refresh", refresh_delta)

    new_refresh_payload = _verify_jwt_token(new_refresh, "refresh")
    if new_refresh_payload:
        try:
            _store_refresh_token(
                store,
                str(new_refresh_payload["jti"]),
                username,
                int(JWT_REFRESH_TOKEN_EXPIRE_DAYS * 86400),
            )
        except Exception:
            pass

    return AuthTokenResponse(
        access_token=new_access,
        refresh_token=new_refresh,
        token_type="bearer",
        expires_in=int(access_delta.total_seconds()),
        role=role,
        username=username,
    )


@app.post("/v1/auth/logout")
def auth_logout(body: AuthRefreshRequest, request: Request) -> dict:
    payload = _verify_jwt_token(body.refresh_token, "refresh")
    if payload:
        jti = str(payload.get("jti") or "")
        try:
            store = _state_store()
            _revoke_refresh_token(store, jti)
            _audit_security(
                store,
                event_type="auth_logout",
                outcome="ok",
                ip=_extract_ip(request),
                details={"username": str(payload.get("sub") or "")},
            )
        except (HTTPException, Exception):
            pass
    return {"detail": "logged_out"}


@app.get("/v1/auth/me")
def auth_me(request: Request) -> dict:
    auth_header = request.headers.get("authorization", "")
    if not auth_header.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing_token")
    token = auth_header[7:].strip()
    payload = _verify_jwt_token(token, "access")
    if not payload:
        raise HTTPException(status_code=401, detail="invalid_token")
    username = str(payload.get("sub") or "")
    role = str(payload.get("role") or "viewer")
    scopes = sorted(ROLE_SCOPES.get(role, set()))
    return {"username": username, "role": role, "scopes": scopes}


@app.get("/v1/telemetry/nonce", response_model=TelemetryNonceResponse)
def issue_telemetry_nonce(request: Request) -> TelemetryNonceResponse:
    store = _state_store()
    request_ip = _extract_ip(request)
    request_ua = (request.headers.get("user-agent") or "")[:255]

    now = _now_naive_utc()
    expires_at = now + timedelta(seconds=TELEMETRY_NONCE_TTL_SECONDS)
    nonce_id = uuid.uuid4().hex
    nonce_token = _issue_telemetry_nonce_token(
        nonce_id=nonce_id,
        ip=request_ip,
        user_agent=request_ua,
        now=now,
        expires_at=expires_at,
    )
    token_digest = hashlib.sha256(nonce_token.encode("utf-8")).hexdigest()

    try:
        store.create_telemetry_nonce(
            nonce_id=nonce_id,
            token_digest=token_digest,
            ip=request_ip,
            user_agent_hash=_context_digest(request_ua),
            now=now,
            expires_at=expires_at,
        )
    except StateStoreError as exc:
        raise HTTPException(status_code=503, detail="state_store_unavailable") from exc

    _audit_security(
        store,
        event_type="telemetry_nonce_issued",
        outcome="ok",
        ip=request_ip,
        details={"nonce_id": nonce_id, "ttl_seconds": TELEMETRY_NONCE_TTL_SECONDS},
    )

    return TelemetryNonceResponse(
        nonce_id=nonce_id,
        nonce_token=nonce_token,
        expires_at=_as_utc(expires_at),
        ttl_seconds=TELEMETRY_NONCE_TTL_SECONDS,
    )


@app.get("/v1/security/posture", response_model=SecurityPostureResponse)
def security_posture() -> SecurityPostureResponse:
    return _build_security_posture()



@app.get("/v1/security/presets/keys", response_model=PresetSigningKeyStateResponse)
def security_preset_signing_keys() -> PresetSigningKeyStateResponse:
    now = datetime.now(timezone.utc)
    return _build_preset_signing_key_state(now)


@app.post("/v1/security/presets/keys/rotate", response_model=PresetSigningKeyRotateResponse)
def security_preset_signing_keys_rotate(
    request_body: PresetSigningKeyRotateRequest,
    request: Request,
) -> PresetSigningKeyRotateResponse:
    store = _state_store()
    request_ip = _extract_ip(request)
    actor_key_id = _actor_admin_key_id(request)

    overlap_seconds = int(request_body.overlap_seconds)
    retire_previous_immediately = bool(request_body.retire_previous_immediately)
    candidate_secret = (
        str(request_body.new_secret).strip()
        if request_body.new_secret is not None
        else _generate_preset_bundle_signing_secret()
    )

    try:
        rotated = _rotate_preset_bundle_signing_state(
            new_secret=candidate_secret,
            overlap_seconds=overlap_seconds,
            retire_previous_immediately=retire_previous_immediately,
        )
    except ValueError as exc:
        _audit_security(
            store,
            event_type="security_preset_bundle_key_rotate",
            outcome="denied",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "reason": str(exc),
            },
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        _audit_security(
            store,
            event_type="security_preset_bundle_key_rotate",
            outcome="error",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "reason": "preset_bundle_key_rotation_failed",
            },
        )
        raise HTTPException(status_code=500, detail="preset_bundle_key_rotation_failed") from exc

    state_response = _build_preset_signing_key_state(datetime.now(timezone.utc))
    _audit_security(
        store,
        event_type="security_preset_bundle_key_rotate",
        outcome="ok",
        ip=request_ip,
        details={
            "actor_key_id": actor_key_id,
            "current_key_fingerprint": state_response.current_key_fingerprint,
            "previous_key_fingerprint": state_response.previous_key_fingerprint,
            "overlap_seconds": overlap_seconds,
            "retire_previous_immediately": retire_previous_immediately,
        },
    )

    return PresetSigningKeyRotateResponse(
        state=state_response,
        new_secret=str(rotated.get("new_secret") or ""),
    )


@app.get("/v1/security/retention", response_model=RetentionStatusResponse)
def security_retention_status() -> RetentionStatusResponse:
    now = datetime.now(timezone.utc)
    return _build_retention_status(now)


@app.post("/v1/security/retention/purge", response_model=RetentionStatusResponse)
def security_retention_purge(request: Request) -> RetentionStatusResponse:
    store = _state_store()
    request_ip = _extract_ip(request)
    actor_key_id = _actor_admin_key_id(request)
    now = datetime.now(timezone.utc)

    try:
        result = _purge_request_logs(now)
    except Exception as exc:  # noqa: BLE001
        _audit_security(
            store,
            event_type="security_log_retention_purge",
            outcome="error",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "reason": "log_retention_purge_failed",
            },
        )
        raise HTTPException(status_code=500, detail="log_retention_purge_failed") from exc

    _audit_security(
        store,
        event_type="security_log_retention_purge",
        outcome="ok",
        ip=request_ip,
        details={
            "actor_key_id": actor_key_id,
            "purged": int(result.get("purged", 0)),
            "cutoff": _isoformat_z(result.get("cutoff")) if result.get("cutoff") else None,
            "enabled": bool(result.get("enabled", False)),
        },
    )

    return _build_retention_status(now)


@app.post("/v1/security/presets/sign", response_model=PresetBundleSignResponse)
def security_preset_bundle_sign(request_body: PresetBundleSignRequest, request: Request) -> PresetBundleSignResponse:
    store = _state_store()
    request_ip = _extract_ip(request)
    actor_key_id = _actor_admin_key_id(request)
    now = datetime.now(timezone.utc)

    signing_allowed, signing_reason = _preset_bundle_signing_allowed(now)
    if not signing_allowed:
        _audit_security(
            store,
            event_type="security_preset_bundle_sign",
            outcome="denied",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "reason": signing_reason,
            },
        )
        raise HTTPException(status_code=503, detail=signing_reason)

    try:
        signed = _build_signed_preset_bundle(
            presets_raw=request_body.presets,
            metadata_raw=request_body.metadata,
            now=now,
        )
    except ValueError as exc:
        _audit_security(
            store,
            event_type="security_preset_bundle_sign",
            outcome="denied",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "reason": str(exc),
            },
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    _audit_security(
        store,
        event_type="security_preset_bundle_sign",
        outcome="ok",
        ip=request_ip,
        details={
            "actor_key_id": actor_key_id,
            "preset_count": len(signed["presets"]),
            "bundle_hash": str(signed["bundle_hash"]),
        },
    )

    return PresetBundleSignResponse(**signed)


@app.post("/v1/security/presets/verify", response_model=PresetBundleVerifyResponse)
def security_preset_bundle_verify(
    request_body: PresetBundleVerifyRequest,
    request: Request,
) -> PresetBundleVerifyResponse:
    store = _state_store()
    request_ip = _extract_ip(request)
    actor_key_id = _actor_admin_key_id(request)
    now = datetime.now(timezone.utc)

    valid, reason, normalized = _verify_signed_preset_bundle(
        version=request_body.version,
        issued_at=request_body.issued_at,
        bundle_hash=request_body.bundle_hash,
        signature=request_body.signature,
        presets_raw=request_body.presets,
        metadata_raw=request_body.metadata,
        now=now,
    )

    _audit_security(
        store,
        event_type="security_preset_bundle_verify",
        outcome="ok" if valid else "denied",
        ip=request_ip,
        details={
            "actor_key_id": actor_key_id,
            "reason": reason,
            "bundle_hash": str(request_body.bundle_hash),
            "preset_count": len(request_body.presets),
        },
    )

    if not valid:
        return PresetBundleVerifyResponse(valid=False, reason=reason, verified_at=now)

    # Touch normalized to make it explicit we only accept canonical bundle content.
    _ = normalized
    return PresetBundleVerifyResponse(valid=True, reason=reason, verified_at=now)


@app.get("/v1/security/policies", response_model=SecurityPolicyListResponse)
def security_policy_list(
    include_disabled: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> SecurityPolicyListResponse:
    now = datetime.now(timezone.utc)

    query = db.query(SecurityPolicy)
    if not include_disabled:
        query = query.filter(SecurityPolicy.status == "active")

    rows = query.order_by(SecurityPolicy.id.asc()).all()
    policies = [_security_policy_entry_from_row(row) for row in rows]
    return SecurityPolicyListResponse(now=now, policies=policies)


@app.post("/v1/security/policies", response_model=SecurityPolicyEntry)
def security_policy_create(
    request_body: SecurityPolicyCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> SecurityPolicyEntry:
    store = _state_store()
    request_ip = _extract_ip(request)
    actor_key_id = _actor_admin_key_id(request)

    try:
        policy_type = _normalize_policy_type(request_body.policy_type)
        value = _normalize_policy_value(policy_type, request_body.value)
        action = _normalize_policy_action(request_body.action)
        status = _normalize_policy_status(request_body.status)
        description = _normalize_description(request_body.description)
        expires_at = _normalize_optional_datetime(request_body.expires_at)

        now = datetime.now(timezone.utc)
        if expires_at is not None and _as_utc(expires_at) <= now:
            raise ValueError("policy_already_expired")

        row = SecurityPolicy(
            policy_type=policy_type,
            value=value,
            action=action,
            status=status,
            description=description,
            created_by_key_id=actor_key_id,
            created_at=_to_naive_utc(now),
            updated_at=_to_naive_utc(now),
            expires_at=_to_naive_utc(expires_at),
            match_hits=0,
            last_hit_at=None,
        )
        db.add(row)
        db.commit()
        db.refresh(row)

        _invalidate_security_policy_cache()

        _audit_security(
            store,
            event_type="security_policy_create",
            outcome="ok",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "policy_id": int(row.id),
                "policy_type": policy_type,
                "action": action,
                "status": status,
            },
        )
        return _security_policy_entry_from_row(row)
    except ValueError as exc:
        db.rollback()
        _audit_security(
            store,
            event_type="security_policy_create",
            outcome="denied",
            ip=request_ip,
            details={"actor_key_id": actor_key_id, "reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        _audit_security(
            store,
            event_type="security_policy_create",
            outcome="denied",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "policy_type": str(request_body.policy_type),
                "reason": "security_policy_exists",
            },
        )
        raise HTTPException(status_code=409, detail="security_policy_exists") from exc


@app.post("/v1/security/policies/bulk", response_model=SecurityPolicyBulkUpdateResponse)
def security_policy_bulk_update(
    request_body: SecurityPolicyBulkUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> SecurityPolicyBulkUpdateResponse:
    store = _state_store()
    request_ip = _extract_ip(request)
    actor_key_id = _actor_admin_key_id(request)

    try:
        raw_policy_ids = request_body.policy_ids
        if not isinstance(raw_policy_ids, list):
            raise ValueError("invalid_policy_ids")

        policy_ids_set: set[int] = set()
        for raw_policy_id in raw_policy_ids:
            policy_id = int(raw_policy_id)
            if policy_id <= 0:
                raise ValueError("invalid_policy_ids")
            policy_ids_set.add(policy_id)

        policy_ids = sorted(policy_ids_set)
        if not policy_ids:
            raise ValueError("invalid_policy_ids")

        if len(policy_ids) > 200:
            raise ValueError("too_many_policy_ids")

        action = _normalize_policy_action(request_body.action) if request_body.action is not None else None
        status = _normalize_policy_status(request_body.status) if request_body.status is not None else None
        if action is None and status is None:
            raise ValueError("no_update_fields")

        rows = db.query(SecurityPolicy).filter(SecurityPolicy.id.in_(policy_ids)).all()
        row_by_id = {int(row.id): row for row in rows}
        missing_ids = [policy_id for policy_id in policy_ids if policy_id not in row_by_id]

        updated_ids: list[int] = []
        if rows:
            now_naive = _now_naive_utc()
            for row in rows:
                if action is not None:
                    row.action = action
                if status is not None:
                    row.status = status
                row.updated_at = now_naive
                updated_ids.append(int(row.id))

            db.commit()
            _invalidate_security_policy_cache()
        else:
            db.rollback()

        updated_ids.sort()

        _audit_security(
            store,
            event_type="security_policy_bulk_update",
            outcome="ok",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "requested_count": len(policy_ids),
                "updated_count": len(updated_ids),
                "missing_count": len(missing_ids),
                "action": action,
                "status": status,
            },
        )

        return SecurityPolicyBulkUpdateResponse(
            updated_count=len(updated_ids),
            updated_ids=updated_ids,
            missing_ids=missing_ids,
            action=action,
            status=status,
        )
    except ValueError as exc:
        db.rollback()
        _audit_security(
            store,
            event_type="security_policy_bulk_update",
            outcome="denied",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "reason": str(exc),
            },
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        _audit_security(
            store,
            event_type="security_policy_bulk_update",
            outcome="denied",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "reason": "security_policy_exists",
            },
        )
        raise HTTPException(status_code=409, detail="security_policy_exists") from exc


@app.patch("/v1/security/policies/{policy_id}", response_model=SecurityPolicyEntry)
def security_policy_update(
    request_body: SecurityPolicyUpdateRequest,
    request: Request,
    policy_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
) -> SecurityPolicyEntry:
    store = _state_store()
    request_ip = _extract_ip(request)
    actor_key_id = _actor_admin_key_id(request)

    fields_set = set(request_body.model_fields_set)
    if not fields_set:
        raise HTTPException(status_code=400, detail="no_update_fields")

    row = db.query(SecurityPolicy).filter(SecurityPolicy.id == policy_id).one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="security_policy_not_found")

    try:
        if "action" in fields_set:
            row.action = _normalize_policy_action(request_body.action)

        if "status" in fields_set:
            row.status = _normalize_policy_status(request_body.status)

        if "description" in fields_set:
            row.description = _normalize_description(request_body.description)

        if "expires_at" in fields_set:
            expires_at = _normalize_optional_datetime(request_body.expires_at)
            if expires_at is not None and _as_utc(expires_at) <= datetime.now(timezone.utc):
                raise ValueError("policy_already_expired")
            row.expires_at = _to_naive_utc(expires_at)

        row.updated_at = _now_naive_utc()
        db.commit()
        db.refresh(row)

        _invalidate_security_policy_cache()

        _audit_security(
            store,
            event_type="security_policy_update",
            outcome="ok",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "policy_id": policy_id,
                "fields": sorted(fields_set),
                "status": row.status,
                "action": row.action,
            },
        )

        return _security_policy_entry_from_row(row)
    except ValueError as exc:
        db.rollback()
        _audit_security(
            store,
            event_type="security_policy_update",
            outcome="denied",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "policy_id": policy_id,
                "reason": str(exc),
            },
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        _audit_security(
            store,
            event_type="security_policy_update",
            outcome="denied",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "policy_id": policy_id,
                "reason": "security_policy_exists",
            },
        )
        raise HTTPException(status_code=409, detail="security_policy_exists") from exc
@app.get("/v1/audit/recent", response_model=AuditResponse)
def recent_audit(limit: int = Query(50, ge=1, le=200)) -> AuditResponse:
    store = _state_store()
    try:
        rows = store.get_recent_audit(limit=limit)
    except StateStoreError as exc:
        raise HTTPException(status_code=503, detail="state_store_unavailable") from exc

    events: list[AuditEvent] = []
    for row in rows:
        event_type = str(row.get("event_type") or "unknown")
        outcome = str(row.get("outcome") or "unknown")
        ip = str(row.get("ip") or "unknown")
        ts = str(row.get("ts") or "")
        details = row.get("details") if isinstance(row.get("details"), dict) else {}
        events.append(
            AuditEvent(
                ts=ts,
                event_type=event_type,
                outcome=outcome,
                ip=ip,
                details=details,
            )
        )

    return AuditResponse(events=events)


@app.get("/v1/admin/keys", response_model=AdminKeyInventoryResponse)
def admin_key_inventory() -> AdminKeyInventoryResponse:
    now = datetime.now(timezone.utc)
    keys = _snapshot_admin_inventory(now)
    return AdminKeyInventoryResponse(now=now, keys=keys)

@app.post("/v1/admin/keys", response_model=AdminKeyCreateResponse)
def admin_key_create(request_body: AdminKeyCreateRequest, request: Request) -> AdminKeyCreateResponse:
    store = _state_store()
    request_ip = _extract_ip(request)
    actor_key_id = _actor_admin_key_id(request)

    try:
        key_id = _normalize_key_id(request_body.key_id)
        status = _normalize_key_status(request_body.status)
        scopes = _normalize_scopes(request_body.scopes)
        description = _normalize_description(request_body.description)
        not_before = _normalize_optional_datetime(request_body.not_before)
        not_after = _normalize_optional_datetime(request_body.not_after)
        _validate_key_window(not_before, not_after)

        candidate_secret = (
            str(request_body.secret).strip()
            if request_body.secret is not None
            else _generate_admin_key_secret()
        )
        if len(candidate_secret) < 16:
            raise ValueError("invalid_api_key_secret")

        candidate_hash = _hash_admin_secret(candidate_secret)

        now = datetime.now(timezone.utc)
        with ADMIN_KEYS_LOCK:
            if candidate_hash in ADMIN_KEYS:
                raise HTTPException(status_code=409, detail="api_key_secret_exists")
            if _find_admin_key_by_id_unlocked(key_id) is not None:
                raise HTTPException(status_code=409, detail="api_key_id_exists")

        key_record = {
            "id": key_id,
            "status": status,
            "scopes": scopes,
            "description": description,
            "created_at": now,
            "not_before": not_before,
            "not_after": not_after,
            "rotated_from_key_id": None,
        }
        key_record = _copy_admin_key_record(key_record)

        try:
            with SessionLocal() as db:
                _upsert_admin_key_row(db, secret_hash=candidate_hash, key_data=key_record)
                db.commit()
                _refresh_admin_keys_cache_from_db(db)
        except IntegrityError as exc:
            raise HTTPException(status_code=409, detail="api_key_conflict") from exc

        key_metadata = _admin_key_metadata(candidate_hash, key_record, now)
        _audit_security(
            store,
            event_type="admin_key_create",
            outcome="ok",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "target_key_id": key_metadata.key_id,
                "scopes": key_metadata.scopes,
                "status": key_metadata.status,
            },
        )
        return AdminKeyCreateResponse(key=key_metadata, secret=candidate_secret)
    except ValueError as exc:
        _audit_security(
            store,
            event_type="admin_key_create",
            outcome="denied",
            ip=request_ip,
            details={"actor_key_id": actor_key_id, "reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.patch("/v1/admin/keys/{key_id}", response_model=AdminKeyMetadata)
def admin_key_update(
    request_body: AdminKeyUpdateRequest,
    request: Request,
    key_id: str = Path(..., min_length=3, max_length=64),
) -> AdminKeyMetadata:
    store = _state_store()
    request_ip = _extract_ip(request)
    actor_key_id = _actor_admin_key_id(request)
    actor_secret = _extract_api_key(request)
    actor_hash = _hash_admin_secret(actor_secret) if actor_secret else ""

    fields_set = set(request_body.model_fields_set)
    if not fields_set:
        raise HTTPException(status_code=400, detail="no_update_fields")

    try:
        normalized_key_id = _normalize_key_id(key_id)

        with ADMIN_KEYS_LOCK:
            found = _find_admin_key_by_id_unlocked(normalized_key_id)
            if not found:
                raise HTTPException(status_code=404, detail="api_key_not_found")

            key_hash, existing = found
            updated = _copy_admin_key_record(existing)

            if "status" in fields_set:
                updated["status"] = _normalize_key_status(request_body.status)
            if "scopes" in fields_set:
                if request_body.scopes is None:
                    raise ValueError("invalid_scope_set")
                updated["scopes"] = _normalize_scopes(request_body.scopes)
            if "description" in fields_set:
                updated["description"] = _normalize_description(request_body.description)
            if "not_before" in fields_set:
                updated["not_before"] = _normalize_optional_datetime(request_body.not_before)
            if "not_after" in fields_set:
                updated["not_after"] = _normalize_optional_datetime(request_body.not_after)

            _validate_key_window(updated.get("not_before"), updated.get("not_after"))

            if key_hash == actor_hash and updated.get("status") != "active":
                raise HTTPException(status_code=400, detail="cannot_deactivate_current_key")

        try:
            with SessionLocal() as db:
                _upsert_admin_key_row(db, secret_hash=key_hash, key_data=updated)
                db.commit()
                _refresh_admin_keys_cache_from_db(db)
        except IntegrityError as exc:
            raise HTTPException(status_code=409, detail="api_key_conflict") from exc

        now = datetime.now(timezone.utc)
        metadata = _admin_key_metadata(key_hash, updated, now)
        _audit_security(
            store,
            event_type="admin_key_update",
            outcome="ok",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "target_key_id": metadata.key_id,
                "fields": sorted(fields_set),
            },
        )
        return metadata
    except ValueError as exc:
        _audit_security(
            store,
            event_type="admin_key_update",
            outcome="denied",
            ip=request_ip,
            details={"actor_key_id": actor_key_id, "target_key_id": key_id, "reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/v1/admin/keys/{key_id}/rotate", response_model=AdminKeyRotateResponse)
def admin_key_rotate(
    request_body: AdminKeyRotateRequest,
    request: Request,
    key_id: str = Path(..., min_length=3, max_length=64),
) -> AdminKeyRotateResponse:
    store = _state_store()
    request_ip = _extract_ip(request)
    actor_key_id = _actor_admin_key_id(request)
    actor_secret = _extract_api_key(request)
    actor_hash = _hash_admin_secret(actor_secret) if actor_secret else ""

    try:
        normalized_key_id = _normalize_key_id(key_id)
        overlap_seconds = int(request_body.overlap_seconds)
        now = datetime.now(timezone.utc)
        cutover_at = now + timedelta(seconds=overlap_seconds)

        with ADMIN_KEYS_LOCK:
            found = _find_admin_key_by_id_unlocked(normalized_key_id)
            if not found:
                raise HTTPException(status_code=404, detail="api_key_not_found")

            old_hash, old_data = found
            old_record = _copy_admin_key_record(old_data)
            old_status = str(old_record.get("status") or "active")
            if old_status != "active":
                raise HTTPException(status_code=409, detail="api_key_not_active")

            if actor_hash == old_hash and request_body.retire_old_immediately:
                raise HTTPException(status_code=400, detail="cannot_retire_current_key_immediately")

            existing_ids = {str(data.get("id") or "") for data in ADMIN_KEYS.values()}
            if request_body.new_key_id:
                new_key_id = _normalize_key_id(request_body.new_key_id)
            else:
                seed = f"{normalized_key_id}_rot_{now.strftime('%Y%m%d%H%M%S')}"
                new_key_id = seed
                suffix = 1
                while new_key_id in existing_ids:
                    suffix += 1
                    new_key_id = f"{seed}_{suffix}"

            if new_key_id in existing_ids:
                raise HTTPException(status_code=409, detail="api_key_id_exists")

            new_secret = _generate_admin_key_secret()
            new_hash = _hash_admin_secret(new_secret)
            while new_hash in ADMIN_KEYS:
                new_secret = _generate_admin_key_secret()
                new_hash = _hash_admin_secret(new_secret)

            new_not_after = _normalize_optional_datetime(request_body.new_not_after)
            if new_not_after is None:
                old_not_after = old_record.get("not_after")
                new_not_after = _as_utc(old_not_after) if isinstance(old_not_after, datetime) else None

            _validate_key_window(now, new_not_after)

            new_record = {
                "id": new_key_id,
                "status": "active",
                "scopes": list(old_record.get("scopes") or sorted(DEFAULT_ADMIN_SCOPES)),
                "description": _normalize_description(request_body.description) or old_record.get("description"),
                "created_at": now,
                "not_before": now,
                "not_after": new_not_after,
                "rotated_from_key_id": old_record.get("id"),
            }
            new_record = _copy_admin_key_record(new_record)

            updated_old = _copy_admin_key_record(old_record)
            if request_body.retire_old_immediately:
                cutover_at = now
                updated_old["status"] = "retired"
                updated_old["not_after"] = now
            else:
                old_not_after = updated_old.get("not_after")
                if old_not_after is None or _as_utc(old_not_after) > cutover_at:
                    updated_old["not_after"] = cutover_at

        try:
            with SessionLocal() as db:
                _upsert_admin_key_row(
                    db,
                    secret_hash=old_hash,
                    key_data=updated_old,
                    last_rotated_at=now,
                )
                _upsert_admin_key_row(
                    db,
                    secret_hash=new_hash,
                    key_data=new_record,
                    rotated_from_key_id=str(updated_old.get("id") or normalized_key_id),
                    last_rotated_at=now,
                )
                db.commit()
                _refresh_admin_keys_cache_from_db(db)
        except IntegrityError as exc:
            raise HTTPException(status_code=409, detail="api_key_conflict") from exc

        old_metadata = _admin_key_metadata(old_hash, updated_old, now)
        new_metadata = _admin_key_metadata(new_hash, new_record, now)

        _audit_security(
            store,
            event_type="admin_key_rotate",
            outcome="ok",
            ip=request_ip,
            details={
                "actor_key_id": actor_key_id,
                "old_key_id": old_metadata.key_id,
                "new_key_id": new_metadata.key_id,
                "cutover_at": cutover_at.isoformat(),
                "retire_old_immediately": bool(request_body.retire_old_immediately),
            },
        )

        return AdminKeyRotateResponse(
            old_key=old_metadata,
            new_key=new_metadata,
            new_secret=new_secret,
            cutover_at=cutover_at,
        )
    except ValueError as exc:
        _audit_security(
            store,
            event_type="admin_key_rotate",
            outcome="denied",
            ip=request_ip,
            details={"actor_key_id": actor_key_id, "target_key_id": key_id, "reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/v1/challenge/verify", response_model=ChallengeVerifyResponse)
def verify_challenge(request_body: ChallengeVerifyRequest, request: Request) -> ChallengeVerifyResponse:
    store = _state_store()
    request_ip = _extract_ip(request)
    now = _now_naive_utc()

    try:
        challenge = store.get_challenge(request_body.challenge_id)
        if not challenge:
            _audit_security(
                store,
                event_type="challenge_verify_missing",
                outcome="denied",
                ip=request_ip,
                details={"challenge_id": request_body.challenge_id},
            )
            return ChallengeVerifyResponse(
                verified=False,
                status="denied",
                message="challenge_not_found",
                challenge_id=request_body.challenge_id,
            )

        fingerprint_hash = str(challenge.get("fingerprint_hash") or "")
        if fingerprint_hash:
            fp_rl = store.enforce_rate_limit(
                scope=FINGERPRINT_RATE_LIMIT_CHALLENGE_VERIFY["scope"],
                identifier=fingerprint_hash,
                limit=FINGERPRINT_RATE_LIMIT_CHALLENGE_VERIFY["limit"],
                window_seconds=FINGERPRINT_RATE_LIMIT_CHALLENGE_VERIFY["window_seconds"],
                now=now,
            )
            if not fp_rl["allowed"]:
                _audit_security(
                    store,
                    event_type="rate_limit_fingerprint",
                    outcome="denied",
                    ip=request_ip,
                    details={
                        "path": "/v1/challenge/verify",
                        "challenge_id": request_body.challenge_id,
                        "scope": fp_rl["scope"],
                        "limit": fp_rl["limit"],
                        "count": fp_rl["count"],
                    },
                )
                raise HTTPException(
                    status_code=429,
                    detail="rate_limited_fingerprint",
                    headers={"Retry-After": str(fp_rl["reset_in_seconds"])},
                )

        token_ok, token_message, _ = _validate_challenge_token(
            token=request_body.challenge_token,
            expected_challenge_id=request_body.challenge_id,
            request_ip=request_ip,
            fingerprint_hash=fingerprint_hash,
            now=now,
        )
        if not token_ok:
            store.record_challenge_error(request_body.challenge_id, token_message)
            _audit_security(
                store,
                event_type="challenge_token_validation",
                outcome="denied",
                ip=request_ip,
                details={"challenge_id": request_body.challenge_id, "reason": token_message},
            )
            return ChallengeVerifyResponse(
                verified=False,
                status="denied",
                message=token_message,
                challenge_id=request_body.challenge_id,
            )

        ok, message, challenge_row = _consume_challenge_proof(
            store,
            challenge_id=request_body.challenge_id,
            nonce_raw=request_body.nonce,
            ip=request_ip,
            fingerprint_hash=fingerprint_hash,
            consume=False,
        )

        if not ok:
            _audit_security(
                store,
                event_type="challenge_proof_validation",
                outcome="denied",
                ip=request_ip,
                details={"challenge_id": request_body.challenge_id, "reason": message},
            )

        return ChallengeVerifyResponse(
            verified=ok,
            status="ok" if ok else "denied",
            message=message,
            challenge_id=(challenge_row or {}).get("id", request_body.challenge_id),
        )
    except StateStoreError as exc:
        raise HTTPException(status_code=503, detail="state_store_unavailable") from exc


@app.post("/v1/verify", response_model=VerifyResponse)
def verify(request_body: VerifyRequest, request: Request, db: Session = Depends(get_db)) -> VerifyResponse:
    store = _state_store()

    try:
        decoded = decode_payload(request_body.payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = _now_naive_utc()
    request_ip = _extract_ip(request)
    request_ua = request.headers.get("user-agent", "")
    fingerprint_hash = derive_fingerprint_hash(decoded)
    session_id_raw = decoded.get("session_id")
    session_id = str(session_id_raw).strip()[:64] if session_id_raw else None

    telemetry_nonce_id_raw = (
        request_body.telemetry_nonce_id
        if request_body.telemetry_nonce_id is not None
        else decoded.get("telemetry_nonce_id")
    )
    telemetry_nonce_token_raw = (
        request_body.telemetry_nonce_token
        if request_body.telemetry_nonce_token is not None
        else decoded.get("telemetry_nonce_token")
    )
    telemetry_nonce_id = str(telemetry_nonce_id_raw or "").strip()
    telemetry_nonce_token = str(telemetry_nonce_token_raw or "").strip()
    nonce_present = bool(telemetry_nonce_id and telemetry_nonce_token)

    if TELEMETRY_NONCE_REQUIRED and not nonce_present:
        _audit_security(
            store,
            event_type="telemetry_nonce_missing",
            outcome="denied",
            ip=request_ip,
            details={"path": "/v1/verify", "required": True},
        )
        raise HTTPException(status_code=400, detail="telemetry_nonce_required")

    if nonce_present:
        nonce_ok, nonce_message, _ = _validate_telemetry_nonce_token(
            token=telemetry_nonce_token,
            expected_nonce_id=telemetry_nonce_id,
            request_ip=request_ip,
            request_user_agent=request_ua,
            now=now,
        )
        if not nonce_ok:
            _audit_security(
                store,
                event_type="telemetry_nonce_validation",
                outcome="denied",
                ip=request_ip,
                details={"path": "/v1/verify", "reason": nonce_message},
            )
            raise HTTPException(status_code=400, detail=nonce_message)

        nonce_digest = hashlib.sha256(telemetry_nonce_token.encode("utf-8")).hexdigest()
        try:
            nonce_consumed, nonce_consume_message = store.consume_telemetry_nonce(
                nonce_id=telemetry_nonce_id,
                token_digest=nonce_digest,
                ip=request_ip,
                user_agent_hash=_context_digest(request_ua[:255]),
                now=now,
            )
        except StateStoreError as exc:
            raise HTTPException(status_code=503, detail="state_store_unavailable") from exc

        if not nonce_consumed:
            _audit_security(
                store,
                event_type="telemetry_nonce_consume",
                outcome="denied",
                ip=request_ip,
                details={"path": "/v1/verify", "reason": nonce_consume_message},
            )
            raise HTTPException(status_code=400, detail=nonce_consume_message)

    try:
        fp_rl = store.enforce_rate_limit(
            scope=FINGERPRINT_RATE_LIMIT_VERIFY["scope"],
            identifier=fingerprint_hash or request_ip,
            limit=FINGERPRINT_RATE_LIMIT_VERIFY["limit"],
            window_seconds=FINGERPRINT_RATE_LIMIT_VERIFY["window_seconds"],
            now=now,
        )
        if not fp_rl["allowed"]:
            _audit_security(
                store,
                event_type="rate_limit_fingerprint",
                outcome="denied",
                ip=request_ip,
                details={
                    "path": "/v1/verify",
                    "scope": fp_rl["scope"],
                    "limit": fp_rl["limit"],
                    "count": fp_rl["count"],
                },
            )
            raise HTTPException(
                status_code=429,
                detail="rate_limited_fingerprint",
                headers={"Retry-After": str(fp_rl["reset_in_seconds"])},
            )
    except StateStoreError as exc:
        raise HTTPException(status_code=503, detail="state_store_unavailable") from exc

    challenge_passed = False
    challenge_outcome: str | None = None
    challenge_failure_reason: str | None = None

    challenge_input_supplied = (
        request_body.challenge_id is not None
        or request_body.challenge_nonce is not None
        or request_body.challenge_token is not None
    )

    try:
        if challenge_input_supplied:
            has_complete_submission = (
                bool(request_body.challenge_id)
                and request_body.challenge_nonce is not None
                and bool(request_body.challenge_token)
            )

            if not has_complete_submission:
                challenge_outcome = "failed"
                challenge_failure_reason = "incomplete_challenge_submission"
                _audit_security(
                    store,
                    event_type="challenge_submission",
                    outcome="denied",
                    ip=request_ip,
                    details={"reason": challenge_failure_reason},
                )
            else:
                challenge_id = str(request_body.challenge_id)
                challenge_state = store.get_challenge(challenge_id)

                if not challenge_state:
                    challenge_outcome = "failed"
                    challenge_failure_reason = "challenge_not_found"
                    _audit_security(
                        store,
                        event_type="challenge_submission",
                        outcome="denied",
                        ip=request_ip,
                        details={"challenge_id": challenge_id, "reason": challenge_failure_reason},
                    )
                else:
                    token_ok, token_message, _ = _validate_challenge_token(
                        token=str(request_body.challenge_token),
                        expected_challenge_id=challenge_id,
                        request_ip=request_ip,
                        fingerprint_hash=str(challenge_state.get("fingerprint_hash") or ""),
                        now=now,
                    )
                    if not token_ok:
                        challenge_outcome = "failed"
                        challenge_failure_reason = token_message
                        store.record_challenge_error(challenge_id, token_message)
                        _audit_security(
                            store,
                            event_type="challenge_token_validation",
                            outcome="denied",
                            ip=request_ip,
                            details={"challenge_id": challenge_id, "reason": token_message},
                        )
                    else:
                        challenge_passed, consume_message, _ = _consume_challenge_proof(
                            store,
                            challenge_id=challenge_id,
                            nonce_raw=request_body.challenge_nonce,
                            ip=request_ip,
                            fingerprint_hash=fingerprint_hash,
                            consume=True,
                        )
                        challenge_outcome = "passed" if challenge_passed else "failed"
                        if not challenge_passed:
                            challenge_failure_reason = consume_message
                            _audit_security(
                                store,
                                event_type="challenge_consume",
                                outcome="denied",
                                ip=request_ip,
                                details={"challenge_id": challenge_id, "reason": consume_message},
                            )

        ip_rate_1m, fp_rate_1m = _request_rate_last_minute(db, request_ip, fingerprint_hash)
        evaluation = evaluate_payload(
            decoded,
            context={
                "ip": request_ip,
                "user_agent": request_ua,
                "ip_request_rate_1m": ip_rate_1m,
                "fingerprint_request_rate_1m": fp_rate_1m,
            },
        )

        rep = store.read_reputation_context(
            ip=request_ip,
            fingerprint_hash=fingerprint_hash,
            session_id=session_id,
            now=now,
            half_life_hours=REPUTATION_HALF_LIFE_HOURS,
            max_penalty=MAX_REPUTATION_PENALTY,
        )
        reputation_penalty = float(rep["penalty"])

        score = float(evaluation["score"])
        score = max(0.0, min(1.0, score - reputation_penalty))

        reason = str(evaluation["reason"])
        hard_fail = reason in {"honeypot_triggered", "time_on_page_too_short"}

        signals = [dict(signal) for signal in evaluation.get("signals", [])]
        if reputation_penalty > 0:
            signals.append(
                {
                    "code": "reputation_penalty",
                    "weight": round(reputation_penalty, 3),
                    "value": round(reputation_penalty, 3),
                }
            )
        if challenge_failure_reason:
            signals.append(
                {
                    "code": challenge_failure_reason,
                    "weight": 0.22,
                    "value": 1,
                }
            )

        if rep["blocked"]:
            decision = "block"
            reason = "reputation_temporary_block"
            score = min(score, 0.05)
        elif hard_fail:
            decision = "block"
        elif challenge_passed:
            decision = "allow"
            reason = "challenge_passed"
            score = max(score, 0.75)
        elif score < 0.25:
            decision = "block"
        elif score < 0.6:
            decision = "challenge"
        else:
            decision = "allow"

        if challenge_outcome == "failed" and decision != "block":
            score = max(0.0, score - 0.1)
            decision = "block" if score < 0.25 else "challenge"
            if reason == "normal_interaction":
                reason = challenge_failure_reason or "challenge_failed"

        score = round(score, 3)
        risk_tier = risk_tier_for_score(score)
        recommended_action = decision
        confidence = float(evaluation.get("confidence", 0.5))
        confidence += min(0.15, reputation_penalty * 0.5)
        if challenge_passed:
            confidence = max(confidence, 0.82)
        confidence = round(max(0.05, min(0.99, confidence)), 3)

        challenge_required = decision == "challenge"
        challenge_descriptor: ChallengeDescriptor | None = None
        challenge_id_for_log: str | None = str(request_body.challenge_id) if challenge_passed else None

        if challenge_required:
            difficulty = 4 if score < 0.4 else 3
            challenge_descriptor = _new_challenge(
                store,
                ip=request_ip,
                fingerprint_hash=fingerprint_hash,
                difficulty=difficulty,
                now=now,
            )
            challenge_id_for_log = challenge_descriptor.challenge_id

        is_bot = decision == "block" or score < 0.5

        if decision == "block":
            _audit_security(
                store,
                event_type="request_blocked",
                outcome="blocked",
                ip=request_ip,
                details={"reason": reason, "score": score, "session_id": session_id or ""},
            )

        log_row = RequestLog(
            ip=request_ip,
            score=score,
            is_bot=is_bot,
            reason=reason,
            time_on_page_ms=evaluation.get("time_on_page_ms"),
            velocity_variance=evaluation.get("velocity_variance"),
            line_deviation=evaluation.get("line_deviation"),
            key_entropy=evaluation.get("key_entropy"),
            confidence=confidence,
            risk_tier=risk_tier,
            action=recommended_action,
            policy_decision=decision,
            challenge_required=challenge_required,
            challenge_id=challenge_id_for_log,
            challenge_outcome=challenge_outcome,
            reputation_penalty=reputation_penalty,
            session_id=evaluation.get("session_id"),
            fingerprint_hash=evaluation.get("fingerprint_hash"),
            request_rate_1m=evaluation.get("request_rate_1m"),
            user_agent=request_ua[:255] if request_ua else None,
            signal_breakdown=json.dumps(signals, separators=(",", ":")),
        )
        db.add(log_row)

        store.apply_reputation_updates(
            keys=rep["keys"],
            observed_risk=max(0.0, min(1.0, 1.0 - score)),
            decision=decision,
            reason=reason,
            challenge_outcome=challenge_outcome,
            now=now,
            half_life_hours=REPUTATION_HALF_LIFE_HOURS,
            blend=REPUTATION_BLEND,
        )

        db.commit()

        return VerifyResponse(
            score=score,
            is_bot=is_bot,
            reason=reason,
            confidence=confidence,
            risk_tier=risk_tier,
            recommended_action=recommended_action,
            decision=decision,
            reputation_penalty=round(reputation_penalty, 3),
            challenge_required=challenge_required,
            challenge=challenge_descriptor,
            signals=[SignalDetail(**signal) for signal in signals],
        )
    except StateStoreError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail="state_store_unavailable") from exc


@app.get("/v1/stats", response_model=StatsResponse)
def stats(db: Session = Depends(get_db)) -> StatsResponse:
    total_requests = int(db.query(func.count(RequestLog.id)).scalar() or 0)
    blocked_count = int(
        db.query(func.count(RequestLog.id))
        .filter(RequestLog.policy_decision == "block")
        .scalar()
        or 0
    )
    avg_threat_score = float(db.query(func.avg(RequestLog.score)).scalar() or 0.0)
    avg_confidence = float(db.query(func.avg(RequestLog.confidence)).scalar() or 0.0)

    recent_rows = (
        db.query(RequestLog).order_by(RequestLog.created_at.desc(), RequestLog.id.desc()).limit(10).all()
    )
    recent_logs = [
        RecentLog(
            id=row.id,
            ip=row.ip,
            score=round(float(row.score), 3),
            is_bot=bool(row.is_bot),
            reason=row.reason,
            confidence=round(float(row.confidence or 0.0), 3),
            risk_tier=row.risk_tier or "low",
            action=row.action or "allow",
            policy_decision=row.policy_decision or (row.action or "allow"),
            challenge_outcome=row.challenge_outcome,
            reputation_penalty=round(float(row.reputation_penalty or 0.0), 3),
            session_id=row.session_id,
            fingerprint_hash=row.fingerprint_hash,
            created_at=_as_utc(row.created_at),
        )
        for row in recent_rows
    ]

    window_end = datetime.now(timezone.utc).replace(second=0, microsecond=0, tzinfo=None)
    window_start = window_end - timedelta(minutes=29)

    buckets = {}
    for i in range(30):
        dt = window_start + timedelta(minutes=i)
        key = dt.strftime("%Y-%m-%dT%H:%M:00Z")
        buckets[key] = {"bucket": key, "traffic": 0, "blocked": 0, "avg_score": 0.0}

    bucket_expr = func.strftime("%Y-%m-%dT%H:%M:00Z", RequestLog.created_at).label("bucket")
    blocked_expr = func.sum(case((RequestLog.policy_decision == "block", 1), else_=0)).label("blocked")
    traffic_expr = func.count(RequestLog.id).label("traffic")
    avg_score_expr = func.avg(RequestLog.score).label("avg_score")

    rows = (
        db.query(bucket_expr, traffic_expr, blocked_expr, avg_score_expr)
        .filter(
            RequestLog.created_at >= window_start,
            RequestLog.created_at < window_end + timedelta(minutes=1),
        )
        .group_by(bucket_expr)
        .order_by(bucket_expr.asc())
        .all()
    )

    for row in rows:
        bucket = str(row.bucket)
        if bucket in buckets:
            buckets[bucket]["traffic"] = int(row.traffic or 0)
            buckets[bucket]["blocked"] = int(row.blocked or 0)
            buckets[bucket]["avg_score"] = round(float(row.avg_score or 0.0), 3)

    timeseries = [TimeseriesPoint(**point) for point in buckets.values()]

    reason_rows = (
        db.query(RequestLog.reason, func.count(RequestLog.id).label("count"))
        .group_by(RequestLog.reason)
        .order_by(func.count(RequestLog.id).desc())
        .limit(8)
        .all()
    )
    reason_breakdown = [ReasonCount(reason=str(row.reason), count=int(row.count or 0)) for row in reason_rows]

    band_row = db.query(
        func.sum(case((RequestLog.score < 0.25, 1), else_=0)).label("critical"),
        func.sum(case((((RequestLog.score >= 0.25) & (RequestLog.score < 0.5)), 1), else_=0)).label("high"),
        func.sum(case((((RequestLog.score >= 0.5) & (RequestLog.score < 0.7)), 1), else_=0)).label("medium"),
        func.sum(case((RequestLog.score >= 0.7, 1), else_=0)).label("low"),
    ).one()

    risk_bands = RiskBands(
        critical=int(band_row.critical or 0),
        high=int(band_row.high or 0),
        medium=int(band_row.medium or 0),
        low=int(band_row.low or 0),
    )

    policy_row = db.query(
        func.sum(case((RequestLog.policy_decision == "allow", 1), else_=0)).label("allow"),
        func.sum(case((RequestLog.policy_decision == "challenge", 1), else_=0)).label("challenge"),
        func.sum(case((RequestLog.policy_decision == "block", 1), else_=0)).label("block"),
    ).one()

    policy_counts = PolicyCounts(
        allow=int(policy_row.allow or 0),
        challenge=int(policy_row.challenge or 0),
        block=int(policy_row.block or 0),
    )

    try:
        challenge_counts = _state_store().get_challenge_stats()
    except (HTTPException, StateStoreError) as exc:
        raise HTTPException(status_code=503, detail="state_store_unavailable") from exc

    challenge_stats = ChallengeStats(
        issued=int(challenge_counts.get("issued", 0)),
        solved=int(challenge_counts.get("solved", 0)),
        expired=int(challenge_counts.get("expired", 0)),
        failed=int(challenge_counts.get("failed", 0)),
    )

    return StatsResponse(
        total_requests=total_requests,
        blocked_count=blocked_count,
        avg_threat_score=round(avg_threat_score, 3),
        avg_confidence=round(avg_confidence, 3),
        recent_logs=recent_logs,
        timeseries=timeseries,
        reason_breakdown=reason_breakdown,
        risk_bands=risk_bands,
        policy_counts=policy_counts,
        challenge_stats=challenge_stats,
    )


# --- New imports for health/export endpoints -----------------------------------
import io as _io_module
import csv as csv_module
import time as time_module
import sqlalchemy as _sqlalchemy_module

_APP_START_TIME = time_module.monotonic()


@app.get("/v1/health")
def health_check():
    """Public health check endpoint – no authentication required."""
    db_status = "ok"
    redis_status = "ok"
    redis_latency_ms = None

    try:
        with SessionLocal() as _hdb:
            _hdb.execute(_sqlalchemy_module.text("SELECT 1"))
    except Exception:
        db_status = "error"

    try:
        _hstore = STATE_STORE
        if _hstore is not None:
            _t0 = time_module.monotonic()
            _hstore._redis.ping()
            redis_latency_ms = round((time_module.monotonic() - _t0) * 1000, 2)
        else:
            redis_status = "unavailable"
    except Exception:
        redis_status = "error"

    uptime_seconds = round(time_module.monotonic() - _APP_START_TIME)
    overall = "ok" if db_status == "ok" and redis_status in ("ok", "unavailable") else "degraded"

    return JSONResponse(content={
        "status": overall,
        "db": db_status,
        "redis": redis_status,
        "redis_latency_ms": redis_latency_ms,
        "uptime_seconds": uptime_seconds,
    })


@app.get("/v1/stats/top-ips")
def top_ips(
    request: Request,
    limit: int = Query(default=10, ge=1, le=50),
    window_minutes: int = Query(default=60, ge=1, le=1440),
    db: Session = Depends(get_db),
):
    """Return the top IPs by request count within the given time window."""
    store = _state_store()
    ip = _extract_ip(request)
    _require_admin_scope(request, scope="read_stats", store=store, ip=ip)

    window_start = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=window_minutes)

    rows = (
        db.query(
            RequestLog.ip,
            func.count(RequestLog.id).label("requests"),
            func.sum(case((RequestLog.policy_decision == "block", 1), else_=0)).label("blocks"),
            func.avg(RequestLog.score).label("avg_score"),
        )
        .filter(RequestLog.created_at >= window_start)
        .group_by(RequestLog.ip)
        .order_by(func.count(RequestLog.id).desc())
        .limit(limit)
        .all()
    )

    result = []
    for row in rows:
        req_count = int(row.requests or 0)
        blk_count = int(row.blocks or 0)
        avg_s = float(row.avg_score or 0.0)
        block_rate = round((blk_count / req_count * 100) if req_count > 0 else 0.0, 1)
        risk = "low"
        if avg_s < 0.25:
            risk = "critical"
        elif avg_s < 0.5:
            risk = "high"
        elif avg_s < 0.7:
            risk = "medium"
        result.append({
            "ip": str(row.ip),
            "requests": req_count,
            "blocks": blk_count,
            "block_rate_pct": block_rate,
            "avg_score": round(avg_s, 3),
            "risk_tier": risk,
        })

    return JSONResponse(content={"window_minutes": window_minutes, "top_ips": result})


@app.get("/v1/stats/export")
def export_stats_csv(
    request: Request,
    limit: int = Query(default=500, ge=1, le=1000),
    window_minutes: int = Query(default=1440, ge=1, le=43200),
    db: Session = Depends(get_db),
):
    """Export recent request logs as a CSV file."""
    store = _state_store()
    ip = _extract_ip(request)
    _require_admin_scope(request, scope="read_stats", store=store, ip=ip)

    window_start = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=window_minutes)

    rows = (
        db.query(RequestLog)
        .filter(RequestLog.created_at >= window_start)
        .order_by(RequestLog.created_at.desc(), RequestLog.id.desc())
        .limit(limit)
        .all()
    )

    output = _io_module.StringIO()
    writer = csv_module.writer(output)
    writer.writerow([
        "id", "ip", "score", "is_bot", "reason", "confidence", "risk_tier",
        "action", "policy_decision", "challenge_outcome", "reputation_penalty",
        "session_id", "fingerprint_hash", "created_at",
    ])
    for row in rows:
        writer.writerow([
            row.id, row.ip,
            round(float(row.score), 4),
            int(bool(row.is_bot)),
            row.reason or "",
            round(float(row.confidence or 0.0), 4),
            row.risk_tier or "", row.action or "", row.policy_decision or "",
            row.challenge_outcome or "",
            round(float(row.reputation_penalty or 0.0), 4),
            row.session_id or "", row.fingerprint_hash or "",
            _isoformat_z(_as_utc(row.created_at)) if row.created_at else "",
        ])

    csv_content = output.getvalue()
    output.close()

    return Response(
        content=csv_content.encode("utf-8"),
        media_type="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=oculus-logs-export.csv",
            "Cache-Control": "no-store",
        },
    )

import urllib.request as _urllib_request

# --- Webhook helpers ------------------------------------------------------------


def _load_webhook_config() -> dict[str, Any] | None:
    """Read webhook config from the DB. Returns parsed dict or None."""
    try:
        with SessionLocal() as db:
            row = db.query(SecuritySetting).filter(SecuritySetting.key == WEBHOOK_CONFIG_DB_KEY).one_or_none()
            if row is None:
                return None
            parsed = json.loads(str(row.value or "{}"))
            if not isinstance(parsed, dict):
                return None
            return parsed
    except Exception:
        return None


def _save_webhook_config(config: dict[str, Any]) -> None:
    """Write webhook config to the DB."""
    payload = json.dumps(config, sort_keys=True, separators=(",", ":"))
    now = _now_naive_utc()
    with SessionLocal() as db:
        row = db.query(SecuritySetting).filter(SecuritySetting.key == WEBHOOK_CONFIG_DB_KEY).one_or_none()
        if row is None:
            row = SecuritySetting(key=WEBHOOK_CONFIG_DB_KEY, value=payload, updated_at=now)
            db.add(row)
        else:
            row.value = payload
            row.updated_at = now
        db.commit()


def _webhook_config_response(config: dict[str, Any] | None) -> WebhookConfigResponse | None:
    if config is None:
        return None
    return WebhookConfigResponse(
        url=str(config.get("url") or ""),
        events=list(config.get("events") or []),
        enabled=bool(config.get("enabled", False)),
        has_secret=bool(config.get("hmac_secret")),
    )


def _dispatch_webhook_sync(
    *,
    url: str,
    event_type: str,
    payload: dict[str, Any],
    hmac_secret: str | None = None,
) -> tuple[bool, int | None, str | None]:
    """Fire-and-forget webhook delivery (synchronous). Returns (success, status_code, error)."""
    try:
        body = json.dumps({
            "event_type": event_type,
            "ts": _isoformat_z(datetime.now(timezone.utc)),
            "data": payload,
        }, separators=(",", ":"), sort_keys=True).encode("utf-8")

        headers = {"Content-Type": "application/json", "User-Agent": "Oculus-Webhook/1.0"}
        if hmac_secret:
            sig = hmac.new(hmac_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-Oculus-Signature"] = f"sha256={sig}"

        req = _urllib_request.Request(url, data=body, headers=headers, method="POST")
        with _urllib_request.urlopen(req, timeout=WEBHOOK_DISPATCH_TIMEOUT_SECONDS) as resp:
            return True, resp.status, None
    except Exception as exc:
        return False, None, str(exc)[:200]


def _maybe_dispatch_webhook(event_type: str, details: dict[str, Any]) -> None:
    """Check if webhook is configured for this event and dispatch if so."""
    config = _load_webhook_config()
    if not config or not config.get("enabled"):
        return
    events = config.get("events") or []
    if event_type not in events:
        return
    url = str(config.get("url") or "").strip()
    if not url:
        return
    hmac_secret = str(config.get("hmac_secret") or "").strip() or None

    # Fire in a background thread to avoid slowing down the request
    Thread(
        target=_dispatch_webhook_sync,
        kwargs={"url": url, "event_type": event_type, "payload": details, "hmac_secret": hmac_secret},
        daemon=True,
    ).start()


# --- CAPTCHA helpers ------------------------------------------------------------


def _load_captcha_config() -> dict[str, Any] | None:
    """Read CAPTCHA config from the DB."""
    try:
        with SessionLocal() as db:
            row = db.query(SecuritySetting).filter(SecuritySetting.key == CAPTCHA_CONFIG_DB_KEY).one_or_none()
            if row is None:
                return None
            parsed = json.loads(str(row.value or "{}"))
            if not isinstance(parsed, dict):
                return None
            return parsed
    except Exception:
        return None


def _save_captcha_config(config: dict[str, Any]) -> None:
    """Write CAPTCHA config to the DB."""
    payload = json.dumps(config, sort_keys=True, separators=(",", ":"))
    now = _now_naive_utc()
    with SessionLocal() as db:
        row = db.query(SecuritySetting).filter(SecuritySetting.key == CAPTCHA_CONFIG_DB_KEY).one_or_none()
        if row is None:
            row = SecuritySetting(key=CAPTCHA_CONFIG_DB_KEY, value=payload, updated_at=now)
            db.add(row)
        else:
            row.value = payload
            row.updated_at = now
        db.commit()


def _captcha_config_response(config: dict[str, Any] | None) -> CaptchaConfigResponse | None:
    if config is None:
        return None
    return CaptchaConfigResponse(
        provider=str(config.get("provider") or "turnstile"),
        site_key=str(config.get("site_key") or ""),
        enabled=bool(config.get("enabled", False)),
        has_secret_key=bool(config.get("secret_key")),
    )


def _validate_turnstile_token(secret_key: str, token: str, ip: str | None = None) -> tuple[bool, str | None]:
    """Server-side Turnstile token validation."""
    try:
        form_data = {
            "secret": secret_key,
            "response": token,
        }
        if ip:
            form_data["remoteip"] = ip

        encoded = "&".join(f"{k}={v}" for k, v in form_data.items()).encode("utf-8")
        req = _urllib_request.Request(
            TURNSTILE_VERIFY_URL,
            data=encoded,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with _urllib_request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            if result.get("success"):
                return True, None
            errors = result.get("error-codes", [])
            return False, ", ".join(str(e) for e in errors) if errors else "validation_failed"
    except Exception as exc:
        return False, str(exc)[:200]


# --- Webhook endpoints ----------------------------------------------------------


@app.get("/v1/settings/webhook")
def get_webhook_config(request: Request) -> dict:
    store = _state_store()
    ip = _extract_ip(request)
    _require_admin_scope(request, scope="manage_policy", store=store, ip=ip)
    config = _load_webhook_config()
    if config is None:
        return {"url": "", "events": [], "enabled": False, "has_secret": False}
    resp = _webhook_config_response(config)
    return resp.model_dump() if resp else {"url": "", "events": [], "enabled": False, "has_secret": False}


@app.post("/v1/settings/webhook")
def set_webhook_config(body: WebhookConfigRequest, request: Request) -> dict:
    store = _state_store()
    ip = _extract_ip(request)
    _require_admin_scope(request, scope="manage_policy", store=store, ip=ip)

    # Validate events
    valid_events = [e for e in body.events if e in WEBHOOK_SUPPORTED_EVENTS]
    if not valid_events:
        raise HTTPException(status_code=400, detail="no_valid_events")

    # Load existing to preserve HMAC secret if not updated
    existing = _load_webhook_config() or {}
    config: dict[str, Any] = {
        "url": str(body.url).strip(),
        "events": valid_events,
        "enabled": body.enabled,
        "hmac_secret": (
            str(body.hmac_secret).strip()
            if body.hmac_secret is not None
            else str(existing.get("hmac_secret") or "")
        ),
    }
    _save_webhook_config(config)

    _audit_security(
        store,
        event_type="webhook_config_updated",
        outcome="ok",
        ip=ip,
        details={"events": valid_events, "enabled": body.enabled},
    )

    resp = _webhook_config_response(config)
    return resp.model_dump() if resp else {}


@app.post("/v1/settings/webhook/test", response_model=WebhookTestResponse)
def test_webhook(request: Request) -> WebhookTestResponse:
    store = _state_store()
    ip = _extract_ip(request)
    _require_admin_scope(request, scope="manage_policy", store=store, ip=ip)

    config = _load_webhook_config()
    if not config or not config.get("url"):
        raise HTTPException(status_code=400, detail="webhook_not_configured")

    success, status_code, error = _dispatch_webhook_sync(
        url=str(config["url"]),
        event_type="webhook_test",
        payload={"message": "Test webhook from Oculus Bot Defense", "ts": _isoformat_z(datetime.now(timezone.utc))},
        hmac_secret=str(config.get("hmac_secret") or "") or None,
    )

    return WebhookTestResponse(success=success, status_code=status_code, error=error)


# --- CAPTCHA endpoints ----------------------------------------------------------


@app.get("/v1/settings/captcha")
def get_captcha_config(request: Request) -> dict:
    store = _state_store()
    ip = _extract_ip(request)
    _require_admin_scope(request, scope="manage_policy", store=store, ip=ip)
    config = _load_captcha_config()
    if config is None:
        return {"provider": "turnstile", "site_key": "", "enabled": False, "has_secret_key": False}
    resp = _captcha_config_response(config)
    return resp.model_dump() if resp else {"provider": "turnstile", "site_key": "", "enabled": False, "has_secret_key": False}


@app.post("/v1/settings/captcha")
def set_captcha_config(body: CaptchaConfigRequest, request: Request) -> dict:
    store = _state_store()
    ip = _extract_ip(request)
    _require_admin_scope(request, scope="manage_policy", store=store, ip=ip)

    provider = str(body.provider).strip().lower()
    if provider not in CAPTCHA_SUPPORTED_PROVIDERS:
        raise HTTPException(status_code=400, detail="unsupported_captcha_provider")

    config: dict[str, Any] = {
        "provider": provider,
        "site_key": str(body.site_key).strip(),
        "secret_key": str(body.secret_key).strip(),
        "enabled": body.enabled,
    }
    _save_captcha_config(config)

    _audit_security(
        store,
        event_type="captcha_config_updated",
        outcome="ok",
        ip=ip,
        details={"provider": provider, "enabled": body.enabled},
    )

    resp = _captcha_config_response(config)
    return resp.model_dump() if resp else {}


@app.post("/v1/captcha/validate", response_model=CaptchaValidateResponse)
def captcha_validate(body: CaptchaValidateRequest, request: Request) -> CaptchaValidateResponse:
    """Server-side CAPTCHA validation - no auth required (called from SDK)."""
    config = _load_captcha_config()
    if not config or not config.get("enabled"):
        raise HTTPException(status_code=400, detail="captcha_not_configured")

    provider = str(config.get("provider") or "turnstile")
    secret_key = str(config.get("secret_key") or "")
    if not secret_key:
        raise HTTPException(status_code=500, detail="captcha_secret_missing")

    client_ip = body.ip or _extract_ip(request)

    if provider == "turnstile":
        success, error = _validate_turnstile_token(secret_key, body.token, client_ip)
        return CaptchaValidateResponse(success=success, provider=provider, error=error)

    raise HTTPException(status_code=400, detail="unsupported_captcha_provider")


# --- Dashboard sync (consolidated) ----------------------------------------------


@app.get("/v1/dashboard/sync", response_model=DashboardSyncResponse)
def dashboard_sync(
    request: Request,
    window_minutes: int = Query(default=60, ge=1, le=1440),
    top_ips_limit: int = Query(default=15, ge=1, le=50),
    audit_limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> DashboardSyncResponse:
    ip = _extract_ip(request)
    store = _state_store()

    # Try to authorize with manage_policy scope indicating a full admin
    is_manage_admin = False
    try:
        _require_admin_scope(request, scope="manage_policy", store=store, ip=ip)
        is_manage_admin = True
    except HTTPException:
        # Fall back to read_stats scope
        _require_admin_scope(request, scope="read_stats", store=store, ip=ip)

    response_data = DashboardSyncResponse()

    # 1. Health
    response_data.health = health_check().body
    try:
        response_data.health = json.loads(response_data.health)
    except:
        pass

    # 2. Stats
    response_data.stats = stats(db=db)

    # 3. Top IPs
    top_ips_resp = top_ips(request=request, limit=top_ips_limit, window_minutes=window_minutes, db=db)
    try:
        top_ips_content = json.loads(top_ips_resp.body)
        response_data.top_ips = top_ips_content.get("top_ips", [])
    except:
        response_data.top_ips = []

    # 4. Protected modules (Audit, Posture, Policies, Keys, Webhook, CAPTCHA)
    if is_manage_admin:
        try:
            response_data.audit = recent_audit(limit=audit_limit)
        except Exception as e:
            security_logger.error(f"Sync audit failed: {e}")
            
        try:
            response_data.posture = security_posture()
        except Exception as e:
            security_logger.error(f"Sync posture failed: {e}")
            
        try:
            response_data.policies = security_policy_list(include_disabled=True, db=db)
        except Exception as e:
            security_logger.error(f"Sync policies failed: {e}")
            
        try:
            response_data.keys = admin_key_inventory()
        except Exception as e:
            security_logger.error(f"Sync keys failed: {e}")

        try:
            response_data.webhook = _webhook_config_response(_load_webhook_config())
        except Exception as e:
            security_logger.error(f"Sync webhook failed: {e}")

        try:
            response_data.captcha = _captcha_config_response(_load_captcha_config())
        except Exception as e:
            security_logger.error(f"Sync captcha failed: {e}")

    return response_data

