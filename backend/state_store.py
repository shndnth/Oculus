from __future__ import annotations

import hashlib
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import redis
from redis.exceptions import RedisError


class StateStoreError(RuntimeError):
    pass


class RedisStateStore:
    def __init__(
        self,
        redis_url: str,
        *,
        namespace: str = "oculus",
        reputation_ttl_seconds: int = 30 * 24 * 60 * 60,
        challenge_retention_seconds: int = 60 * 60,
    ) -> None:
        self.redis_url = redis_url
        self.namespace = namespace
        self.reputation_ttl_seconds = max(3600, int(reputation_ttl_seconds))
        self.challenge_retention_seconds = max(300, int(challenge_retention_seconds))
        self.client = redis.Redis.from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=1.5,
            socket_timeout=1.5,
            health_check_interval=30,
        )
        self._unlock_script = self.client.register_script(
            """
            if redis.call('get', KEYS[1]) == ARGV[1] then
              return redis.call('del', KEYS[1])
            else
              return 0
            end
            """
        )

    def ping(self) -> bool:
        try:
            return bool(self.client.ping())
        except RedisError as exc:
            raise StateStoreError("redis_unavailable") from exc

    def _k(self, *parts: str) -> str:
        return ":".join((self.namespace, *parts))

    def _rep_key(self, key_type: str, key_value: str) -> str:
        value_hash = hashlib.sha256(key_value.encode("utf-8")).hexdigest()
        return self._k("rep", key_type, value_hash)

    def _challenge_key(self, challenge_id: str) -> str:
        return self._k("challenge", challenge_id)

    def _challenge_lock_key(self, challenge_id: str) -> str:
        return self._k("lock", "challenge", challenge_id)

    def _challenge_metrics_key(self) -> str:
        return self._k("metrics", "challenge")

    def _audit_list_key(self) -> str:
        return self._k("audit", "events")

    def _safe_int(self, value: Any, default: int = 0) -> int:
        try:
            if value is None or value == "":
                return default
            return int(float(value))
        except (TypeError, ValueError):
            return default

    def _safe_float(self, value: Any, default: float = 0.0) -> float:
        try:
            if value is None or value == "":
                return default
            return float(value)
        except (TypeError, ValueError):
            return default

    def _utc_ts(self, value: datetime | None = None) -> int:
        dt = value or datetime.now(timezone.utc)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return int(dt.timestamp())

    def _decay_score(self, score: float, last_seen_ts: int, now_ts: int, half_life_hours: float) -> float:
        if score <= 0:
            return 0.0
        delta_seconds = max(0, now_ts - last_seen_ts)
        delta_hours = delta_seconds / 3600.0
        decay_factor = 0.5 ** (delta_hours / max(1e-6, half_life_hours))
        return max(0.0, min(1.0, score * decay_factor))

    def _acquire_lock(self, lock_key: str, ttl_ms: int = 2000, wait_seconds: float = 0.9) -> str | None:
        token = uuid.uuid4().hex
        deadline = time.monotonic() + max(0.05, wait_seconds)

        try:
            while time.monotonic() < deadline:
                ok = self.client.set(lock_key, token, nx=True, px=max(250, ttl_ms))
                if ok:
                    return token
                time.sleep(0.02)
        except RedisError as exc:
            raise StateStoreError("redis_lock_failure") from exc

        return None

    def _release_lock(self, lock_key: str, token: str) -> None:
        try:
            self._unlock_script(keys=[lock_key], args=[token])
        except RedisError as exc:
            raise StateStoreError("redis_lock_release_failure") from exc

    def enforce_rate_limit(
        self,
        *,
        scope: str,
        identifier: str,
        limit: int,
        window_seconds: int,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        normalized_scope = (scope or "default").strip().lower().replace(" ", "_")
        identifier_hash = hashlib.sha256((identifier or "unknown").encode("utf-8")).hexdigest()[:24]
        limit = max(1, int(limit))
        window_seconds = max(1, int(window_seconds))

        now_ts = self._utc_ts(now)
        bucket = now_ts // window_seconds
        rate_key = self._k("rl", normalized_scope, identifier_hash, str(bucket))

        try:
            pipe = self.client.pipeline()
            pipe.incr(rate_key)
            pipe.ttl(rate_key)
            current_count, ttl = pipe.execute()

            if int(ttl) < 0:
                self.client.expire(rate_key, window_seconds + 5)
                ttl = window_seconds
        except RedisError as exc:
            raise StateStoreError("redis_rate_limit_failure") from exc

        current_count = int(current_count)
        reset_in_seconds = max(1, int(ttl) if int(ttl) > 0 else (window_seconds - (now_ts % window_seconds)))
        allowed = current_count <= limit
        remaining = max(0, limit - current_count)

        return {
            "allowed": allowed,
            "scope": normalized_scope,
            "count": current_count,
            "limit": limit,
            "remaining": remaining,
            "reset_in_seconds": reset_in_seconds,
            "window_seconds": window_seconds,
            "identifier_hash": identifier_hash,
        }

    def audit_event(
        self,
        *,
        event_type: str,
        outcome: str,
        ip: str,
        details: dict[str, Any] | None = None,
        keep_last: int = 1000,
    ) -> None:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event_type": (event_type or "unknown").strip(),
            "outcome": (outcome or "unknown").strip(),
            "ip": (ip or "unknown").strip(),
            "details": details or {},
        }

        try:
            key = self._audit_list_key()
            raw = json.dumps(payload, separators=(",", ":"))
            pipe = self.client.pipeline()
            pipe.lpush(key, raw)
            pipe.ltrim(key, 0, max(1, int(keep_last)) - 1)
            pipe.expire(key, 7 * 24 * 60 * 60)
            pipe.execute()
        except RedisError as exc:
            raise StateStoreError("redis_audit_failure") from exc

    def get_recent_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        try:
            rows = self.client.lrange(self._audit_list_key(), 0, limit - 1)
        except RedisError as exc:
            raise StateStoreError("redis_audit_failure") from exc

        events: list[dict[str, Any]] = []
        for row in rows:
            try:
                data = json.loads(row)
                if isinstance(data, dict):
                    events.append(data)
            except json.JSONDecodeError:
                continue
        return events

    def _telemetry_nonce_key(self, nonce_id: str) -> str:
        return self._k("telemetry_nonce", str(nonce_id))

    def _telemetry_nonce_lock_key(self, nonce_id: str) -> str:
        return self._k("lock", "telemetry_nonce", str(nonce_id))

    def create_telemetry_nonce(
        self,
        *,
        nonce_id: str,
        token_digest: str,
        ip: str,
        user_agent_hash: str,
        now: datetime,
        expires_at: datetime,
    ) -> None:
        nonce_token = str(nonce_id or "").strip()
        digest_token = str(token_digest or "").strip().lower()
        if not nonce_token or not digest_token:
            raise StateStoreError("invalid_telemetry_nonce")

        now_ts = self._utc_ts(now)
        exp_ts = self._utc_ts(expires_at)
        if exp_ts <= now_ts:
            exp_ts = now_ts + 1

        key = self._telemetry_nonce_key(nonce_token)
        ttl = max(60, int(exp_ts - now_ts) + 120)
        mapping = {
            "id": nonce_token,
            "token_digest": digest_token,
            "ip": str(ip or ""),
            "user_agent_hash": str(user_agent_hash or ""),
            "created_at": int(now_ts),
            "expires_at": int(exp_ts),
            "consumed_at": 0,
        }

        try:
            pipe = self.client.pipeline()
            pipe.hset(key, mapping=mapping)
            pipe.expire(key, ttl)
            pipe.execute()
        except RedisError as exc:
            raise StateStoreError("redis_telemetry_nonce_failure") from exc

    def consume_telemetry_nonce(
        self,
        *,
        nonce_id: str,
        token_digest: str,
        ip: str,
        user_agent_hash: str,
        now: datetime,
    ) -> tuple[bool, str]:
        nonce_token = str(nonce_id or "").strip()
        digest_token = str(token_digest or "").strip().lower()
        if not nonce_token or not digest_token:
            return False, "invalid_telemetry_nonce"

        lock_key = self._telemetry_nonce_lock_key(nonce_token)
        token = self._acquire_lock(lock_key)
        if not token:
            raise StateStoreError("telemetry_nonce_lock_timeout")

        try:
            key = self._telemetry_nonce_key(nonce_token)
            try:
                raw = self.client.hgetall(key)
            except RedisError as exc:
                raise StateStoreError("redis_telemetry_nonce_failure") from exc

            if not raw:
                return False, "telemetry_nonce_not_found"

            now_ts = self._utc_ts(now)
            expires_at = self._safe_int(raw.get("expires_at"), 0)
            consumed_at = self._safe_int(raw.get("consumed_at"), 0)

            if consumed_at > 0:
                return False, "telemetry_nonce_replayed"

            if expires_at <= now_ts:
                try:
                    self.client.delete(key)
                except RedisError as exc:
                    raise StateStoreError("redis_telemetry_nonce_failure") from exc
                return False, "telemetry_nonce_expired"

            expected_digest = str(raw.get("token_digest") or "").strip().lower()
            if expected_digest != digest_token:
                return False, "telemetry_nonce_mismatch"

            expected_ip = str(raw.get("ip") or "").strip()
            if expected_ip and expected_ip != str(ip or "").strip():
                return False, "telemetry_nonce_ip_mismatch"

            expected_ua_hash = str(raw.get("user_agent_hash") or "").strip()
            if expected_ua_hash and expected_ua_hash != str(user_agent_hash or "").strip():
                return False, "telemetry_nonce_ua_mismatch"

            try:
                self.client.delete(key)
            except RedisError as exc:
                raise StateStoreError("redis_telemetry_nonce_failure") from exc

            return True, "telemetry_nonce_valid"
        finally:
            self._release_lock(lock_key, token)

    def _admin_auth_fail_key(self, ip: str) -> str:
        ip_hash = hashlib.sha256((ip or "unknown").encode("utf-8")).hexdigest()[:24]
        return self._k("admin_auth", "fail", ip_hash)

    def _admin_auth_lock_key(self, ip: str) -> str:
        ip_hash = hashlib.sha256((ip or "unknown").encode("utf-8")).hexdigest()[:24]
        return self._k("admin_auth", "lock", ip_hash)

    def get_admin_auth_lock_seconds(self, ip: str) -> int:
        try:
            ttl = self.client.ttl(self._admin_auth_lock_key(ip))
        except RedisError as exc:
            raise StateStoreError("redis_auth_guard_failure") from exc

        return max(0, int(ttl) if ttl is not None and int(ttl) > 0 else 0)

    def record_admin_auth_failure(
        self,
        *,
        ip: str,
        max_failures: int,
        failure_window_seconds: int,
        lock_seconds: int,
    ) -> dict[str, Any]:
        max_failures = max(1, int(max_failures))
        failure_window_seconds = max(60, int(failure_window_seconds))
        lock_seconds = max(60, int(lock_seconds))

        fail_key = self._admin_auth_fail_key(ip)
        lock_key = self._admin_auth_lock_key(ip)

        try:
            lock_ttl = self.client.ttl(lock_key)
            if lock_ttl is not None and int(lock_ttl) > 0:
                failures = self._safe_int(self.client.get(fail_key), 0)
                return {
                    "locked": True,
                    "newly_locked": False,
                    "failures": failures,
                    "lock_remaining_seconds": int(lock_ttl),
                }

            pipe = self.client.pipeline()
            pipe.incr(fail_key)
            pipe.ttl(fail_key)
            failures_raw, ttl_raw = pipe.execute()

            failures = max(0, self._safe_int(failures_raw, 0))
            ttl = self._safe_int(ttl_raw, 0)
            if ttl <= 0:
                self.client.expire(fail_key, failure_window_seconds)
                ttl = failure_window_seconds

            if failures >= max_failures:
                pipe = self.client.pipeline()
                pipe.set(lock_key, "1", ex=lock_seconds)
                pipe.delete(fail_key)
                pipe.execute()
                return {
                    "locked": True,
                    "newly_locked": True,
                    "failures": failures,
                    "lock_remaining_seconds": lock_seconds,
                }

            return {
                "locked": False,
                "newly_locked": False,
                "failures": failures,
                "window_remaining_seconds": ttl,
            }
        except RedisError as exc:
            raise StateStoreError("redis_auth_guard_failure") from exc

    def clear_admin_auth_failures(self, ip: str) -> None:
        try:
            self.client.delete(self._admin_auth_fail_key(ip))
        except RedisError as exc:
            raise StateStoreError("redis_auth_guard_failure") from exc

    def _parse_challenge(self, challenge_id: str, data: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(data.get("id") or challenge_id),
            "created_at": self._safe_int(data.get("created_at"), 0),
            "expires_at": self._safe_int(data.get("expires_at"), 0),
            "solved_at": self._safe_int(data.get("solved_at"), 0),
            "consumed_at": self._safe_int(data.get("consumed_at"), 0),
            "status": str(data.get("status") or "pending"),
            "ip": str(data.get("ip") or ""),
            "fingerprint_hash": str(data.get("fingerprint_hash") or ""),
            "difficulty": max(1, self._safe_int(data.get("difficulty"), 3)),
            "attempts": max(0, self._safe_int(data.get("attempts"), 0)),
            "last_error": str(data.get("last_error") or ""),
            "proof_hash": str(data.get("proof_hash") or ""),
        }

    def _save_challenge(self, state: dict[str, Any], now_ts: int) -> None:
        key = self._challenge_key(str(state["id"]))
        ttl = max(60, int(max(state.get("expires_at", now_ts), now_ts) - now_ts) + self.challenge_retention_seconds)
        mapping = {
            "id": str(state["id"]),
            "created_at": int(state.get("created_at", now_ts)),
            "expires_at": int(state.get("expires_at", now_ts + 120)),
            "solved_at": int(state.get("solved_at", 0)),
            "consumed_at": int(state.get("consumed_at", 0)),
            "status": str(state.get("status") or "pending"),
            "ip": str(state.get("ip") or ""),
            "fingerprint_hash": str(state.get("fingerprint_hash") or ""),
            "difficulty": max(1, int(state.get("difficulty") or 1)),
            "attempts": max(0, int(state.get("attempts") or 0)),
            "last_error": str(state.get("last_error") or ""),
            "proof_hash": str(state.get("proof_hash") or ""),
        }

        try:
            pipe = self.client.pipeline()
            pipe.hset(key, mapping=mapping)
            pipe.expire(key, ttl)
            pipe.execute()
        except RedisError as exc:
            raise StateStoreError("redis_write_failure") from exc

    def _incr_challenge_metric(self, field: str, value: int = 1) -> None:
        try:
            self.client.hincrby(self._challenge_metrics_key(), field, int(value))
        except RedisError as exc:
            raise StateStoreError("redis_metric_failure") from exc

    def create_challenge(
        self,
        *,
        challenge_id: str,
        ip: str,
        fingerprint_hash: str,
        difficulty: int,
        now: datetime,
        expires_at: datetime,
    ) -> None:
        now_ts = self._utc_ts(now)
        expires_ts = self._utc_ts(expires_at)
        state = {
            "id": challenge_id,
            "created_at": now_ts,
            "expires_at": max(now_ts + 1, expires_ts),
            "solved_at": 0,
            "consumed_at": 0,
            "status": "pending",
            "ip": ip,
            "fingerprint_hash": fingerprint_hash,
            "difficulty": max(1, int(difficulty)),
            "attempts": 0,
            "last_error": "",
            "proof_hash": "",
        }
        self._save_challenge(state, now_ts)
        self._incr_challenge_metric("issued", 1)

    def get_challenge(self, challenge_id: str) -> dict[str, Any] | None:
        try:
            raw = self.client.hgetall(self._challenge_key(challenge_id))
        except RedisError as exc:
            raise StateStoreError("redis_read_failure") from exc

        if not raw:
            return None
        return self._parse_challenge(challenge_id, raw)

    def _mark_expired_if_needed(self, state: dict[str, Any], now_ts: int) -> bool:
        if state["expires_at"] <= now_ts and state["status"] in {"pending", "solved"}:
            state["status"] = "expired"
            state["last_error"] = "challenge_expired"
            return True
        return False

    def _apply_error(self, state: dict[str, Any], error_code: str) -> tuple[bool, bool]:
        state["attempts"] = int(state.get("attempts", 0)) + 1
        previous_status = str(state.get("status") or "pending")
        state["last_error"] = error_code

        became_failed = False
        if state["attempts"] >= 5 and previous_status not in {"consumed", "expired", "failed"}:
            state["status"] = "failed"
            became_failed = True

        return previous_status != state.get("status"), became_failed

    def record_challenge_error(self, challenge_id: str, error_code: str) -> bool:
        lock_key = self._challenge_lock_key(challenge_id)
        token = self._acquire_lock(lock_key)
        if not token:
            raise StateStoreError("challenge_lock_timeout")

        try:
            state = self.get_challenge(challenge_id)
            if not state:
                return False

            now_ts = self._utc_ts()
            expired_transition = self._mark_expired_if_needed(state, now_ts)

            failed_transition = False
            if state["status"] not in {"expired", "consumed"}:
                _, failed_transition = self._apply_error(state, error_code)
            else:
                state["last_error"] = error_code

            self._save_challenge(state, now_ts)

            if expired_transition:
                self._incr_challenge_metric("expired", 1)
            if failed_transition:
                self._incr_challenge_metric("failed", 1)

            return True
        finally:
            self._release_lock(lock_key, token)

    def consume_challenge_proof(
        self,
        *,
        challenge_id: str,
        nonce_raw: int | str | None,
        ip: str,
        fingerprint_hash: str,
        consume: bool,
    ) -> tuple[bool, str, dict[str, Any] | None]:
        lock_key = self._challenge_lock_key(challenge_id)
        token = self._acquire_lock(lock_key)
        if not token:
            raise StateStoreError("challenge_lock_timeout")

        try:
            state = self.get_challenge(challenge_id)
            if not state:
                return False, "challenge_not_found", None

            now_ts = self._utc_ts()
            expired_transition = self._mark_expired_if_needed(state, now_ts)
            if expired_transition:
                self._save_challenge(state, now_ts)
                self._incr_challenge_metric("expired", 1)
                return False, "challenge_expired", state

            status = str(state.get("status") or "pending")
            if status == "expired":
                return False, "challenge_expired", state
            if status == "failed":
                return False, "challenge_failed", state
            if status == "consumed" or (consume and int(state.get("consumed_at", 0)) > 0):
                return False, "challenge_already_used", state

            if state.get("ip") and state["ip"] != ip:
                _, failed_transition = self._apply_error(state, "ip_mismatch")
                self._save_challenge(state, now_ts)
                if failed_transition:
                    self._incr_challenge_metric("failed", 1)
                return False, "challenge_context_mismatch", state

            if state.get("fingerprint_hash") and fingerprint_hash and state["fingerprint_hash"] != fingerprint_hash:
                _, failed_transition = self._apply_error(state, "fingerprint_mismatch")
                self._save_challenge(state, now_ts)
                if failed_transition:
                    self._incr_challenge_metric("failed", 1)
                return False, "challenge_context_mismatch", state

            try:
                nonce = int(nonce_raw) if nonce_raw is not None else None
            except (TypeError, ValueError):
                nonce = None
            if nonce is None or nonce < 0:
                _, failed_transition = self._apply_error(state, "invalid_nonce_format")
                self._save_challenge(state, now_ts)
                if failed_transition:
                    self._incr_challenge_metric("failed", 1)
                return False, "invalid_nonce", state

            state["attempts"] = int(state.get("attempts", 0)) + 1
            proof_hash = hashlib.sha256(f"{challenge_id}:{nonce}".encode("utf-8")).hexdigest()
            required_prefix = "0" * max(1, int(state.get("difficulty", 1)))

            existing_proof = str(state.get("proof_hash") or "")
            if existing_proof and existing_proof != proof_hash:
                _, failed_transition = self._apply_error(state, "proof_mismatch")
                self._save_challenge(state, now_ts)
                if failed_transition:
                    self._incr_challenge_metric("failed", 1)
                return False, "challenge_proof_mismatch", state

            if not proof_hash.startswith(required_prefix):
                _, failed_transition = self._apply_error(state, "invalid_nonce")
                self._save_challenge(state, now_ts)
                if failed_transition:
                    self._incr_challenge_metric("failed", 1)
                return False, "invalid_challenge_proof", state

            solved_transition = False
            if not existing_proof:
                state["proof_hash"] = proof_hash

            if int(state.get("solved_at", 0)) <= 0:
                state["solved_at"] = now_ts
                solved_transition = True

            state["last_error"] = ""

            if consume:
                state["status"] = "consumed"
                state["consumed_at"] = now_ts
                message = "challenge_passed"
            else:
                if state.get("status") == "solved":
                    message = "challenge_already_solved"
                else:
                    state["status"] = "solved"
                    message = "challenge_passed"

            self._save_challenge(state, now_ts)
            if solved_transition:
                self._incr_challenge_metric("solved", 1)

            return True, message, state
        finally:
            self._release_lock(lock_key, token)

    def get_challenge_stats(self) -> dict[str, int]:
        try:
            raw = self.client.hmget(self._challenge_metrics_key(), ["issued", "solved", "expired", "failed"])
        except RedisError as exc:
            raise StateStoreError("redis_metric_failure") from exc

        issued, solved, expired, failed = raw if raw else (0, 0, 0, 0)
        return {
            "issued": max(0, self._safe_int(issued, 0)),
            "solved": max(0, self._safe_int(solved, 0)),
            "expired": max(0, self._safe_int(expired, 0)),
            "failed": max(0, self._safe_int(failed, 0)),
        }

    def read_reputation_context(
        self,
        *,
        ip: str,
        fingerprint_hash: str,
        session_id: str | None,
        now: datetime,
        half_life_hours: float,
        max_penalty: float,
    ) -> dict[str, Any]:
        weights = {
            "ip": 0.25,
            "fingerprint": 0.60,
            "session": 0.15,
        }

        keys: list[tuple[str, str]] = [("ip", ip)]
        if fingerprint_hash:
            keys.append(("fingerprint", fingerprint_hash))
        if session_id:
            keys.append(("session", session_id))

        now_ts = self._utc_ts(now)
        weighted_penalty = 0.0
        blocked = False
        block_until_ts = 0

        try:
            pipe = self.client.pipeline()
            rep_keys = []
            for key_type, key_value in keys:
                rep_key = self._rep_key(key_type, key_value)
                rep_keys.append((key_type, rep_key))
                pipe.hgetall(rep_key)
            results = pipe.execute()
        except RedisError as exc:
            raise StateStoreError("redis_read_failure") from exc

        for idx, raw in enumerate(results):
            if not raw:
                continue

            key_type, _ = rep_keys[idx]
            risk_score = self._safe_float(raw.get("risk_score"), 0.0)
            last_seen_ts = self._safe_int(raw.get("last_seen"), now_ts)
            decayed = self._decay_score(risk_score, last_seen_ts, now_ts, half_life_hours)
            weighted_penalty += decayed * weights.get(key_type, 0.0)

            candidate_block_until = self._safe_int(raw.get("block_until"), 0)
            if candidate_block_until > now_ts:
                blocked = True
                block_until_ts = max(block_until_ts, candidate_block_until)

        block_until = None
        if block_until_ts > 0:
            block_until = datetime.fromtimestamp(block_until_ts, tz=timezone.utc).replace(tzinfo=None)

        return {
            "penalty": round(min(max_penalty, weighted_penalty), 3),
            "blocked": blocked,
            "block_until": block_until,
            "keys": keys,
        }

    def apply_reputation_updates(
        self,
        *,
        keys: list[tuple[str, str]],
        observed_risk: float,
        decision: str,
        reason: str,
        challenge_outcome: str | None,
        now: datetime,
        half_life_hours: float,
        blend: float,
    ) -> None:
        observed_risk = max(0.0, min(1.0, observed_risk))
        now_ts = self._utc_ts(now)

        try:
            pipe = self.client.pipeline()
            rep_keys: list[tuple[str, str, str]] = []
            for key_type, key_value in keys:
                if not key_value:
                    continue
                rep_key = self._rep_key(key_type, key_value)
                rep_keys.append((key_type, key_value, rep_key))
                pipe.hgetall(rep_key)
            existing = pipe.execute()
        except RedisError as exc:
            raise StateStoreError("redis_read_failure") from exc

        write_pipe = self.client.pipeline()

        for idx, entry in enumerate(rep_keys):
            _, _, rep_key = entry
            raw = existing[idx] if idx < len(existing) else {}
            raw = raw or {}

            current_score = self._decay_score(
                self._safe_float(raw.get("risk_score"), 0.0),
                self._safe_int(raw.get("last_seen"), now_ts),
                now_ts,
                half_life_hours,
            )

            decision_boost = 0.0
            if decision == "block":
                decision_boost += 0.25
            elif decision == "challenge":
                decision_boost += 0.08

            if challenge_outcome == "failed":
                decision_boost += 0.20
            elif challenge_outcome == "passed":
                decision_boost -= 0.20

            target = max(0.0, min(1.0, observed_risk + decision_boost))
            new_score = ((1.0 - blend) * current_score) + (blend * target)
            new_score = max(0.0, min(1.0, new_score))

            total_events = self._safe_int(raw.get("total_events"), 0) + 1
            challenge_failures = self._safe_int(raw.get("challenge_failures"), 0)
            challenge_successes = self._safe_int(raw.get("challenge_successes"), 0)

            if challenge_outcome == "failed":
                challenge_failures += 1
            elif challenge_outcome == "passed":
                challenge_successes += 1

            prior_block_until = self._safe_int(raw.get("block_until"), 0)
            block_until = prior_block_until
            if new_score >= 0.93 and total_events >= 6:
                block_until = now_ts + (15 * 60)
            elif new_score <= 0.35:
                block_until = 0

            write_pipe.hset(
                rep_key,
                mapping={
                    "risk_score": f"{new_score:.4f}",
                    "total_events": total_events,
                    "challenge_failures": challenge_failures,
                    "challenge_successes": challenge_successes,
                    "last_reason": reason[:255],
                    "last_seen": now_ts,
                    "block_until": block_until,
                },
            )
            write_pipe.expire(rep_key, self.reputation_ttl_seconds)

        try:
            write_pipe.execute()
        except RedisError as exc:
            raise StateStoreError("redis_write_failure") from exc

