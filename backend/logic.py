from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from typing import Any, Dict, List, Sequence, Tuple

import numpy as np

HEADLESS_UA_PATTERN = re.compile(
    r"headless|phantomjs|selenium|playwright|puppeteer|crawler|spider|bot",
    flags=re.IGNORECASE,
)


def decode_payload(payload_b64: str) -> Dict[str, Any]:
    try:
        raw = base64.b64decode(payload_b64.encode("utf-8"), validate=True)
        decoded = json.loads(raw.decode("utf-8"))
        if not isinstance(decoded, dict):
            raise ValueError("invalid_payload")
        return decoded
    except Exception as exc:
        raise ValueError("invalid_payload") from exc


def _coerce_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "y", "on"}:
            return True
        if normalized in {"0", "false", "no", "n", "off"}:
            return False
    return default


def _coerce_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _coerce_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _coerce_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value
    try:
        return str(value)
    except Exception:
        return default


def _sanitize_mouse_points(mouse_points: Any) -> List[Tuple[float, float, float]]:
    if not isinstance(mouse_points, list):
        return []

    sanitized: List[Tuple[float, float, float]] = []
    for point in mouse_points:
        if not isinstance(point, (list, tuple)) or len(point) != 3:
            continue
        x = _coerce_float(point[0], default=0.0)
        y = _coerce_float(point[1], default=0.0)
        ts = _coerce_float(point[2], default=0.0)
        sanitized.append((x, y, ts))
    return sanitized


def _sanitize_intervals(intervals: Any) -> List[float]:
    if not isinstance(intervals, list):
        return []
    return [max(0.0, _coerce_float(interval, default=0.0)) for interval in intervals]


def _sanitize_clicks(clicks: Any) -> List[Tuple[float, float, float]]:
    if not isinstance(clicks, list):
        return []

    sanitized: List[Tuple[float, float, float]] = []
    for point in clicks:
        if not isinstance(point, (list, tuple)) or len(point) != 3:
            continue
        x = _coerce_float(point[0], default=0.0)
        y = _coerce_float(point[1], default=0.0)
        ts = _coerce_float(point[2], default=0.0)
        sanitized.append((x, y, ts))
    return sanitized


def _sanitize_scroll_events(events: Any) -> List[Tuple[float, float]]:
    if not isinstance(events, list):
        return []

    sanitized: List[Tuple[float, float]] = []
    for item in events:
        if isinstance(item, dict):
            delta = _coerce_float(item.get("delta"), default=0.0)
            ts = _coerce_float(item.get("ts"), default=0.0)
            sanitized.append((delta, ts))
            continue
        if isinstance(item, (list, tuple)) and len(item) == 2:
            delta = _coerce_float(item[0], default=0.0)
            ts = _coerce_float(item[1], default=0.0)
            sanitized.append((delta, ts))
    return sanitized


def compute_velocity_variance(mouse_points: Sequence[Sequence[float]]) -> Tuple[float, float, int]:
    if len(mouse_points) < 2:
        return 0.0, 0.0, 0

    speeds: List[float] = []
    valid_segments = 0

    for idx in range(1, len(mouse_points)):
        x1, y1, t1 = mouse_points[idx - 1]
        x2, y2, t2 = mouse_points[idx]
        dt = t2 - t1
        if dt <= 0:
            continue
        valid_segments += 1
        distance = math.hypot(x2 - x1, y2 - y1)
        speeds.append(distance / dt)

    if not speeds:
        return 0.0, 0.0, valid_segments

    speed_arr = np.array(speeds, dtype=np.float64)
    return float(np.mean(speed_arr)), float(np.var(speed_arr)), valid_segments


def compute_line_deviation(mouse_points: Sequence[Sequence[float]]) -> float:
    if len(mouse_points) < 3:
        return float("inf")

    x0, y0, _ = mouse_points[0]
    x1, y1, _ = mouse_points[-1]

    denominator = math.hypot(y1 - y0, x1 - x0)
    if denominator == 0:
        return 0.0

    distances: List[float] = []
    for x, y, _ in mouse_points[1:-1]:
        numerator = abs((y1 - y0) * x - (x1 - x0) * y + (x1 * y0) - (y1 * x0))
        distances.append(numerator / denominator)

    if not distances:
        return 0.0
    return float(np.mean(np.array(distances, dtype=np.float64)))


def compute_keystroke_entropy(intervals: Sequence[float]) -> float:
    if not intervals:
        return 1.0

    arr = np.array([max(0.0, _coerce_float(val, 0.0)) for val in intervals], dtype=np.float64)
    if arr.size == 0:
        return 1.0

    bins = np.append(np.arange(0, 1050, 50, dtype=np.float64), np.inf)
    hist, _ = np.histogram(arr, bins=bins)
    non_empty = hist[hist > 0]
    if non_empty.size <= 1:
        return 0.0

    probs = non_empty / non_empty.sum()
    entropy = float(-(probs * np.log2(probs)).sum())
    max_entropy = math.log2(non_empty.size)
    if max_entropy <= 0:
        return 0.0

    return float(np.clip(entropy / max_entropy, 0.0, 1.0))


def compute_directional_entropy(mouse_points: Sequence[Sequence[float]]) -> float:
    if len(mouse_points) < 3:
        return 1.0

    bins = np.zeros(8, dtype=np.int32)
    valid = 0

    for idx in range(1, len(mouse_points)):
        x1, y1, t1 = mouse_points[idx - 1]
        x2, y2, t2 = mouse_points[idx]
        if t2 <= t1:
            continue
        dx = x2 - x1
        dy = y2 - y1
        if dx == 0 and dy == 0:
            continue
        angle = math.atan2(dy, dx)
        segment = int(((angle + math.pi) / (2 * math.pi)) * 8) % 8
        bins[segment] += 1
        valid += 1

    if valid <= 1:
        return 0.0

    probs = bins[bins > 0] / valid
    entropy = float(-(probs * np.log2(probs)).sum())
    max_entropy = math.log2(len(probs)) if len(probs) > 1 else 1.0
    if max_entropy <= 0:
        return 0.0

    return float(np.clip(entropy / max_entropy, 0.0, 1.0))


def compute_interval_cv(intervals: Sequence[float]) -> float:
    if len(intervals) < 2:
        return 1.0

    arr = np.array(intervals, dtype=np.float64)
    mean_val = float(np.mean(arr))
    if mean_val <= 0:
        return 0.0

    std_val = float(np.std(arr))
    return std_val / mean_val


def compute_scroll_interval_variance(scroll_events: Sequence[Sequence[float]]) -> float:
    if len(scroll_events) < 3:
        return float("inf")

    intervals: List[float] = []
    for idx in range(1, len(scroll_events)):
        _, t1 = scroll_events[idx - 1]
        _, t2 = scroll_events[idx]
        dt = t2 - t1
        if dt > 0:
            intervals.append(dt)

    if len(intervals) < 2:
        return float("inf")

    return float(np.var(np.array(intervals, dtype=np.float64)))


def derive_fingerprint_hash(data: Dict[str, Any]) -> str:
    provided = _coerce_str(data.get("fingerprint_hash"), default="").strip()
    if provided:
        return provided[:64]

    env = data.get("environment") if isinstance(data.get("environment"), dict) else {}
    components = [
        _coerce_str(env.get("user_agent"), default=""),
        _coerce_str(env.get("platform"), default=""),
        _coerce_str(env.get("language"), default=""),
        ",".join(env.get("languages", [])) if isinstance(env.get("languages"), list) else "",
        str(_coerce_int(env.get("timezone_offset"), default=0)),
        str(_coerce_int(env.get("screen_width"), default=0)),
        str(_coerce_int(env.get("screen_height"), default=0)),
        str(_coerce_int(env.get("color_depth"), default=0)),
        str(_coerce_int(env.get("hardware_concurrency"), default=0)),
        str(_coerce_float(env.get("device_memory"), default=0.0)),
        str(_coerce_int(env.get("max_touch_points"), default=0)),
    ]
    raw = "|".join(components)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def detect_headless_ua(user_agent: str) -> bool:
    if not user_agent:
        return False
    return bool(HEADLESS_UA_PATTERN.search(user_agent))


def risk_tier_for_score(score: float) -> str:
    if score < 0.25:
        return "critical"
    if score < 0.5:
        return "high"
    if score < 0.7:
        return "medium"
    return "low"


def recommended_action_for_score(score: float) -> str:
    if score < 0.25:
        return "block"
    if score < 0.5:
        return "challenge"
    if score < 0.7:
        return "observe"
    return "allow"


def _build_hard_fail(
    *,
    reason: str,
    time_on_page_ms: int,
    session_id: str | None,
    fingerprint_hash: str,
    request_rate_1m: int,
) -> Dict[str, Any]:
    return {
        "score": 0.0,
        "is_bot": True,
        "reason": reason,
        "confidence": 0.99,
        "risk_tier": "critical",
        "recommended_action": "block",
        "signals": [{"code": reason, "weight": 1.0, "value": 1}],
        "time_on_page_ms": time_on_page_ms,
        "velocity_variance": None,
        "line_deviation": None,
        "key_entropy": None,
        "direction_entropy": None,
        "key_interval_cv": None,
        "request_rate_1m": request_rate_1m,
        "session_id": session_id,
        "fingerprint_hash": fingerprint_hash,
    }


def evaluate_payload(data: Dict[str, Any], context: Dict[str, Any] | None = None) -> Dict[str, Any]:
    context = context or {}

    mouse_points = _sanitize_mouse_points(data.get("mouse"))
    key_intervals = _sanitize_intervals(data.get("key_intervals_ms"))
    clicks = _sanitize_clicks(data.get("clicks"))
    scroll_events = _sanitize_scroll_events(data.get("scroll"))

    oculus_trap = _coerce_str(data.get("oculus_trap"), default="")
    time_on_page_ms = _coerce_int(data.get("time_on_page_ms"), default=0)
    webdriver = _coerce_bool(data.get("webdriver"), default=False)
    paste_count = _coerce_int(data.get("paste_count"), default=0)
    visibility_switches = _coerce_int(data.get("visibility_switches"), default=0)
    session_id_raw = _coerce_str(data.get("session_id"), default="").strip()
    session_id = session_id_raw[:64] if session_id_raw else None

    user_agent = _coerce_str(context.get("user_agent"), default="")
    if not user_agent:
        env = data.get("environment") if isinstance(data.get("environment"), dict) else {}
        user_agent = _coerce_str(env.get("user_agent"), default="")

    fingerprint_hash = derive_fingerprint_hash(data)

    ip_rate = _coerce_int(context.get("ip_request_rate_1m"), default=0)
    fp_rate = _coerce_int(context.get("fingerprint_request_rate_1m"), default=0)
    request_rate_1m = max(ip_rate, fp_rate)

    if oculus_trap.strip():
        return _build_hard_fail(
            reason="honeypot_triggered",
            time_on_page_ms=time_on_page_ms,
            session_id=session_id,
            fingerprint_hash=fingerprint_hash,
            request_rate_1m=request_rate_1m,
        )

    if time_on_page_ms < 1000:
        return _build_hard_fail(
            reason="time_on_page_too_short",
            time_on_page_ms=time_on_page_ms,
            session_id=session_id,
            fingerprint_hash=fingerprint_hash,
            request_rate_1m=request_rate_1m,
        )

    score = 1.0
    risk_points = 0.0
    signals: List[Dict[str, Any]] = []

    _, velocity_variance, speed_segments = compute_velocity_variance(mouse_points)
    line_deviation = compute_line_deviation(mouse_points)
    key_entropy = compute_keystroke_entropy(key_intervals)
    direction_entropy = compute_directional_entropy(mouse_points)
    key_interval_cv = compute_interval_cv(key_intervals)
    scroll_interval_variance = compute_scroll_interval_variance(scroll_events)

    environment = data.get("environment") if isinstance(data.get("environment"), dict) else {}
    mobile_ua = bool(re.search(r"android|iphone|ipad|mobile", user_agent, flags=re.IGNORECASE))
    max_touch_points = _coerce_int(environment.get("max_touch_points"), default=0)

    def add_signal(code: str, weight: float, value: Any) -> None:
        nonlocal risk_points
        risk_points += weight
        signals.append({"code": code, "weight": round(weight, 3), "value": value})

    if webdriver:
        add_signal("webdriver_detected", 0.55, 1)

    if detect_headless_ua(user_agent):
        add_signal("headless_user_agent", 0.35, user_agent[:96])

    if speed_segments >= 3 and velocity_variance <= 1e-6:
        add_signal("constant_velocity", 0.38, round(velocity_variance, 8))

    if len(mouse_points) >= 3 and line_deviation <= 0.75:
        add_signal("near_linear_path", 0.33, round(line_deviation, 6))

    if len(key_intervals) >= 5 and key_entropy < 0.25:
        add_signal("low_keystroke_entropy", 0.28, round(key_entropy, 6))

    if len(mouse_points) >= 6 and direction_entropy < 0.35:
        add_signal("low_direction_entropy", 0.25, round(direction_entropy, 6))

    if len(key_intervals) >= 6 and key_interval_cv <= 0.12:
        add_signal("uniform_key_rhythm", 0.18, round(key_interval_cv, 6))

    if len(scroll_events) >= 4 and math.isfinite(scroll_interval_variance) and scroll_interval_variance <= 1e-6:
        add_signal("deterministic_scroll_timing", 0.12, round(scroll_interval_variance, 8))

    if paste_count >= 2:
        add_signal("paste_heavy_input", min(0.24, 0.08 * paste_count), paste_count)

    if len(clicks) >= 10 and time_on_page_ms <= 5000:
        add_signal("high_click_density", 0.15, len(clicks))

    if request_rate_1m >= 20:
        add_signal("request_burst", 0.45, request_rate_1m)
    elif request_rate_1m >= 8:
        add_signal("request_acceleration", 0.22, request_rate_1m)

    if mobile_ua and max_touch_points == 0:
        add_signal("touch_capability_mismatch", 0.12, max_touch_points)

    if visibility_switches >= 6 and time_on_page_ms <= 5000:
        add_signal("aggressive_tab_switching", 0.1, visibility_switches)

    if len(mouse_points) < 3 and time_on_page_ms > 2500:
        add_signal("minimal_pointer_activity", 0.1, len(mouse_points))

    risk_points = float(np.clip(risk_points, 0.0, 1.0))
    score = round(float(np.clip(1.0 - risk_points, 0.0, 1.0)), 3)

    ranked_signals = sorted(signals, key=lambda item: item["weight"], reverse=True)
    reason = ranked_signals[0]["code"] if ranked_signals else "normal_interaction"

    confidence = 0.45
    confidence += min(0.35, 0.07 * len(ranked_signals))
    confidence += min(0.2, abs(score - 0.5) * 0.4)
    confidence = round(float(np.clip(confidence, 0.05, 0.99)), 3)

    return {
        "score": score,
        "is_bot": score < 0.5,
        "reason": reason,
        "confidence": confidence,
        "risk_tier": risk_tier_for_score(score),
        "recommended_action": recommended_action_for_score(score),
        "signals": ranked_signals,
        "time_on_page_ms": time_on_page_ms,
        "velocity_variance": round(velocity_variance, 6) if math.isfinite(velocity_variance) else None,
        "line_deviation": round(line_deviation, 6) if math.isfinite(line_deviation) else None,
        "key_entropy": round(key_entropy, 6) if math.isfinite(key_entropy) else None,
        "direction_entropy": round(direction_entropy, 6) if math.isfinite(direction_entropy) else None,
        "key_interval_cv": round(key_interval_cv, 6) if math.isfinite(key_interval_cv) else None,
        "request_rate_1m": request_rate_1m,
        "session_id": session_id,
        "fingerprint_hash": fingerprint_hash,
    }


