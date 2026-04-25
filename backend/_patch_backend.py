import os

NEW_CODE = """

# --- New imports for health/export endpoints -----------------------------------
import io as _io_module
import csv as csv_module
import time as time_module
import sqlalchemy as _sqlalchemy_module

_APP_START_TIME = time_module.monotonic()


@app.get("/v1/health")
def health_check():
    \"\"\"Public health check endpoint – no authentication required.\"\"\"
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
    \"\"\"Return the top IPs by request count within the given time window.\"\"\"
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
    \"\"\"Export recent request logs as a CSV file.\"\"\"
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
"""

with open("main.py", "rb") as f:
    data = f.read()

# Normalize to LF
text = data.decode("utf-8").replace("\r\n", "\n")
text = text.rstrip("\n") + "\n"
text = text + NEW_CODE

with open("main.py", "wb") as f:
    f.write(text.encode("utf-8"))

print("Patched main.py, new size:", os.path.getsize("main.py"))
