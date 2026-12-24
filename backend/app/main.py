from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

import yaml
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field

try:
    from aisg.policy import apply_policy, load_policy
    from aisg.reporting import json_report, sarif_report
    from aisg.scanner import scan_path
    from aisg import __version__ as AISG_VERSION
    AISG_AVAILABLE = True
except Exception:  # The health endpoint remains available when the engine is absent.
    apply_policy = load_policy = scan_path = None
    json_report = sarif_report = None
    AISG_VERSION = "unavailable"
    AISG_AVAILABLE = False

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("AISG_DATA_DIR", str(APP_DIR.parent / ".aisg"))).expanduser()
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "dashboard.db"
POLICY_PATH = DATA_DIR / "policy.yaml"

# Keep this in sync with aisg.policy.DEFAULT_POLICY at the pinned engine revision.
DEFAULT_POLICY = """version: 1
rules:
  AISG-TOOL-UNSCOPED-SHELL:
    action: warn
  AISG-MCP-UNPINNED:
    action: warn
  AISG-FRAMEWORK-TOOL-DANGEROUS-EXEC:
    action: warn
  AISG-SECRET-001:
    action: warn
  AISG-PYTHON-DANGEROUS-EXEC:
    action: warn
  AISG-RAG-UNSAFE-DESERIALIZATION:
    action: warn
  AISG-RAG-UNSCOPED-RETRIEVAL:
    action: warn
  AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT:
    action: warn
  AISG-RAG-REMOTE-CODE-EXECUTION:
    action: warn
"""

app = FastAPI(title="AISG Security Dashboard API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("AISG_CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173").split(","),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT"],
    allow_headers=["Content-Type"],
)


class ScanRequest(BaseModel):
    path: str = Field(min_length=1, max_length=4096)


class PolicyRequest(BaseModel):
    content: str = Field(max_length=100_000)


def connect() -> sqlite3.Connection:
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def init_db() -> None:
    with connect() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                created_at TEXT NOT NULL,
                finding_count INTEGER NOT NULL,
                critical_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                low_count INTEGER NOT NULL,
                findings_json TEXT NOT NULL
            )
        """)
        # Existing local databases are upgraded in place without losing scan history.
        columns = {row["name"] for row in db.execute("PRAGMA table_info(scans)")}
        if "critical_count" not in columns:
            db.execute("ALTER TABLE scans ADD COLUMN critical_count INTEGER NOT NULL DEFAULT 0")


@app.on_event("startup")
def startup() -> None:
    init_db()
    if not POLICY_PATH.exists():
        POLICY_PATH.write_text(DEFAULT_POLICY, encoding="utf-8")


def counts(findings: list[dict]) -> dict:
    return {
        "total": len(findings),
        "critical": sum(f.get("severity") == "critical" for f in findings),
        "high": sum(f.get("severity") == "high" for f in findings),
        "medium": sum(f.get("severity") == "medium" for f in findings),
        "low": sum(f.get("severity") == "low" for f in findings),
    }


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "application": "AISG Security Dashboard",
        "engine_available": AISG_AVAILABLE,
        "engine_version": AISG_VERSION,
    }


@app.post("/api/scans")
def create_scan(request: ScanRequest) -> dict:
    if not AISG_AVAILABLE:
        raise HTTPException(status_code=503, detail="AISG engine is not installed. Install backend/requirements.txt.")
    target = Path(request.path).expanduser()
    if not target.exists():
        raise HTTPException(status_code=400, detail="Scan target does not exist on the backend host.")
    if not target.is_file() and not target.is_dir():
        raise HTTPException(status_code=400, detail="Scan target must be a file or directory.")
    try:
        raw_findings = scan_path(target)
        policy = load_policy(str(POLICY_PATH))
        findings = apply_policy(raw_findings, policy)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Scan failed: {exc}") from exc

    summary = counts(findings)
    scan_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute(
            """INSERT INTO scans
            (id, target, created_at, finding_count, critical_count, high_count, medium_count, low_count, findings_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (scan_id, str(target.resolve()), created_at, summary["total"], summary["critical"],
             summary["high"], summary["medium"], summary["low"], json.dumps(findings)),
        )
    return {"id": scan_id, "target": str(target.resolve()), "created_at": created_at,
            "summary": summary, "findings": findings}


@app.get("/api/scans")
def list_scans(limit: int = 25) -> list[dict]:
    limit = max(1, min(limit, 100))
    with connect() as db:
        rows = db.execute(
            "SELECT id, target, created_at, finding_count, critical_count, high_count, medium_count, low_count "
            "FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


def get_scan(scan_id: str) -> dict:
    with connect() as db:
        row = db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    result = dict(row)
    result["findings"] = json.loads(result.pop("findings_json"))
    result["summary"] = {
        "total": result.pop("finding_count"),
        "critical": result.pop("critical_count", 0),
        "high": result.pop("high_count"),
        "medium": result.pop("medium_count"),
        "low": result.pop("low_count"),
    }
    return result


@app.get("/api/scans/{scan_id}")
def scan_detail(scan_id: str) -> dict:
    return get_scan(scan_id)


@app.get("/api/scans/{scan_id}/report")
def scan_report(scan_id: str, format: Literal["json", "sarif"] = "json") -> Response:
    if not AISG_AVAILABLE:
        raise HTTPException(status_code=503, detail="AISG engine is not installed.")
    scan = get_scan(scan_id)
    findings = scan["findings"]
    if format == "sarif":
        content = sarif_report(findings)
        media_type, filename = "application/sarif+json", f"aisg-{scan_id}.sarif"
    else:
        content = json_report(findings)
        media_type, filename = "application/json", f"aisg-{scan_id}.json"
    return Response(content, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/api/policy")
def get_policy() -> dict:
    content = POLICY_PATH.read_text(encoding="utf-8") if POLICY_PATH.exists() else DEFAULT_POLICY
    return {"content": content}


@app.put("/api/policy")
def update_policy(request: PolicyRequest) -> dict:
    temp_path = DATA_DIR / f"policy.validation.{uuid.uuid4().hex}.yaml"
    try:
        parsed = yaml.safe_load(request.content) or {}
        if not isinstance(parsed, dict):
            raise ValueError("Policy YAML must contain a mapping at its root.")
        temp_path.write_text(request.content, encoding="utf-8")
        if AISG_AVAILABLE:
            load_policy(str(temp_path))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid policy: {exc}") from exc
    finally:
        temp_path.unlink(missing_ok=True)
    POLICY_PATH.write_text(request.content, encoding="utf-8")
    return {"saved": True}


init_db()
