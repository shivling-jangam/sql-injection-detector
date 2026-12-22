"""FastAPI service. Inputs are analysed as text only; nothing is executed or forwarded."""

import re
import sqlite3
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field

from app import db
from app.analyzer import analyze_log, analyze_payload

MAX_UPLOAD_BYTES = 5_000_000
app = FastAPI(title="SQL Injection Detector", version="1.0.0")


class PayloadRequest(BaseModel):
    value: str = Field(max_length=20_000)


def _storage(function, *args):
    try:
        return function(*args)
    except (sqlite3.Error, OSError):
        raise HTTPException(status_code=503, detail="Storage is unavailable.")


def _safe_name(name: str | None) -> str:
    return re.sub(r"[^\w.\- ]", "_", Path(name or "").name)[:100] or "upload.log"


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/analyze/payload")
def payload(request: PayloadRequest):
    return analyze_payload(request.value)


@app.post("/analyze/log")
async def log(file: UploadFile = File(...), threshold: int = Query(5, ge=2, le=1000),
              window_seconds: int = Query(60, ge=1, le=86400), save: bool = True):
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File is too large (limit 5 MB).")
    if not data.strip():
        raise HTTPException(status_code=400, detail="File is empty.")
    report = analyze_log(data.decode("utf-8", errors="replace").splitlines(), threshold, window_seconds)
    if save:
        report["run_id"] = _storage(db.save_run, report, _safe_name(file.filename))
    return report


@app.get("/runs")
def runs(limit: int = Query(50, ge=1, le=200)):
    return {"runs": _storage(db.list_runs, limit)}


@app.get("/runs/{run_id}")
def run_detail(run_id: int):
    run = _storage(db.get_run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    return run


@app.get("/top-sources")
def top_sources(limit: int = Query(10, ge=1, le=100)):
    return {"top_sources": _storage(db.top_sources, limit)}
