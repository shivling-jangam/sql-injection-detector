import sqlite3
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.api import MAX_UPLOAD_BYTES, app

client = TestClient(app)
SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "access.log"


def upload(content=None, name="access.log", **params):
    data = SAMPLE.read_bytes() if content is None else content
    return client.post("/analyze/log", files={"file": (name, data)}, params=params)


def test_health_and_payload():
    assert client.get("/health").json() == {"status": "healthy"}
    body = client.post("/analyze/payload", json={"value": "1 UNION SELECT 1"}).json()
    assert body["flagged"] is True and body["severity"] == "high"
    assert client.post("/analyze/payload", json={"value": "hello"}).json()["flagged"] is False


def test_log_analysis_storage_and_readback():
    body = upload().json()
    assert body["summary"]["flagged_requests"] == 13 and body["run_id"] == 1
    assert client.get("/runs").json()["runs"][0]["finding_count"] == 13
    assert client.get("/runs/1").json()["report"]["finding_count"] == 13
    assert client.get("/top-sources").json()["top_sources"][0]["ip"] == "203.0.113.50"


def test_save_false_and_threshold_param():
    body = upload(save="false", threshold=50).json()
    assert "run_id" not in body and body["sources"][0]["automated_scanning_suspected"] is True  # tool user agent
    assert client.get("/runs").json() == {"runs": []}


def test_validation():
    assert upload(b"  ").status_code == 400
    assert upload(threshold=1).status_code == 422
    assert upload(b"x" * (MAX_UPLOAD_BYTES + 1)).status_code == 413
    assert client.post("/analyze/payload", json={}).status_code == 422
    assert client.post("/analyze/payload", json={"value": "x" * 30000}).status_code == 422
    assert client.get("/runs/42").status_code == 404
    assert upload(bytes(range(256)) * 20).json()["finding_count"] == 0


def test_filename_sanitised_and_errors_do_not_leak():
    upload(name="../../<b>.log")
    assert client.get("/runs").json()["runs"][0]["filename"] == "_b_.log"
    with patch("app.db.save_run", side_effect=sqlite3.OperationalError("/secret/path")):
        response = upload()
    assert response.status_code == 503 and "secret" not in response.text
