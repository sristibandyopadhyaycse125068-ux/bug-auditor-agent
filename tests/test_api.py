from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from src.api.server import AUDIT_RUNS, AuditRunRecord, create_app
from src.config import Settings


def test_health_and_artifact_endpoints():
    app = create_app()
    client = TestClient(app)

    health = client.get("/api/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert "docker_daemon" in body
    assert "sandbox_image_present" in body
    assert "local_fallback_enabled" in body
    assert "scout_model" in body
    assert "reasoning_model" in body

    # Verify tightened CORS: explicit origin allowed without credentials wildcard
    cors_resp = client.options(
        "/api/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert cors_resp.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert cors_resp.headers.get("access-control-allow-credentials") != "true"

    # Verify unknown origin is not echoed as '*'
    bad_cors = client.options(
        "/api/health",
        headers={
            "Origin": "https://evil.example.com",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert bad_cors.headers.get("access-control-allow-origin") != "*"

    # Register a completed audit record in memory to test read & export endpoints
    rec = AuditRunRecord(
        audit_id="testaudit01",
        repo_source="https://github.com/example/repo.git",
        branch="main",
        commit_hash=None,
        max_bugs=1,
        run_hypothesis=True,
        status="completed",
    )
    rec.bugs.append(
        {
            "bug_id": "bug123",
            "title": "Division by zero on empty discount count",
            "summary": "divide_discount raises ZeroDivisionError when count == 0.",
            "severity": "HIGH",
            "file_path": "calculator.py",
            "target_symbol": "divide_discount",
            "root_cause": "Missing non-positive guard on count.",
            "patch_diff": "--- a/calculator.py\n+++ b/calculator.py\n@@ -1,2 +1,4 @@\n+    if count <= 0:\n+        raise ValueError('bad')\n",
            "repro_test_path": "test_audit_repro.py",
            "repro_test_code": "def test_zero():\n    pass\n",
            "proof_timeline": {
                "before_patch": {"actual": "FAIL", "passed_gate": True},
                "after_patch": {"actual": "PASS", "passed_gate": True},
                "existing_suite": {"actual": "PASS", "passed_gate": True},
                "reverse_check": {"actual": "FAIL", "passed_gate": True},
            },
            "critic_rationale": "Fixes root cause cleanly.",
        }
    )
    AUDIT_RUNS[rec.audit_id] = rec
    try:
        listing = client.get("/api/audits")
        assert listing.status_code == 200
        assert any(item["audit_id"] == "testaudit01" for item in listing.json())

        detail = client.get("/api/audits/testaudit01")
        assert detail.status_code == 200
        assert len(detail.json()["bugs"]) == 1

        patch_resp = client.get("/api/audits/testaudit01/bugs/bug123/patch")
        assert patch_resp.status_code == 200
        assert "attachment" in patch_resp.headers["content-disposition"]
        assert "--- a/calculator.py" in patch_resp.text

        bundle_resp = client.get("/api/audits/testaudit01/bundle.patch")
        assert bundle_resp.status_code == 200
        assert "audit_bundle.patch" in bundle_resp.headers["content-disposition"]
        assert "--- a/calculator.py" in bundle_resp.text

        pr_resp = client.get("/api/audits/testaudit01/bugs/bug123/pr-summary")
        assert pr_resp.status_code == 200
        assert "Bi-Directional Verification Proof" in pr_resp.json()["markdown"]

        c1 = client.post("/api/audits/testaudit01/cancel")
        c2 = client.post("/api/audits/testaudit01/cancel")
        assert c1.status_code == 200
        assert c2.status_code == 200
        cancel_logs = [
            lg for lg in rec.logs if "Cancellation requested" in lg.get("message", "")
        ]
        assert len(cancel_logs) == 1
    finally:
        AUDIT_RUNS.pop(rec.audit_id, None)


def test_persisted_audit_reload_and_locked_mutators(tmp_path: Path):
    audit_dir = tmp_path / "persisted01"
    audit_dir.mkdir(parents=True)
    report = {
        "audit_id": "persisted01",
        "repo_source": "https://github.com/example/persisted.git",
        "branch": "main",
        "commit_hash": None,
        "max_bugs": 2,
        "run_hypothesis": True,
        "status": "completed",
        "created_at": 1700000000.0,
        "finished_at": 1700000010.0,
        "error": "",
        "stages": [],
        "logs": [],
        "bugs": [{"bug_id": "b1", "title": "Persisted bug", "patch_diff": "--- a/x.py\n+++ b/x.py\n"}],
        "token_usage": {"total_tokens": 500, "max_tokens": 300000, "percent_used": 0.17},
    }
    (audit_dir / "audit_report.json").write_text(json.dumps(report), encoding="utf-8")
    (audit_dir / "audit_bundle.patch").write_text("--- a/x.py\n+++ b/x.py\n", encoding="utf-8")

    try:
        app = create_app(Settings(workspace_root=tmp_path, google_api_key="dummy"))
        client = TestClient(app)

        listing = client.get("/api/audits")
        assert listing.status_code == 200
        assert any(r["audit_id"] == "persisted01" and r["bugs_count"] == 1 for r in listing.json())

        detail = client.get("/api/audits/persisted01")
        assert detail.status_code == 200
        assert detail.json()["bugs"][0]["title"] == "Persisted bug"

        bundle = client.get("/api/audits/persisted01/bundle.patch")
        assert bundle.status_code == 200
        assert "--- a/x.py" in bundle.text

        # Exercise locked mutator methods
        rec = AUDIT_RUNS["persisted01"]
        rec.set_status("completed")
        rec.set_error("")
        rec.set_bundle_patch("--- a/x.py\n+++ b/x.py\n")
        rec.set_token_usage({"total_tokens": 700, "max_tokens": 300000})
        assert rec.to_public_dict()["token_usage"]["total_tokens"] == 700
    finally:
        AUDIT_RUNS.pop("persisted01", None)
