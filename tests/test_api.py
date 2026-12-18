from __future__ import annotations

from fastapi.testclient import TestClient

from src.api.server import AUDIT_RUNS, AuditRunRecord, create_app


def test_health_and_artifact_endpoints():
    app = create_app()
    client = TestClient(app)

    health = client.get("/api/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert "scout_model" in body
    assert "reasoning_model" in body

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
    finally:
        AUDIT_RUNS.pop(rec.audit_id, None)
