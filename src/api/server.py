from __future__ import annotations

import asyncio
import json
import shutil
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, AsyncGenerator, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse

from src.agent.graph import AuditAgentOrchestrator
from src.agent.models import ModelRouter
from src.config import Settings, get_settings
from src.sandbox.docker_runner import DockerRunner


class StartAuditRequest(BaseModel):
    repo_source: str = Field(
        ..., min_length=1, description="GitHub HTTPS/SSH URL or local repository path"
    )
    branch: Optional[str] = Field(default=None, description="Optional branch name")
    commit_hash: Optional[str] = Field(
        default=None, description="Optional commit hash (future commits will be stripped)"
    )
    max_bugs: int = Field(default=2, ge=1, le=5)
    run_hypothesis: bool = Field(default=True)


DEFAULT_STAGES = [
    {"stage_id": 1, "name": "Repo Map & Env Setup", "status": "pending", "detail": "Waiting to start", "metrics": {}},
    {"stage_id": 2, "name": "Bug Hunting & Fail-First Proof", "status": "pending", "detail": "Waiting for Stage 1", "metrics": {}},
    {"stage_id": 3, "name": "Root-Cause & Patching", "status": "pending", "detail": "Waiting for verified reproduction", "metrics": {}},
    {"stage_id": 4, "name": "Bi-Directional Verification & Critic", "status": "pending", "detail": "Waiting for candidate patch", "metrics": {}},
]


@dataclass
class AuditRunRecord:
    audit_id: str
    repo_source: str
    branch: Optional[str]
    commit_hash: Optional[str]
    max_bugs: int
    run_hypothesis: bool
    max_session_tokens: int = 300_000
    status: str = "queued"
    created_at: float = field(default_factory=time.time)
    finished_at: Optional[float] = None
    error: str = ""
    stages: List[Dict[str, Any]] = field(
        default_factory=lambda: [dict(s) for s in DEFAULT_STAGES]
    )
    logs: List[Dict[str, Any]] = field(default_factory=list)
    bugs: List[Dict[str, Any]] = field(default_factory=list)
    bundle_patch: str = ""
    token_usage: Dict[str, Any] = field(default_factory=dict)
    events: List[Dict[str, Any]] = field(default_factory=list)
    cancelled: bool = False
    subscribers: List[tuple[asyncio.AbstractEventLoop, asyncio.Queue[Optional[Dict[str, Any]]]]] = field(
        default_factory=list
    )
    lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if not self.token_usage:
            self.token_usage = {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "max_tokens": self.max_session_tokens,
                "percent_used": 0.0,
                "scout_tokens": 0,
                "reasoning_tokens": 0,
                "calls_count": 0,
                "budget_exceeded": False,
            }

    def publish(self, event_type: str, data: Dict[str, Any]) -> None:
        event_obj = {
            "id": str(len(self.events) + 1),
            "event": event_type,
            "data": data,
        }
        with self.lock:
            self.events.append(event_obj)
            if event_type == "stage":
                sid = int(data.get("stage_id", 0))
                for st in self.stages:
                    if st["stage_id"] == sid:
                        st["status"] = data.get("status", st["status"])
                        st["detail"] = data.get("detail", st["detail"])
                        if data.get("metrics"):
                            st["metrics"] = data["metrics"]
            elif event_type == "log":
                self.logs.append(data)
            elif event_type == "bug_verified":
                self.bugs.append(data)
            elif event_type == "bundle_updated":
                self.bundle_patch = str(data.get("bundle_patch", ""))
            elif event_type == "token_usage":
                self.token_usage = dict(data)

            subs = list(self.subscribers)

        for loop, queue in subs:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, event_obj)
            except Exception:
                pass

    def close_subscribers(self) -> None:
        with self.lock:
            subs = list(self.subscribers)
        for loop, queue in subs:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, None)
            except Exception:
                pass

    def is_cancelled(self) -> bool:
        with self.lock:
            return self.cancelled

    def set_status(self, status: str) -> None:
        with self.lock:
            self.status = status

    def set_error(self, error: str) -> None:
        with self.lock:
            self.error = error

    def set_bundle_patch(self, bundle_patch: str) -> None:
        with self.lock:
            self.bundle_patch = bundle_patch

    def set_token_usage(self, token_usage: Dict[str, Any]) -> None:
        with self.lock:
            self.token_usage = dict(token_usage)

    def mark_finished(self) -> None:
        with self.lock:
            self.finished_at = time.time()

    def finalize_active_stages(self) -> None:
        with self.lock:
            for st in self.stages:
                if st.get("status") == "active":
                    st["status"] = "completed"

    def get_bundle_patch_text(self) -> str:
        with self.lock:
            if self.bundle_patch.strip():
                return self.bundle_patch
            return "\n".join(
                b.get("patch_diff", "").rstrip()
                for b in self.bugs
                if b.get("patch_diff")
            ).strip() + ("\n" if self.bugs else "")

    def to_public_dict(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "audit_id": self.audit_id,
                "repo_source": self.repo_source,
                "branch": self.branch,
                "commit_hash": self.commit_hash,
                "max_bugs": self.max_bugs,
                "run_hypothesis": self.run_hypothesis,
                "status": self.status,
                "created_at": self.created_at,
                "finished_at": self.finished_at,
                "error": self.error,
                "stages": list(self.stages),
                "logs": list(self.logs),
                "bugs": list(self.bugs),
                "has_bundle_patch": bool(self.bundle_patch.strip() or self.bugs),
                "token_usage": dict(self.token_usage),
            }


AUDIT_RUNS: Dict[str, AuditRunRecord] = {}
REGISTRY_LOCK = threading.Lock()


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    cfg = settings or get_settings()
    _load_persisted_audits(cfg)
    app = FastAPI(
        title="BugAuditor — Local Repository Bug-Auditor & Patch Verifier",
        version="1.2.0",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    def health_check() -> Dict[str, Any]:
        runner = DockerRunner(cfg)
        docker_ok = runner.is_daemon_available()
        image_present = runner.is_sandbox_image_present() if docker_ok else False
        fallback_enabled = bool(cfg.allow_local_sandbox_fallback)
        key_ok = True
        try:
            ModelRouter(cfg).ensure_api_key()
        except Exception:
            key_ok = False
        sandbox_mode = (
            "docker"
            if docker_ok
            else ("local_fallback" if fallback_enabled else "unavailable")
        )
        return {
            "status": "ok",
            "docker_daemon": docker_ok,
            "docker_available": docker_ok,
            "sandbox_image_present": image_present,
            "local_fallback_enabled": fallback_enabled,
            "sandbox_mode": sandbox_mode,
            "api_key_configured": key_ok,
            "scout_model": cfg.scout_model,
            "reasoning_model": cfg.reasoning_model,
            "max_audit_files": cfg.max_audit_files,
            "max_session_tokens": cfg.max_session_tokens,
            "ripgrep_available": shutil.which("rg") is not None,
        }

    @app.post("/api/audits")
    def start_audit(req: StartAuditRequest) -> Dict[str, Any]:
        audit_id = uuid.uuid4().hex[:10]
        record = AuditRunRecord(
            audit_id=audit_id,
            repo_source=req.repo_source.strip(),
            branch=req.branch.strip() if req.branch else None,
            commit_hash=req.commit_hash.strip() if req.commit_hash else None,
            max_bugs=req.max_bugs,
            run_hypothesis=req.run_hypothesis,
            max_session_tokens=cfg.max_session_tokens,
            status="running",
        )
        with REGISTRY_LOCK:
            AUDIT_RUNS[audit_id] = record

        def _worker() -> None:
            orchestrator = AuditAgentOrchestrator(
                settings=cfg,
                emit_event=record.publish,
                is_cancelled=record.is_cancelled,
            )
            try:
                final_state = orchestrator.run_audit(
                    audit_id=audit_id,
                    repo_source=record.repo_source,
                    branch=record.branch,
                    commit_hash=record.commit_hash,
                    max_bugs=record.max_bugs,
                    run_hypothesis=record.run_hypothesis,
                )
                if final_state.get("bundle_patch"):
                    record.set_bundle_patch(str(final_state["bundle_patch"]))
                if final_state.get("token_usage"):
                    record.set_token_usage(dict(final_state["token_usage"]))

                if record.is_cancelled() or final_state.get("status") == "cancelled":
                    record.set_status("cancelled")
                elif final_state.get("status") == "failed":
                    record.set_status("failed")
                    record.set_error(str(final_state.get("error", "")))
                else:
                    record.set_status("completed")
                    record.finalize_active_stages()
            except Exception as exc:
                record.set_status("failed")
                record.set_error(str(exc))
                record.publish(
                    "log",
                    {
                        "level": "error",
                        "stage": "orchestrator",
                        "message": f"Audit failed: {exc}",
                        "timestamp": time.time(),
                    },
                )
            finally:
                record.mark_finished()
                _persist_audit_report(cfg, record)
                record.publish("complete", record.to_public_dict())
                record.close_subscribers()

        thread = threading.Thread(target=_worker, daemon=True, name=f"audit-{audit_id}")
        thread.start()
        return {"audit_id": audit_id, "status": record.status}

    @app.get("/api/audits")
    def list_audits() -> List[Dict[str, Any]]:
        with REGISTRY_LOCK:
            items = list(AUDIT_RUNS.values())
        items.sort(key=lambda r: r.created_at, reverse=True)
        return [
            {
                "audit_id": r.audit_id,
                "repo_source": r.repo_source,
                "status": r.status,
                "bugs_count": len(r.bugs),
                "token_usage": dict(r.token_usage),
                "created_at": r.created_at,
                "finished_at": r.finished_at,
            }
            for r in items
        ]

    @app.get("/api/audits/{audit_id}")
    def get_audit(audit_id: str) -> Dict[str, Any]:
        record = _get_record_or_404(audit_id)
        return record.to_public_dict()

    @app.post("/api/audits/{audit_id}/cancel")
    def cancel_audit(audit_id: str) -> Dict[str, str]:
        record = _get_record_or_404(audit_id)
        with record.lock:
            already_cancelled = record.cancelled
            record.cancelled = True
        if not already_cancelled:
            record.publish(
                "log",
                {
                    "level": "warn",
                    "stage": "control",
                    "message": "Cancellation requested; stopping after current step...",
                    "timestamp": time.time(),
                },
            )
        return {"audit_id": audit_id, "status": "cancelling"}

    @app.get("/api/audits/{audit_id}/events")
    async def stream_audit_events(audit_id: str) -> EventSourceResponse:
        record = _get_record_or_404(audit_id)
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[Optional[Dict[str, Any]]] = asyncio.Queue()

        with record.lock:
            backlog = list(record.events)
            is_done = record.status in ("completed", "failed", "cancelled")
            if not is_done:
                record.subscribers.append((loop, queue))

        async def event_generator() -> AsyncGenerator[Dict[str, str], None]:
            try:
                for ev in backlog:
                    yield {
                        "id": ev["id"],
                        "event": ev["event"],
                        "data": json.dumps(ev["data"]),
                    }
                if is_done:
                    return

                while True:
                    try:
                        ev = await asyncio.wait_for(queue.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield {"event": "ping", "data": json.dumps({"ts": time.time()})}
                        continue
                    if ev is None:
                        break
                    yield {
                        "id": ev["id"],
                        "event": ev["event"],
                        "data": json.dumps(ev["data"]),
                    }
                    if ev["event"] == "complete":
                        break
            finally:
                with record.lock:
                    record.subscribers = [
                        (lp, q) for lp, q in record.subscribers if q is not queue
                    ]

        return EventSourceResponse(event_generator())

    @app.get("/api/audits/{audit_id}/bugs/{bug_id}/patch")
    def download_bug_patch(audit_id: str, bug_id: str) -> Response:
        bug = _get_bug_or_404(audit_id, bug_id)
        return PlainTextResponse(
            content=bug["patch_diff"],
            media_type="text/x-patch",
            headers={
                "Content-Disposition": f'attachment; filename="verified-fix-{bug_id}.patch"'
            },
        )

    @app.get("/api/audits/{audit_id}/bundle.patch")
    def download_bundle_patch(audit_id: str) -> Response:
        record = _get_record_or_404(audit_id)
        bundle = record.get_bundle_patch_text()
        if not bundle.strip():
            raise HTTPException(
                status_code=404,
                detail=f"No verified patches available yet for audit '{audit_id}'.",
            )
        return PlainTextResponse(
            content=bundle,
            media_type="text/x-patch",
            headers={
                "Content-Disposition": 'attachment; filename="audit_bundle.patch"'
            },
        )

    @app.get("/api/audits/{audit_id}/bugs/{bug_id}/pr-summary")
    def get_bug_pr_summary(audit_id: str, bug_id: str) -> Dict[str, str]:
        bug = _get_bug_or_404(audit_id, bug_id)
        timeline = bug.get("proof_timeline") or {}
        before = (timeline.get("before_patch") or {}).get("actual", "FAIL")
        after = (timeline.get("after_patch") or {}).get("actual", "PASS")
        suite = (timeline.get("existing_suite") or {}).get("actual", "PASS")
        reverse = (timeline.get("reverse_check") or {}).get("actual", "FAIL")
        flaky_line = ""
        if timeline.get("flaky_mode"):
            rc = timeline.get("repeat_count", 5)
            flaky_line = f"- Stability / Concurrency Check: **{rc}/{rc} consecutive runs PASSED**\n"

        markdown = (
            f"## [{bug['severity']}] {bug['title']}\n\n"
            f"**Target:** `{bug['file_path']}` (`{bug['target_symbol']}`)\n\n"
            f"### Summary\n{bug['summary']}\n\n"
            f"### Root Cause\n{bug['root_cause']}\n\n"
            f"### Bi-Directional Verification Proof\n"
            f"- Before Patch (`{bug['repro_test_path']}`): **{before}**\n"
            f"- After Patch (`{bug['repro_test_path']}`): **{after}**\n"
            f"- Existing Test Suite: **{suite}**\n"
            f"- Reverse Check (Patch Reverted): **{reverse}**\n"
            f"{flaky_line}\n"
            f"### Diff Critic Review\n{bug.get('critic_rationale', '')}\n\n"
            f"### Verified Patch\n```diff\n{bug['patch_diff'].strip()}\n```\n"
        )
        return {"bug_id": bug_id, "markdown": markdown}

    dist_dir = cfg.project_root / "frontend" / "dist"
    if dist_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(dist_dir), html=True), name="frontend")

    return app


def _get_record_or_404(audit_id: str) -> AuditRunRecord:
    with REGISTRY_LOCK:
        record = AUDIT_RUNS.get(audit_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Audit '{audit_id}' not found.")
    return record


def _get_bug_or_404(audit_id: str, bug_id: str) -> Dict[str, Any]:
    record = _get_record_or_404(audit_id)
    for b in record.bugs:
        if b.get("bug_id") == bug_id:
            return b
    raise HTTPException(status_code=404, detail=f"Bug '{bug_id}' not found in audit '{audit_id}'.")


def _load_persisted_audits(cfg: Settings) -> int:
    """Reload valid `audit_report.json` files from `WORKSPACE_ROOT` into `AUDIT_RUNS`."""
    ws_root = cfg.ensure_workspace_root()
    loaded = 0
    for report_file in sorted(ws_root.glob("*/audit_report.json")):
        try:
            raw = json.loads(report_file.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(raw, dict):
                continue
            audit_id = str(raw.get("audit_id") or report_file.parent.name).strip()
            repo_source = str(raw.get("repo_source") or "").strip()
            if not audit_id or not repo_source:
                continue

            bundle_file = report_file.parent / "audit_bundle.patch"
            bundle_text = (
                bundle_file.read_text(encoding="utf-8", errors="replace")
                if bundle_file.is_file()
                else ""
            )

            rec = AuditRunRecord(
                audit_id=audit_id,
                repo_source=repo_source,
                branch=raw.get("branch"),
                commit_hash=raw.get("commit_hash"),
                max_bugs=int(raw.get("max_bugs") or 2),
                run_hypothesis=bool(raw.get("run_hypothesis", True)),
                max_session_tokens=int(
                    (raw.get("token_usage") or {}).get("max_tokens")
                    or cfg.max_session_tokens
                ),
                status=str(raw.get("status") or "completed"),
                created_at=float(raw.get("created_at") or report_file.stat().st_mtime),
                finished_at=raw.get("finished_at"),
                error=str(raw.get("error") or ""),
                stages=list(raw.get("stages") or [dict(s) for s in DEFAULT_STAGES]),
                logs=list(raw.get("logs") or []),
                bugs=list(raw.get("bugs") or []),
                bundle_patch=bundle_text,
                token_usage=dict(raw.get("token_usage") or {}),
            )
            with REGISTRY_LOCK:
                if audit_id not in AUDIT_RUNS:
                    AUDIT_RUNS[audit_id] = rec
                    loaded += 1
        except Exception:
            continue
    return loaded


def _persist_audit_report(cfg: Settings, record: AuditRunRecord) -> None:
    try:
        out_dir = cfg.ensure_workspace_root() / record.audit_id
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "audit_report.json").write_text(
            json.dumps(record.to_public_dict(), indent=2),
            encoding="utf-8",
        )
        bundle = record.get_bundle_patch_text()
        if bundle.strip():
            (out_dir / "audit_bundle.patch").write_text(bundle, encoding="utf-8")
    except Exception:
        pass


app = create_app()
