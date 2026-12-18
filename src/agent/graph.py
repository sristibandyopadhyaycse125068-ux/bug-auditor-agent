from __future__ import annotations

import ast
import difflib
import hashlib
import logging
import subprocess
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional, TypedDict

from git import Repo
from langgraph.graph import END, StateGraph

from src.agent.models import BudgetExceededError, ModelRouter, SessionTokenTracker
from src.agent.prompts import (
    AUDITOR_SYSTEM_PROMPT,
    CRITIC_SYSTEM_PROMPT,
    PATCH_SYSTEM_PROMPT,
    SCOUT_SYSTEM_PROMPT,
    BugHypothesis,
    CodeEdit,
    CriticReview,
    PatchCandidate,
    ScoutTriagePlan,
    WindowRequest,
    wrap_untrusted_repo_data,
)
from src.analysis.ast_mapper import (
    CodebaseIndex,
    is_test_file,
    read_file_window,
    search_code,
)
from src.analysis.git_hotspots import (
    analyze_git_hotspots,
    get_recent_diff_summary,
    prepare_target_repository,
)
from src.analysis.static_scan import RankedTarget, rank_target_files, run_static_triage
from src.config import Settings, get_settings
from src.sandbox.bootstrapper import AutoBootstrapper, BaselineResult, parse_pytest_output
from src.sandbox.docker_runner import DockerRunner, ServiceNetworkContext
from src.sandbox.tracer import ExecutionTrace, ExecutionTracer
from src.sandbox.verifier import (
    BidirectionalVerifier,
    VerificationResult,
    is_suspected_concurrency_bug,
)

logger = logging.getLogger(__name__)

VERIFIED_BRANCH_NAME = "audit-verified-branch"


@dataclass
class VerifiedBugReport:
    bug_id: str
    title: str
    summary: str
    severity: str
    file_path: str
    target_symbol: str
    root_cause: str
    patch_diff: str
    repro_test_path: str
    repro_test_code: str
    suspicious_lines: List[Dict[str, Any]] = field(default_factory=list)
    proof_timeline: Dict[str, Any] = field(default_factory=dict)
    critic_rationale: str = ""
    attempts: int = 1
    flaky_mode: bool = False
    repeat_count: int = 1


class AuditGraphState(TypedDict, total=False):
    audit_id: str
    repo_source: str
    branch: Optional[str]
    commit_hash: Optional[str]
    max_bugs: int
    run_hypothesis: bool

    repo_path: str
    base_sha: str
    head_sha: str
    audit_image: str
    manifest_summary: Dict[str, Any]
    baseline_result: BaselineResult
    index_stats: Dict[str, Any]
    repo_map: str
    recent_git_summary: str
    ranked_targets: List[RankedTarget]
    current_target_idx: int

    current_hypothesis: Optional[BugHypothesis]
    repro_test_relpath: str
    repro_test_code: str
    check_flakiness: bool
    execution_trace: Optional[ExecutionTrace]

    candidate_diff: str
    tried_diff_hashes: List[str]
    retry_count: int
    rejection_feedback: str

    verification_result: Optional[VerificationResult]
    critic_review: Optional[CriticReview]
    verified_bugs: List[VerifiedBugReport]
    bundle_patch: str
    token_usage: Dict[str, Any]
    status: str
    error: str


EventCallback = Callable[[str, Dict[str, Any]], None]


def normalize_diff_hash(diff_text: str) -> str:
    """Hash normalized diff lines (ignoring index/metadata) for loop deduplication."""
    significant = [
        line.rstrip()
        for line in diff_text.splitlines()
        if line.startswith(("+++", "---", "+", "-")) and not line.startswith(("+++ b/", "--- a/"))
    ]
    payload = "\n".join(significant) if significant else diff_text.strip()
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_diff_from_edits(repo_path: Path, edits: List[CodeEdit]) -> tuple[str, str]:
    """
    Deterministically apply verbatim search/replace `CodeEdit` blocks in memory
    and emit a clean git-compatible unified diff via `difflib`.
    Returns `(unified_diff, error_message)`.
    """
    if not edits:
        return "", "No edits provided."

    root = repo_path.resolve()
    file_contents: Dict[str, str] = {}
    original_contents: Dict[str, str] = {}

    for edit in edits:
        rel = edit.file_path.replace("\\", "/").lstrip("./")
        if is_test_file(rel):
            return "", f"Anti-cheat rejection: cannot edit test file '{rel}'."
        target = (root / rel).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            return "", f"Path traversal blocked: {rel}"
        if not target.is_file():
            return "", f"Target file does not exist: {rel}"

        if rel not in file_contents:
            txt = target.read_text(encoding="utf-8", errors="replace")
            original_contents[rel] = txt
            file_contents[rel] = txt

        current = file_contents[rel]
        if edit.search_block not in current:
            norm_search = "\n".join(ln.rstrip() for ln in edit.search_block.splitlines())
            norm_current = "\n".join(ln.rstrip() for ln in current.splitlines())
            if norm_search not in norm_current:
                return "", f"search_block not found verbatim in {rel}."
            current = norm_current

        if current.count(edit.search_block) > 1 and edit.search_block in current:
            return "", f"search_block matched multiple locations in {rel}; include more context."

        if edit.search_block in current:
            file_contents[rel] = current.replace(edit.search_block, edit.replace_block, 1)
        else:
            norm_search = "\n".join(ln.rstrip() for ln in edit.search_block.splitlines())
            norm_replace = "\n".join(ln.rstrip() for ln in edit.replace_block.splitlines())
            file_contents[rel] = current.replace(norm_search, norm_replace, 1)

    diff_chunks: List[str] = []
    for rel, new_text in file_contents.items():
        old_lines = original_contents[rel].splitlines(keepends=True)
        new_lines = new_text.splitlines(keepends=True)
        if old_lines and not old_lines[-1].endswith("\n"):
            old_lines[-1] += "\n"
        if new_lines and not new_lines[-1].endswith("\n"):
            new_lines[-1] += "\n"
        udiff = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
                n=3,
            )
        )
        if udiff:
            diff_chunks.append("".join(udiff))

    return "\n".join(diff_chunks), ""


def check_public_entrypoint_gate(
    repro_code: str, target_symbol: str, public_symbols: List[Dict[str, Any]]
) -> tuple[bool, str]:
    """
    Fail-First Public Entry-Point Gate:
    Ensure `repro_test_code` is valid Python, contains at least one `test_*` function,
    and invokes at least one known public symbol (never targeting private `_helper` methods).
    """
    if not repro_code.strip():
        return False, "Reproduction test code is empty."
    try:
        tree = ast.parse(repro_code)
    except SyntaxError as exc:
        return False, f"Reproduction test has syntax error: {exc}"

    test_fns = [
        n.name
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
    ]
    if not test_fns:
        return False, "Reproduction test must define at least one `test_*` function."

    if target_symbol.split(".")[-1].startswith("_"):
        return False, f"Target symbol '{target_symbol}' is private (`_`-prefixed)."

    public_names = {s["name"] for s in public_symbols}
    target_leaf = target_symbol.split(".")[-1] if target_symbol else ""
    referenced_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            referenced_names.add(node.id)
        elif isinstance(node, ast.Attribute):
            referenced_names.add(node.attr)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                referenced_names.add(alias.name)
                if alias.name.startswith("_"):
                    return False, f"Repro test imports private symbol '{alias.name}'."

    if public_names and not (referenced_names & public_names):
        if target_leaf and target_leaf in referenced_names:
            return True, ""
        return False, "Repro test does not reference any indexed public entrypoint."

    return True, ""


def init_cumulative_branch(repo_path: Path) -> str:
    """Create & checkout cumulative `audit-verified-branch` and return its base commit SHA."""
    repo = Repo(repo_path)
    with repo.config_writer() as cw:
        cw.set_value("user", "name", "Bug Auditor Agent")
        cw.set_value("user", "email", "auditor@local.sandbox")
    repo.git.checkout("-B", VERIFIED_BRANCH_NAME)
    return repo.head.commit.hexsha


def apply_and_commit_verified_patch(
    repo_path: Path, diff_text: str, commit_message: str, base_sha: str
) -> str:
    """
    Sequentially apply a verified patch onto `audit-verified-branch`, commit it,
    and return the clean cumulative `git diff <base_sha>..HEAD` bundle.
    """
    patch_file = repo_path / ".audit_verified_step.patch"
    patch_file.write_text(diff_text.rstrip("\n") + "\n", encoding="utf-8")
    try:
        proc = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", str(patch_file.name)],
            cwd=str(repo_path),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to apply verified patch to {VERIFIED_BRANCH_NAME}: "
                f"{(proc.stderr or proc.stdout).strip()}"
            )
    finally:
        if patch_file.exists():
            patch_file.unlink()

    repo = Repo(repo_path)
    repo.git.add(A=True)
    if repo.is_dirty(index=True, working_tree=True):
        repo.index.commit(commit_message)

    return repo.git.diff(base_sha, "HEAD")


class AuditAgentOrchestrator:
    """
    4-Stage Neuro-Symbolic LangGraph Orchestrator:
      Stage 1: Map & Bootstrap (AST + Specs + Multi-Service Internal Network)
      Stage 2: Audit & Reproduce (Wrong-Spec Auditing + Fail-First + Indirect Injection Defense)
      Stage 3: Localize & Patch (SBFL + Diff Deduplication + Global Token Budget)
      Stage 4: Verify & Judge (unidiff + Repeat Stability + Critic + Sequential Branch Commit)
    """

    def __init__(
        self,
        settings: Optional[Settings] = None,
        emit_event: Optional[EventCallback] = None,
        is_cancelled: Optional[Callable[[], bool]] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.emit_event = emit_event or (lambda _t, _d: None)
        self.is_cancelled = is_cancelled or (lambda: False)
        self.router = ModelRouter(self.settings)
        self.docker = DockerRunner(self.settings)
        self.bootstrapper = AutoBootstrapper(self.docker)
        self.tracer = ExecutionTracer(self.docker)
        self.verifier = BidirectionalVerifier(self.docker)
        self._active_index: Optional[CodebaseIndex] = None
        self._service_ctx: Optional[ServiceNetworkContext] = None
        self._token_tracker = SessionTokenTracker(
            max_session_tokens=self.settings.max_session_tokens
        )

    def _log(self, level: str, message: str, stage: str = "") -> None:
        self.emit_event(
            "log",
            {
                "level": level,
                "stage": stage,
                "message": message,
                "timestamp": time.time(),
            },
        )

    def _emit_token_usage(self, snapshot: Optional[Dict[str, Any]] = None) -> None:
        snap = snapshot or self._token_tracker.snapshot()
        self.emit_event("token_usage", snap)

    def _stage(
        self,
        stage_id: int,
        name: str,
        status: Literal["active", "completed", "failed"],
        detail: str = "",
        metrics: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.emit_event(
            "stage",
            {
                "stage_id": stage_id,
                "name": name,
                "status": status,
                "detail": detail,
                "metrics": metrics or {},
                "timestamp": time.time(),
            },
        )

    def build_graph(self) -> Any:
        workflow = StateGraph(AuditGraphState)

        workflow.add_node("map_and_bootstrap", self._node_map_and_bootstrap)
        workflow.add_node("audit_and_reproduce", self._node_audit_and_reproduce)
        workflow.add_node("localize_and_patch", self._node_localize_and_patch)
        workflow.add_node("verify_and_judge", self._node_verify_and_judge)

        workflow.set_entry_point("map_and_bootstrap")

        workflow.add_conditional_edges(
            "map_and_bootstrap",
            self._route_after_bootstrap,
            {"audit": "audit_and_reproduce", "end": END},
        )
        workflow.add_conditional_edges(
            "audit_and_reproduce",
            self._route_after_audit,
            {
                "patch": "localize_and_patch",
                "next_target": "audit_and_reproduce",
                "end": END,
            },
        )
        workflow.add_conditional_edges(
            "localize_and_patch",
            self._route_after_patch,
            {
                "verify": "verify_and_judge",
                "retry_patch": "localize_and_patch",
                "next_target": "audit_and_reproduce",
                "end": END,
            },
        )
        workflow.add_conditional_edges(
            "verify_and_judge",
            self._route_after_verify,
            {
                "retry_patch": "localize_and_patch",
                "next_target": "audit_and_reproduce",
                "end": END,
            },
        )
        return workflow.compile()

    def run_audit(
        self,
        audit_id: str,
        repo_source: str,
        branch: Optional[str] = None,
        commit_hash: Optional[str] = None,
        max_bugs: int = 2,
        run_hypothesis: bool = True,
    ) -> AuditGraphState:
        self.router.ensure_api_key()
        self._token_tracker = SessionTokenTracker(
            max_session_tokens=self.settings.max_session_tokens
        )
        self._emit_token_usage()

        graph = self.build_graph()
        initial_state: AuditGraphState = {
            "audit_id": audit_id,
            "repo_source": repo_source,
            "branch": branch,
            "commit_hash": commit_hash,
            "max_bugs": max_bugs,
            "run_hypothesis": run_hypothesis,
            "current_target_idx": 0,
            "verified_bugs": [],
            "bundle_patch": "",
            "tried_diff_hashes": [],
            "retry_count": 0,
            "rejection_feedback": "",
            "token_usage": self._token_tracker.snapshot(),
            "status": "running",
        }
        final_state: AuditGraphState = initial_state
        try:
            final_state = graph.invoke(initial_state)
            final_state["token_usage"] = self._token_tracker.snapshot()
        finally:
            if self._service_ctx is not None:
                self._log("info", f"Tearing down internal service network {self._service_ctx.network_name}...", "cleanup")
                self.docker.teardown_service_network(self._service_ctx)
                self._service_ctx = None
            audit_img = final_state.get("audit_image", "")
            if audit_img:
                self.docker.cleanup_audit_image(audit_img)
            if self._active_index is not None:
                self._active_index.close()
                self._active_index = None
        return final_state

    # ------------------------------------------------------------------
    # STAGE 1: MAP & BOOTSTRAP
    # ------------------------------------------------------------------
    def _node_map_and_bootstrap(self, state: AuditGraphState) -> Dict[str, Any]:
        if self.is_cancelled():
            return {"status": "cancelled", "error": "Audit cancelled by user."}

        self._stage(1, "Repo Map & Env Setup", "active", "Cloning repository and indexing AST...")
        audit_id = state["audit_id"]
        ws_root = self.settings.ensure_workspace_root()
        repo_dir = ws_root / audit_id / "repo"

        try:
            self._log("info", f"Preparing target repository: {state['repo_source']}", "map")
            prep = prepare_target_repository(
                repo_source=state["repo_source"],
                destination=repo_dir,
                branch=state.get("branch"),
                commit_hash=state.get("commit_hash"),
                strip_future_commits=True,
            )
            repo_path = Path(prep["repo_path"])
            base_sha = init_cumulative_branch(repo_path)
            self._log(
                "info",
                f"Checked out {prep['head_sha']} onto cumulative branch `{VERIFIED_BRANCH_NAME}`.",
                "map",
            )

            # Tree-sitter AST, call graph & semantic spec extraction
            index = CodebaseIndex(repo_path)
            index_stats = index.build()
            self._active_index = index
            repo_map = index.get_repo_map(max_symbols=120)
            self._log(
                "info",
                f"Tree-sitter indexed {index_stats['files_indexed']} files, "
                f"{index_stats['symbols_indexed']} symbols, {index_stats['call_edges']} call edges.",
                "map",
            )

            # Git churn + Static triage capped at MAX_AUDIT_FILES
            hotspots = analyze_git_hotspots(repo_path, commit_limit=20)
            recent_git = get_recent_diff_summary(repo_path, commit_count=5)
            static_res = run_static_triage(repo_path)
            file_budget = min(
                self.settings.max_audit_files, self.settings.max_hotspots_per_audit
            )
            ranked = rank_target_files(
                codebase_index=index,
                hotspots=hotspots,
                static_findings=static_res["findings"],
                limit=file_budget,
            )
            self._log(
                "info",
                f"Static triage: {static_res['ruff_count']} Ruff, {static_res['semgrep_count']} Semgrep findings; "
                f"ranked {len(ranked)} target file(s) (budget MAX_AUDIT_FILES={file_budget}).",
                "map",
            )

            if not ranked:
                self._stage(1, "Repo Map & Env Setup", "failed", "No auditable source files found.")
                return {
                    "repo_path": str(repo_path),
                    "base_sha": base_sha,
                    "head_sha": prep["head_sha"],
                    "status": "completed",
                    "error": "No auditable source files ranked.",
                    "ranked_targets": [],
                }

            # Docker sandbox bootstrap + multi-service internal bridge + baseline health check
            self._log("info", "Bootstrapping isolated Docker sandbox & companion services...", "bootstrap")
            (
                audit_image,
                plan,
                baseline,
                install_logs,
                service_ctx,
            ) = self.bootstrapper.bootstrap_and_check_baseline(
                run_id=audit_id, repo_path=repo_path
            )
            self._service_ctx = service_ctx

            for ilog in install_logs:
                lvl = "info" if ilog.exit_code == 0 else "warn"
                self._log(
                    lvl,
                    f"[bootstrap] `{ilog.command}` -> exit {ilog.exit_code} ({ilog.duration_seconds}s)",
                    "bootstrap",
                )

            if service_ctx is not None:
                self._log(
                    "success",
                    f"Started isolated internal Docker network `{service_ctx.network_name}` "
                    f"with companion services: {', '.join(service_ctx.ready_services)}",
                    "bootstrap",
                )

            self._log(
                "success" if baseline.failed == 0 else "warn",
                f"Baseline health check ({plan.ecosystem}): {baseline.passed} passed, "
                f"{baseline.failed} failed, {baseline.skipped} skipped.",
                "bootstrap",
            )

            metrics = {
                "files_indexed": index_stats["files_indexed"],
                "symbols_indexed": index_stats["symbols_indexed"],
                "ranked_targets": len(ranked),
                "baseline_passed": baseline.passed,
                "baseline_failed": baseline.failed,
                "services": len(plan.services),
                "ecosystem": plan.ecosystem,
            }
            self._stage(1, "Repo Map & Env Setup", "completed", "AST map & sandbox baseline ready", metrics)
            return {
                "repo_path": str(repo_path),
                "base_sha": base_sha,
                "head_sha": prep["head_sha"],
                "audit_image": audit_image,
                "manifest_summary": asdict(plan),
                "baseline_result": baseline,
                "index_stats": index_stats,
                "repo_map": repo_map,
                "recent_git_summary": recent_git,
                "ranked_targets": ranked,
                "current_target_idx": 0,
            }
        except Exception as exc:
            logger.exception("Stage 1 failed")
            self._log("error", f"Stage 1 error: {exc}", "map")
            self._stage(1, "Repo Map & Env Setup", "failed", str(exc))
            return {"status": "failed", "error": str(exc)}

    def _route_after_bootstrap(self, state: AuditGraphState) -> str:
        if state.get("status") in ("failed", "cancelled", "completed"):
            return "end"
        if not state.get("ranked_targets"):
            return "end"
        return "audit"

    # ------------------------------------------------------------------
    # STAGE 2: AUDIT & REPRODUCE
    # ------------------------------------------------------------------
    def _node_audit_and_reproduce(self, state: AuditGraphState) -> Dict[str, Any]:
        if self.is_cancelled():
            return {"status": "cancelled", "error": "Audit cancelled by user."}

        if self._token_tracker.is_budget_exceeded():
            self._log(
                "warn",
                f"Global token budget ({self.settings.max_session_tokens}) reached; stopping gracefully.",
                "budget",
            )
            self._stage(2, "Bug Hunting & Fail-First Proof", "completed", "Stopped at session token budget")
            return {"status": "completed"}

        ranked = state.get("ranked_targets") or []
        idx = state.get("current_target_idx", 0)
        verified = state.get("verified_bugs") or []
        max_bugs = state.get("max_bugs", 2)

        if len(verified) >= max_bugs or idx >= len(ranked):
            self._stage(2, "Bug Hunting & Fail-First Proof", "completed", f"Audited {idx} target(s)")
            return {"status": "completed"}

        target = ranked[idx]
        repo_path = Path(state["repo_path"])
        index = self._active_index
        assert index is not None

        self._stage(
            2,
            "Bug Hunting & Fail-First Proof",
            "active",
            f"Auditing target {idx + 1}/{len(ranked)}: {target.file_path}",
            {"target_file": target.file_path, "score": target.score},
        )
        self._log("info", f"Auditing target [{idx + 1}/{len(ranked)}]: {target.file_path} (score={target.score})", "audit")

        try:
            file_syms = index.get_file_symbols(target.file_path)
            findings_txt = "\n".join(
                f"- [{f.tool}/{f.severity}] L{f.line} {f.rule_id}: {f.message}"
                for f in target.findings[:15]
            ) or "(None)"
            sym_txt = "\n".join(
                f"- {'PUB' if s['is_public'] else 'INT'} {s['kind']} {s['qualified_name']} (L{s['start_line']}-L{s['end_line']}): {s['signature']}"
                for s in file_syms[:35]
            ) or "(No symbols extracted)"

            scout_prompt = (
                f"Target File: {target.file_path}\n"
                f"Reasons Ranked: {', '.join(target.reasons)}\n\n"
                f"Static Findings:\n{wrap_untrusted_repo_data('static_findings', findings_txt)}\n\n"
                f"File Symbols:\n{wrap_untrusted_repo_data('file_symbols', sym_txt)}\n\n"
                f"Recent Repo Commits:\n{wrap_untrusted_repo_data('git_log', state.get('recent_git_summary', ''))}\n\n"
                f"Select up to 6 code windows (max {self.settings.max_file_window_lines} lines each) to inspect."
            )
            plan: ScoutTriagePlan = self.router.invoke_structured(
                role="scout",
                schema=ScoutTriagePlan,
                messages=[("system", SCOUT_SYSTEM_PROMPT), ("human", scout_prompt)],
                token_tracker=self._token_tracker,
                on_token_update=self._emit_token_usage,
            )

            windows_to_read = list(plan.windows)
            if not windows_to_read:
                windows_to_read.append(
                    WindowRequest(
                        file_path=target.file_path,
                        start_line=1,
                        end_line=self.settings.max_file_window_lines,
                    )
                )

            window_snippets: List[str] = []
            for win in windows_to_read[:6]:
                try:
                    res = read_file_window(
                        repo_path,
                        win.file_path,
                        win.start_line,
                        win.end_line,
                        max_lines=self.settings.max_file_window_lines,
                    )
                    window_snippets.append(
                        f"### {res.file_path} (L{res.start_line}-L{res.end_line} of {res.total_lines})\n"
                        + wrap_untrusted_repo_data(
                            f"{res.file_path}:L{res.start_line}-L{res.end_line}",
                            res.content,
                        )
                    )
                except Exception as exc:
                    self._log("warn", f"Skipped window {win.file_path}: {exc}", "audit")

            search_snippets: List[str] = []
            for q in plan.search_queries[:3]:
                hits = search_code(repo_path, q, max_results=12)
                if hits:
                    lines = [f"  {h.file_path}:{h.line}: {h.text}" for h in hits]
                    search_snippets.append(
                        f"Search `{q}`:\n"
                        + wrap_untrusted_repo_data("ripgrep_hits", "\n".join(lines))
                    )

            public_eps = index.get_public_entrypoints(file_filter=[target.file_path], limit=12)
            all_public_eps = index.get_public_entrypoints(limit=80)
            cg_lines: List[str] = []
            for ep in public_eps[:5]:
                nb = index.get_symbol_neighborhood(ep["name"])
                callers = ", ".join(f"{c['caller_file']}:{c['line']}" for c in nb["callers"][:4]) or "none"
                callees = ", ".join(c["callee_name"] for c in nb["callees"][:6]) or "none"
                cg_lines.append(f"- {ep['qualified_name']} -> callers: [{callers}] | callees: [{callees}]")

            semantic_spec = index.get_semantic_spec_context(target.file_path)

            hyp_note = (
                "You may also use `hypothesis` (`@given(...)`) to expose edge-case/boundary failures where helpful."
                if state.get("run_hypothesis", True)
                else "Write deterministic `pytest` test cases."
            )

            auditor_prompt = (
                f"Target File: {target.file_path}\n"
                f"Scout Triage Notes: {wrap_untrusted_repo_data('scout_notes', plan.triage_notes)}\n\n"
                "Available Public Entrypoints in this File:\n"
                + wrap_untrusted_repo_data(
                    "public_entrypoints",
                    "\n".join(f"- {ep['qualified_name']} ({ep['signature']})" for ep in public_eps)
                    or "(check repo map)",
                )
                + "\n\nDocumented Intent & Semantic Specs (Docstrings, Contracts, Route Schemas, README):\n"
                + wrap_untrusted_repo_data("semantic_spec", semantic_spec)
                + "\n\nCall-Graph Neighborhood:\n"
                + wrap_untrusted_repo_data("call_graph", "\n".join(cg_lines) or "(none)")
                + "\n\nRepository Map Excerpt:\n"
                + wrap_untrusted_repo_data("repo_map", state.get("repo_map", "")[:3000])
                + "\n\nStatic Findings:\n"
                + wrap_untrusted_repo_data("static_findings", findings_txt)
                + "\n\nBounded Source Windows (<=150 lines each):\n"
                + "\n\n".join(window_snippets)
                + ("\n\nRipgrep Search Results:\n" + "\n".join(search_snippets) if search_snippets else "")
                + f"\n\n{hyp_note}\n"
                "Compare documented intent against actual implementation behavior, identify ONE real bug "
                "(crash OR silent wrong-spec/authorization flaw), and write `test_audit_repro.py` invoking a PUBLIC entrypoint. "
                "If no genuine bug exists in these windows, set `found_bug=False`."
            )

            hyp: BugHypothesis = self.router.invoke_structured(
                role="reasoning",
                schema=BugHypothesis,
                messages=[("system", AUDITOR_SYSTEM_PROMPT), ("human", auditor_prompt)],
                token_tracker=self._token_tracker,
                on_token_update=self._emit_token_usage,
            )

            if not hyp.found_bug:
                self._log("info", f"No concrete bug found in {target.file_path}; advancing.", "audit")
                return {
                    "current_hypothesis": None,
                    "current_target_idx": idx + 1,
                    "retry_count": 0,
                    "tried_diff_hashes": [],
                    "rejection_feedback": "",
                }

            gate_ok, gate_err = check_public_entrypoint_gate(
                hyp.repro_test_code, hyp.target_symbol, all_public_eps
            )
            if not gate_ok:
                self._log("warn", f"Public Entry-Point Gate rejected hypothesis '{hyp.title}': {gate_err}", "audit")
                return {
                    "current_hypothesis": None,
                    "current_target_idx": idx + 1,
                    "retry_count": 0,
                    "tried_diff_hashes": [],
                    "rejection_feedback": "",
                }

            check_flakiness = hyp.suspected_concurrency or is_suspected_concurrency_bug(
                hyp.title, hyp.summary, hyp.root_cause_hypothesis, hyp.repro_test_code
            )

            # Gate B: Fail-First Verification on Unpatched Repo in Sandbox
            repro_rel = "test_audit_repro.py"
            repro_file = repo_path / repro_rel
            repro_file.write_text(hyp.repro_test_code, encoding="utf-8")
            try:
                cmd = f"python -m pytest {repro_rel} -v --tb=short"
                if check_flakiness:
                    cmd = f"{cmd} --count={self.settings.flakiness_repeat_count}"
                fail_res = self.docker.run_offline_command(
                    image_tag=state["audit_image"],
                    repo_path=repo_path,
                    command=cmd,
                    network_name=self._service_ctx.network_name if self._service_ctx else None,
                    extra_env=self._service_ctx.service_env if self._service_ctx else None,
                )
            finally:
                if repro_file.exists():
                    repro_file.unlink()

            if fail_res.exit_code != 1:
                self._log(
                    "warn",
                    f"Fail-First Gate discarded '{hyp.title}': expected exit_code=1 on unpatched repo, got {fail_res.exit_code}.",
                    "audit",
                )
                return {
                    "current_hypothesis": None,
                    "current_target_idx": idx + 1,
                    "retry_count": 0,
                    "tried_diff_hashes": [],
                    "rejection_feedback": "",
                }

            flaky_tag = " [Concurrency 5x Repeat Mode]" if check_flakiness else ""
            self._log("success", f"Fail-First proof confirmed for '{hyp.title}' ({hyp.severity}) via `{hyp.target_symbol}`{flaky_tag}!", "audit")
            self._stage(
                2,
                "Bug Hunting & Fail-First Proof",
                "completed",
                f"Reproduced bug: {hyp.title}",
                {"bug_title": hyp.title, "severity": hyp.severity, "flaky_mode": check_flakiness},
            )
            return {
                "current_hypothesis": hyp,
                "repro_test_relpath": repro_rel,
                "repro_test_code": hyp.repro_test_code,
                "check_flakiness": check_flakiness,
                "execution_trace": None,
                "retry_count": 0,
                "tried_diff_hashes": [],
                "rejection_feedback": "",
            }
        except BudgetExceededError as exc:
            self._log("warn", f"{exc} Returning verified bugs found so far.", "budget")
            self._stage(2, "Bug Hunting & Fail-First Proof", "completed", "Session token budget reached")
            return {"status": "completed", "current_hypothesis": None}
        except Exception as exc:
            logger.exception("Stage 2 failed on %s", target.file_path)
            self._log("warn", f"Audit step error on {target.file_path}: {exc}", "audit")
            return {
                "current_hypothesis": None,
                "current_target_idx": idx + 1,
            }

    def _route_after_audit(self, state: AuditGraphState) -> str:
        if state.get("status") in ("failed", "cancelled", "completed"):
            return "end"
        if state.get("current_hypothesis") is not None:
            return "patch"
        ranked = state.get("ranked_targets") or []
        if state.get("current_target_idx", 0) < len(ranked):
            return "next_target"
        return "end"

    # ------------------------------------------------------------------
    # STAGE 3: LOCALIZE & PATCH
    # ------------------------------------------------------------------
    def _node_localize_and_patch(self, state: AuditGraphState) -> Dict[str, Any]:
        if self.is_cancelled():
            return {"status": "cancelled", "error": "Audit cancelled by user."}

        if self._token_tracker.is_budget_exceeded():
            self._log("warn", "Global token budget reached before patch synthesis.", "budget")
            return {"status": "completed", "current_hypothesis": None}

        hyp = state["current_hypothesis"]
        assert hyp is not None
        repo_path = Path(state["repo_path"])
        retry_count = state.get("retry_count", 0)
        tried_hashes = list(state.get("tried_diff_hashes") or [])
        repro_rel = state["repro_test_relpath"]

        self._stage(
            3,
            "Root-Cause & Patching",
            "active",
            f"Tracing coverage & synthesizing patch (attempt {retry_count + 1}/{self.settings.max_retries})",
            {"attempt": retry_count + 1, "max_retries": self.settings.max_retries},
        )

        trace = state.get("execution_trace")
        if trace is None:
            repro_file = repo_path / repro_rel
            repro_file.write_text(state["repro_test_code"], encoding="utf-8")
            try:
                baseline: BaselineResult = state["baseline_result"]
                self._log("info", "Running coverage.py Spectrum-Based Fault Localization...", "trace")
                trace = self.tracer.trace_failure(
                    audit_image=state["audit_image"],
                    repo_path=repo_path,
                    repro_test_relpath=repro_rel,
                    passing_baseline_tests=baseline.passing_tests,
                    network_name=self._service_ctx.network_name if self._service_ctx else None,
                    extra_env=self._service_ctx.service_env if self._service_ctx else None,
                )
                self._log(
                    "info",
                    f"SBFL identified {len(trace.suspicious_locations)} suspicious line(s).",
                    "trace",
                )
            finally:
                if repro_file.exists():
                    repro_file.unlink()

        window_blocks: List[str] = []
        seen_files: set[str] = set()
        for loc in trace.suspicious_locations:
            if loc.file_path in seen_files:
                continue
            seen_files.add(loc.file_path)
            start_l = max(1, loc.line - 50)
            end_l = start_l + self.settings.max_file_window_lines - 1
            try:
                win = read_file_window(
                    repo_path,
                    loc.file_path,
                    start_l,
                    end_l,
                    max_lines=self.settings.max_file_window_lines,
                )
                window_blocks.append(
                    f"### {win.file_path} (L{win.start_line}-L{win.end_line})\n"
                    + wrap_untrusted_repo_data(
                        f"{win.file_path}:L{win.start_line}-L{win.end_line}",
                        win.content,
                    )
                )
            except Exception:
                pass
            if len(window_blocks) >= 4:
                break

        if hyp.file_path and hyp.file_path not in seen_files:
            try:
                win = read_file_window(
                    repo_path,
                    hyp.file_path,
                    1,
                    self.settings.max_file_window_lines,
                    max_lines=self.settings.max_file_window_lines,
                )
                window_blocks.append(
                    f"### {win.file_path} (L{win.start_line}-L{win.end_line})\n"
                    + wrap_untrusted_repo_data(
                        f"{win.file_path}:L{win.start_line}-L{win.end_line}",
                        win.content,
                    )
                )
            except Exception:
                pass

        feedback = state.get("rejection_feedback", "")
        feedback_section = (
            f"\nPREVIOUS ATTEMPT REJECTED:\n{wrap_untrusted_repo_data('rejection_feedback', feedback)}\n"
            "Do NOT repeat the same diff. Address every objection cleanly.\n"
            if feedback
            else ""
        )

        patch_prompt = (
            f"Bug Title: {hyp.title}\n"
            f"Summary: {hyp.summary}\n"
            f"Target Symbol: {hyp.target_symbol}\n"
            f"Hypothesis: {hyp.root_cause_hypothesis}\n\n"
            f"Reproduction Test (`{repro_rel}`):\n"
            f"{wrap_untrusted_repo_data('repro_test', state['repro_test_code'])}\n\n"
            f"SBFL Suspicious Lines:\n"
            f"{wrap_untrusted_repo_data('sbfl_trace', trace.coverage_summary)}\n\n"
            f"Failing Traceback:\n"
            f"{wrap_untrusted_repo_data('traceback', trace.traceback_excerpt[-2500:])}\n\n"
            f"Source Windows:\n" + "\n\n".join(window_blocks)
            + feedback_section
        )

        try:
            candidate: PatchCandidate = self.router.invoke_structured(
                role="reasoning",
                schema=PatchCandidate,
                messages=[("system", PATCH_SYSTEM_PROMPT), ("human", patch_prompt)],
                token_tracker=self._token_tracker,
                on_token_update=self._emit_token_usage,
            )
            diff_text = ""
            if candidate.edits:
                diff_text, edit_err = build_diff_from_edits(repo_path, candidate.edits)
                if edit_err:
                    self._log("warn", f"Patch edit build error: {edit_err}", "patch")
                    return {
                        "execution_trace": trace,
                        "candidate_diff": "",
                        "retry_count": retry_count + 1,
                        "rejection_feedback": f"Edit application error: {edit_err}",
                    }
            elif candidate.unified_diff.strip():
                diff_text = candidate.unified_diff.strip() + "\n"
            else:
                return {
                    "execution_trace": trace,
                    "candidate_diff": "",
                    "retry_count": retry_count + 1,
                    "rejection_feedback": "Patch model produced neither edits nor a unified_diff.",
                }

            diff_hash = normalize_diff_hash(diff_text)
            if diff_hash in tried_hashes:
                self._log("warn", "Diff-deduplication triggered: candidate diff already tried.", "patch")
                return {
                    "execution_trace": trace,
                    "candidate_diff": "",
                    "retry_count": retry_count + 1,
                    "rejection_feedback": "Duplicate diff detected. Synthesize a substantively different root-cause fix.",
                }

            tried_hashes.append(diff_hash)
            self._log("info", f"Synthesized candidate patch ({len(diff_text.splitlines())} diff lines).", "patch")
            self._stage(3, "Root-Cause & Patching", "completed", "Candidate patch synthesized")
            return {
                "execution_trace": trace,
                "candidate_diff": diff_text,
                "tried_diff_hashes": tried_hashes,
            }
        except BudgetExceededError as exc:
            self._log("warn", f"{exc} Stopping gracefully.", "budget")
            return {"status": "completed", "current_hypothesis": None, "candidate_diff": ""}
        except Exception as exc:
            logger.exception("Patch synthesis failed")
            self._log("warn", f"Patch synthesis error: {exc}", "patch")
            return {
                "execution_trace": trace,
                "candidate_diff": "",
                "retry_count": retry_count + 1,
                "rejection_feedback": str(exc),
            }

    def _route_after_patch(self, state: AuditGraphState) -> str:
        if state.get("status") in ("failed", "cancelled", "completed"):
            return "end"
        if state.get("candidate_diff"):
            return "verify"
        if state.get("retry_count", 0) < self.settings.max_retries:
            return "retry_patch"
        return "next_target"

    # ------------------------------------------------------------------
    # STAGE 4: VERIFY & JUDGE
    # ------------------------------------------------------------------
    def _node_verify_and_judge(self, state: AuditGraphState) -> Dict[str, Any]:
        if self.is_cancelled():
            return {"status": "cancelled", "error": "Audit cancelled by user."}

        hyp = state["current_hypothesis"]
        assert hyp is not None
        repo_path = Path(state["repo_path"])
        retry_count = state.get("retry_count", 0)
        idx = state.get("current_target_idx", 0)
        candidate_diff = state["candidate_diff"]
        trace: ExecutionTrace = state["execution_trace"]  # type: ignore[assignment]
        check_flakiness = bool(state.get("check_flakiness", False))

        self._stage(
            4,
            "Bi-Directional Verification & Critic",
            "active",
            "Running unidiff gate, bi-directional Docker checks, and Diff Critic...",
        )

        self._log("info", "Running unidiff anti-cheat gate & bi-directional sandbox verification...", "verify")
        ver = self.verifier.verify(
            audit_image=state["audit_image"],
            repo_path=repo_path,
            repro_test_relpath=state["repro_test_relpath"],
            repro_test_code=state["repro_test_code"],
            candidate_diff=candidate_diff,
            baseline=state["baseline_result"],
            check_flakiness=check_flakiness,
            repeat_count=self.settings.flakiness_repeat_count,
            network_name=self._service_ctx.network_name if self._service_ctx else None,
            extra_env=self._service_ctx.service_env if self._service_ctx else None,
        )

        if not ver.verified:
            self._log("warn", f"Verification gate rejected patch: {ver.rejection_reason}", "verify")
            next_retry = retry_count + 1
            if next_retry >= self.settings.max_retries:
                self._stage(4, "Bi-Directional Verification & Critic", "failed", ver.rejection_reason)
                return {
                    "verification_result": ver,
                    "current_hypothesis": None,
                    "current_target_idx": idx + 1,
                    "retry_count": 0,
                    "rejection_feedback": "",
                }
            return {
                "verification_result": ver,
                "retry_count": next_retry,
                "rejection_feedback": ver.rejection_reason,
            }

        self._log(
            "success",
            "Bi-Directional Proof PASSED"
            + (
                f" ({self.settings.flakiness_repeat_count}/{self.settings.flakiness_repeat_count} stability runs)."
                if ver.flaky_mode
                else " (Before: FAIL -> After: PASS -> Suite: PASS -> Reverse: FAIL)."
            ),
            "verify",
        )

        # Second-Model Diff Critic Review
        if self._token_tracker.is_budget_exceeded():
            self._log("warn", "Global token budget reached before Diff Critic; stopping.", "budget")
            return {"status": "completed", "current_hypothesis": None}

        self._log("info", "Submitting passing patch to Second-Model Diff Critic...", "critic")
        critic_prompt = (
            f"Bug Title: {hyp.title}\n"
            f"Root Cause Hypothesis: {hyp.root_cause_hypothesis}\n\n"
            f"Execution Trace (SBFL):\n"
            f"{wrap_untrusted_repo_data('sbfl_trace', trace.coverage_summary)}\n\n"
            f"Reproduction Test (`{state['repro_test_relpath']}`):\n"
            f"{wrap_untrusted_repo_data('repro_test', state['repro_test_code'])}\n\n"
            f"Candidate Git Diff:\n"
            f"{wrap_untrusted_repo_data('candidate_diff', candidate_diff)}\n\n"
            "Verify that this patch fixes the genuine root cause without symptom band-aids or missed sibling edge cases."
        )
        try:
            review: CriticReview = self.router.invoke_structured(
                role="critic",
                schema=CriticReview,
                messages=[("system", CRITIC_SYSTEM_PROMPT), ("human", critic_prompt)],
                token_tracker=self._token_tracker,
                on_token_update=self._emit_token_usage,
            )
        except BudgetExceededError as exc:
            self._log("warn", f"{exc} Stopping gracefully.", "budget")
            return {"status": "completed", "current_hypothesis": None}

        if not review.approved:
            reason = (
                f"Diff Critic rejected patch (symptom_patch={review.is_symptom_patch}): "
                f"{review.rationale} | Required fixes: {review.required_fixes}"
            )
            self._log("warn", reason, "critic")
            next_retry = retry_count + 1
            if next_retry >= self.settings.max_retries:
                self._stage(4, "Bi-Directional Verification & Critic", "failed", reason)
                return {
                    "verification_result": ver,
                    "critic_review": review,
                    "current_hypothesis": None,
                    "current_target_idx": idx + 1,
                    "retry_count": 0,
                    "rejection_feedback": "",
                }
            return {
                "verification_result": ver,
                "critic_review": review,
                "retry_count": next_retry,
                "rejection_feedback": reason,
            }

        # Sequential Patching: commit verified patch onto `audit-verified-branch`
        # so subsequent bugs are sliced, traced, and patched without merge collisions!
        bundle_patch = state.get("bundle_patch", "")
        updated_baseline: BaselineResult = state["baseline_result"]
        updated_repo_map = state.get("repo_map", "")
        try:
            bundle_patch = apply_and_commit_verified_patch(
                repo_path=repo_path,
                diff_text=candidate_diff,
                commit_message=f"fix(audit): {hyp.title[:72]}",
                base_sha=state["base_sha"],
            )
            self.emit_event("bundle_updated", {"bundle_patch": bundle_patch})
            self._log(
                "info",
                f"Committed verified patch onto `{VERIFIED_BRANCH_NAME}`; refreshing AST & baseline suite...",
                "verify",
            )
            if self._active_index is not None:
                self._active_index.build()
                updated_repo_map = self._active_index.get_repo_map(max_symbols=120)

            suite_cmd = updated_baseline.test_command or "python -m pytest -v --tb=short"
            s_res = self.docker.run_offline_command(
                image_tag=state["audit_image"],
                repo_path=repo_path,
                command=suite_cmd,
                network_name=self._service_ctx.network_name if self._service_ctx else None,
                extra_env=self._service_ctx.service_env if self._service_ctx else None,
            )
            refreshed = parse_pytest_output(
                f"{s_res.stdout}\n{s_res.stderr}".strip(), s_res.exit_code
            )
            refreshed.test_command = suite_cmd
            refreshed.duration_seconds = s_res.duration_seconds
            updated_baseline = refreshed
        except Exception as seq_exc:
            self._log("warn", f"Sequential branch commit notice: {seq_exc}", "verify")

        proof_timeline = {
            "before_patch": asdict(ver.before_patch) if ver.before_patch else None,
            "after_patch": asdict(ver.after_patch) if ver.after_patch else None,
            "existing_suite": asdict(ver.existing_suite) if ver.existing_suite else None,
            "reverse_check": asdict(ver.reverse_check) if ver.reverse_check else None,
            "flaky_mode": ver.flaky_mode,
            "repeat_count": ver.repeat_count,
        }
        report = VerifiedBugReport(
            bug_id=str(uuid.uuid4())[:8],
            title=hyp.title,
            summary=hyp.summary,
            severity=review.severity or hyp.severity,
            file_path=hyp.file_path,
            target_symbol=hyp.target_symbol,
            root_cause=hyp.root_cause_hypothesis,
            patch_diff=candidate_diff,
            repro_test_path=state["repro_test_relpath"],
            repro_test_code=state["repro_test_code"],
            suspicious_lines=[asdict(loc) for loc in trace.suspicious_locations[:12]],
            proof_timeline=proof_timeline,
            critic_rationale=review.rationale,
            attempts=retry_count + 1,
            flaky_mode=ver.flaky_mode,
            repeat_count=ver.repeat_count,
        )

        verified_list = list(state.get("verified_bugs") or [])
        verified_list.append(report)
        self.emit_event("bug_verified", asdict(report))
        self._log("success", f"Verified & Critic-Approved Bug #{len(verified_list)}: {report.title}", "critic")
        self._stage(
            4,
            "Bi-Directional Verification & Critic",
            "completed",
            f"Verified bug: {report.title}",
            {"verified_count": len(verified_list)},
        )

        return {
            "verification_result": ver,
            "critic_review": review,
            "verified_bugs": verified_list,
            "bundle_patch": bundle_patch,
            "baseline_result": updated_baseline,
            "repo_map": updated_repo_map,
            "execution_trace": None,
            "current_hypothesis": None,
            "current_target_idx": idx + 1,
            "retry_count": 0,
            "rejection_feedback": "",
        }

    def _route_after_verify(self, state: AuditGraphState) -> str:
        if state.get("status") in ("failed", "cancelled", "completed"):
            return "end"
        if state.get("current_hypothesis") is None:
            verified = state.get("verified_bugs") or []
            ranked = state.get("ranked_targets") or []
            if (
                len(verified) >= state.get("max_bugs", 2)
                or state.get("current_target_idx", 0) >= len(ranked)
                or self._token_tracker.is_budget_exceeded()
            ):
                return "end"
            return "next_target"
        if state.get("retry_count", 0) < self.settings.max_retries:
            return "retry_patch"
        return "next_target"
