from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import tomli
import yaml

from src.sandbox.docker_runner import (
    DockerRunner,
    SandboxCommandResult,
    ServiceNetworkContext,
    ServiceSpec,
    sanitize_sandbox_env,
)

STATEFUL_IMAGE_HINTS = (
    "postgres",
    "redis",
    "mongo",
    "mysql",
    "mariadb",
    "rabbitmq",
    "memcached",
    "elasticsearch",
    "opensearch",
    "minio",
    "localstack",
    "clickhouse",
    "cassandra",
    "neo4j",
)


@dataclass
class RepoManifestPlan:
    ecosystem: str  # python | node | mixed | unknown
    install_commands: List[str] = field(default_factory=list)
    test_command: str = "python -m pytest -v --tb=short"
    detected_files: List[str] = field(default_factory=list)
    services: List[ServiceSpec] = field(default_factory=list)


@dataclass
class BaselineResult:
    test_command: str
    exit_code: int
    total_tests: int
    passed: int
    failed: int
    skipped: int
    errors: int
    failing_tests: List[str] = field(default_factory=list)
    passing_tests: List[str] = field(default_factory=list)
    raw_output: str = ""
    duration_seconds: float = 0.0


def _parse_env_block(raw_env: Any) -> Dict[str, str]:
    parsed: Dict[str, str] = {}
    if isinstance(raw_env, dict):
        for k, v in raw_env.items():
            if v is not None:
                parsed[str(k)] = str(v)
    elif isinstance(raw_env, list):
        for item in raw_env:
            if isinstance(item, str) and "=" in item:
                k, v = item.split("=", 1)
                parsed[k.strip()] = v.strip()
    return sanitize_sandbox_env(parsed)


def _parse_ports_block(raw_ports: Any) -> List[int]:
    ports: List[int] = []
    if not isinstance(raw_ports, list):
        return ports
    for entry in raw_ports:
        if isinstance(entry, int):
            ports.append(entry)
        elif isinstance(entry, str):
            # Handles "5432:5432", "127.0.0.1:6379:6379", "5432/tcp", or "5432"
            target_part = entry.split(":")[-1].split("/")[0].strip()
            if target_part.isdigit():
                ports.append(int(target_part))
    return ports


def _extract_compose_services(compose_path: Path) -> List[ServiceSpec]:
    try:
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    raw_services = data.get("services")
    if not isinstance(raw_services, dict):
        return []

    specs: List[ServiceSpec] = []
    for svc_name, cfg in raw_services.items():
        if not isinstance(cfg, dict):
            continue
        image = cfg.get("image")
        if not isinstance(image, str) or not image.strip():
            continue
        low_img = image.lower()
        # Only launch backing stateful dependencies (avoid building the SUT itself as a sidecar)
        if not any(hint in low_img for hint in STATEFUL_IMAGE_HINTS) and "build" in cfg:
            continue
        if cfg.get("build") and not any(hint in low_img for hint in STATEFUL_IMAGE_HINTS):
            continue

        cmd_val = cfg.get("command")
        cmd_str: Optional[str] = None
        if isinstance(cmd_val, list):
            cmd_str = " ".join(str(x) for x in cmd_val)
        elif isinstance(cmd_val, str):
            cmd_str = cmd_val

        specs.append(
            ServiceSpec(
                name=str(svc_name),
                image=image.strip(),
                ports=_parse_ports_block(cfg.get("ports")),
                environment=_parse_env_block(cfg.get("environment")),
                command=cmd_str,
            )
        )
    return specs


def _extract_workflow_services(wf_data: Dict[str, Any]) -> List[ServiceSpec]:
    specs: List[ServiceSpec] = []
    jobs = wf_data.get("jobs") or {}
    if not isinstance(jobs, dict):
        return specs

    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        services = job.get("services")
        if not isinstance(services, dict):
            continue
        for svc_name, cfg in services.items():
            if not isinstance(cfg, dict):
                continue
            image = cfg.get("image")
            if not isinstance(image, str) or not image.strip():
                continue
            specs.append(
                ServiceSpec(
                    name=str(svc_name),
                    image=image.strip(),
                    ports=_parse_ports_block(cfg.get("ports")),
                    environment=_parse_env_block(cfg.get("env")),
                )
            )
    return specs


def inspect_repo_manifests(repo_path: Path) -> RepoManifestPlan:
    """
    Inspect `pyproject.toml`, `requirements.txt`, `package.json`, `Dockerfile`,
    `docker-compose.yml`, and `.github/workflows/*.yml` to derive install commands,
    companion stateful services, and test commands automatically.
    """
    root = repo_path.resolve()
    detected: List[str] = []
    install_cmds: List[str] = []
    test_cmd: Optional[str] = None
    services_by_name: Dict[str, ServiceSpec] = {}
    has_python = False
    has_node = False

    # 1. Inspect docker-compose files for companion stateful services
    for compose_name in (
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    ):
        cfile = root / compose_name
        if cfile.is_file():
            detected.append(compose_name)
            for svc in _extract_compose_services(cfile):
                services_by_name.setdefault(svc.name, svc)

    # 2. Inspect GitHub Actions workflows for CI commands and `services:` blocks
    workflows_dir = root / ".github" / "workflows"
    if workflows_dir.is_dir():
        for wf_file in sorted(workflows_dir.glob("*.y*ml")):
            detected.append(wf_file.relative_to(root).as_posix())
            try:
                wf_data = yaml.safe_load(wf_file.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                wf_data = None
            if isinstance(wf_data, dict):
                for svc in _extract_workflow_services(wf_data):
                    services_by_name.setdefault(svc.name, svc)

                jobs = wf_data.get("jobs") or {}
                for job in jobs.values():
                    if not isinstance(job, dict):
                        continue
                    for step in job.get("steps") or []:
                        if not isinstance(step, dict):
                            continue
                        run_cmd = step.get("run")
                        if not isinstance(run_cmd, str):
                            continue
                        for line in run_cmd.splitlines():
                            stripped = line.strip()
                            if not stripped or stripped.startswith("#"):
                                continue
                            if "pytest" in stripped and not test_cmd:
                                test_cmd = stripped
                            elif ("npm test" in stripped or "vitest" in stripped) and not test_cmd:
                                test_cmd = stripped

    # 3. Inspect Python manifests
    for req_name in ("requirements.txt", "requirements-dev.txt", "requirements-test.txt"):
        req_file = root / req_name
        if req_file.is_file():
            has_python = True
            detected.append(req_name)
            install_cmds.append(f"python -m pip install --user --no-cache-dir -r {req_name}")

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        has_python = True
        detected.append("pyproject.toml")
        try:
            py_data = tomli.loads(pyproject.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            py_data = {}
        opt_deps = (py_data.get("project") or {}).get("optional-dependencies") or {}
        extras = [k for k in ("dev", "test", "tests") if k in opt_deps]
        if extras:
            install_cmds.append(
                f"python -m pip install --user --no-cache-dir -e '.['{','.join(extras)}']'"
            )
        elif (py_data.get("build-system") is not None) or (py_data.get("project") is not None):
            install_cmds.append("python -m pip install --user --no-cache-dir -e . || true")

    setup_py = root / "setup.py"
    if setup_py.is_file() and not pyproject.is_file():
        has_python = True
        detected.append("setup.py")
        install_cmds.append("python -m pip install --user --no-cache-dir -e . || true")

    # 4. Inspect Node manifests
    pkg_json = root / "package.json"
    if pkg_json.is_file():
        has_node = True
        detected.append("package.json")
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            pkg = {}
        if (root / "package-lock.json").is_file():
            install_cmds.append("npm ci --ignore-scripts || npm install --ignore-scripts")
        else:
            install_cmds.append("npm install --ignore-scripts")
        scripts = pkg.get("scripts") or {}
        if not test_cmd and isinstance(scripts.get("test"), str) and not has_python:
            test_cmd = "npm test"

    # 5. Note Dockerfile presence for visibility
    for df in ("Dockerfile", "docker/Dockerfile"):
        if (root / df).is_file():
            detected.append(df)

    # Deduplicate install commands preserving order
    seen = set()
    dedup_installs: List[str] = []
    for cmd in install_cmds:
        if cmd not in seen:
            seen.add(cmd)
            dedup_installs.append(cmd)

    if has_python and has_node:
        ecosystem = "mixed"
    elif has_python:
        ecosystem = "python"
    elif has_node:
        ecosystem = "node"
    elif any(root.rglob("*.py")):
        ecosystem = "python"
    else:
        ecosystem = "unknown"

    if not test_cmd:
        if ecosystem in ("python", "mixed", "unknown"):
            test_cmd = "python -m pytest -v --tb=short"
        else:
            test_cmd = "npm test"

    return RepoManifestPlan(
        ecosystem=ecosystem,
        install_commands=dedup_installs,
        test_command=test_cmd,
        detected_files=detected,
        services=list(services_by_name.values()),
    )


def parse_pytest_output(output: str, exit_code: int) -> BaselineResult:
    """Parse pytest `-v` output into structured test counts and failing/passing test IDs."""
    passing: List[str] = []
    failing: List[str] = []

    for line in output.splitlines():
        m_pass = re.match(r"^([^\s]+::[^\s]+)\s+PASSED\b", line.strip())
        if m_pass:
            passing.append(m_pass.group(1))
            continue
        m_fail = re.match(r"^(?:FAILED|ERROR)\s+([^\s]+::[^\s]+|[^\s]+\.py)", line.strip())
        if m_fail:
            tid = m_fail.group(1)
            if tid not in failing:
                failing.append(tid)
            continue
        m_vfail = re.match(r"^([^\s]+::[^\s]+)\s+(?:FAILED|ERROR)\b", line.strip())
        if m_vfail:
            tid = m_vfail.group(1)
            if tid not in failing:
                failing.append(tid)

    passed_cnt = len(passing)
    failed_cnt = len(failing)
    skipped_cnt = 0
    errors_cnt = 0

    summary_matches = re.findall(
        r"(\d+)\s+(passed|failed|skipped|errors?|xfailed|xpassed)",
        output,
        flags=re.IGNORECASE,
    )
    for num_str, label in summary_matches:
        n = int(num_str)
        lbl = label.lower()
        if lbl == "passed":
            passed_cnt = max(passed_cnt, n)
        elif lbl == "failed":
            failed_cnt = max(failed_cnt, n)
        elif lbl == "skipped":
            skipped_cnt = max(skipped_cnt, n)
        elif lbl.startswith("error"):
            errors_cnt = max(errors_cnt, n)

    if exit_code == 5:
        total = 0
    else:
        total = passed_cnt + failed_cnt + skipped_cnt + errors_cnt

    return BaselineResult(
        test_command="",
        exit_code=exit_code,
        total_tests=total,
        passed=passed_cnt,
        failed=failed_cnt,
        skipped=skipped_cnt,
        errors=errors_cnt,
        failing_tests=failing,
        passing_tests=passing,
        raw_output=output,
    )


class AutoBootstrapper:
    """
    Bootstraps target repo dependencies inside Docker, spins up any companion stateful
    services on an internal-only Docker bridge network (`internal=True`), and captures
    baseline test health.
    """

    def __init__(self, docker_runner: DockerRunner) -> None:
        self.docker = docker_runner

    def bootstrap_and_check_baseline(
        self, run_id: str, repo_path: Path
    ) -> tuple[
        str,
        RepoManifestPlan,
        BaselineResult,
        List[SandboxCommandResult],
        Optional[ServiceNetworkContext],
    ]:
        plan = inspect_repo_manifests(repo_path)
        audit_image, install_logs = self.docker.bootstrap_audit_image(
            run_id=run_id,
            repo_path=repo_path,
            install_commands=plan.install_commands,
        )

        service_ctx: Optional[ServiceNetworkContext] = None
        if plan.services and not self.docker.is_local_fallback_active():
            service_ctx = self.docker.start_service_network(
                run_id=run_id,
                services=plan.services,
            )

        baseline_cmd = plan.test_command
        if "pytest" in baseline_cmd and "-v" not in baseline_cmd:
            baseline_cmd = f"{baseline_cmd} -v --tb=short"

        cmd_res = self.docker.run_offline_command(
            image_tag=audit_image,
            repo_path=repo_path,
            command=baseline_cmd,
            extra_env=service_ctx.service_env if service_ctx else None,
            network_name=service_ctx.network_name if service_ctx else None,
        )
        combined = f"{cmd_res.stdout}\n{cmd_res.stderr}".strip()
        baseline = parse_pytest_output(combined, cmd_res.exit_code)
        baseline.test_command = baseline_cmd
        baseline.duration_seconds = cmd_res.duration_seconds
        return audit_image, plan, baseline, install_logs, service_ctx
