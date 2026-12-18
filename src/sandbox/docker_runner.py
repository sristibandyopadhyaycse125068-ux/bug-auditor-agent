from __future__ import annotations

import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import docker
from docker.errors import APIError, DockerException, ImageNotFound

from src.config import Settings, get_settings

logger = logging.getLogger(__name__)

LOCAL_FALLBACK_IMAGE = "local-temp-fallback"

FORBIDDEN_SECRET_ENV_EXACT = {
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "COHERE_API_KEY",
    "MISTRAL_API_KEY",
    "GROQ_API_KEY",
    "HUGGINGFACE_TOKEN",
    "HF_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
}

FORBIDDEN_SECRET_ENV_RE = re.compile(
    r"(?:^|_)(?:API_KEY|SECRET|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY)$",
    re.IGNORECASE,
)


def sanitize_sandbox_env(env: Optional[Dict[str, str]]) -> Dict[str, str]:
    """
    Strip all host AI/cloud secret environment variables so untrusted repository
    code and tests inside Docker never receive API keys or credentials.
    """
    if not env:
        return {}
    clean: Dict[str, str] = {}
    for k, v in env.items():
        upper_k = k.strip().upper()
        if upper_k in FORBIDDEN_SECRET_ENV_EXACT or FORBIDDEN_SECRET_ENV_RE.search(upper_k):
            continue
        clean[k] = str(v)
    return clean


class SandboxUnavailableError(RuntimeError):
    """Raised when the Docker daemon is unreachable or misconfigured."""


@dataclass
class ServiceSpec:
    name: str
    image: str
    ports: List[int] = field(default_factory=list)
    environment: Dict[str, str] = field(default_factory=dict)
    command: Optional[str] = None
    healthcheck_cmd: Optional[str] = None


@dataclass
class ServiceNetworkContext:
    network_name: str
    container_ids: List[str] = field(default_factory=list)
    service_env: Dict[str, str] = field(default_factory=dict)
    ready_services: List[str] = field(default_factory=list)


@dataclass
class SandboxCommandResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float


class DockerRunner:
    """Ephemeral, non-root Docker sandbox runner with strict CPU/RAM/network/timeout limits."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()
        self._client: Optional[docker.DockerClient] = None

    def get_client(self) -> docker.DockerClient:
        if self._client is None:
            try:
                client = docker.from_env()
                client.ping()
                self._client = client
            except DockerException as exc:
                raise SandboxUnavailableError(
                    "Docker daemon is not running or unreachable. "
                    "Start Docker Desktop / dockerd before running an audit."
                ) from exc
        return self._client

    def is_daemon_available(self) -> bool:
        try:
            client = docker.from_env()
            client.ping()
            return True
        except Exception:
            return False

    def is_sandbox_image_present(self) -> bool:
        """Return True if the configured sandbox Docker image is built locally."""
        try:
            client = docker.from_env()
            client.images.get(self.settings.sandbox_image)
            return True
        except Exception:
            return False

    def is_local_fallback_active(self) -> bool:
        """Return True when Docker is offline AND `ALLOW_LOCAL_SANDBOX_FALLBACK=true`."""
        return (not self.is_daemon_available()) and bool(
            self.settings.allow_local_sandbox_fallback
        )

    def ensure_base_image(self) -> str:
        """Build `bug-auditor-sandbox:latest` from `docker/Sandbox.Dockerfile` if missing."""
        if self.is_local_fallback_active():
            return LOCAL_FALLBACK_IMAGE
        client = self.get_client()
        image_tag = self.settings.sandbox_image
        try:
            client.images.get(image_tag)
            return image_tag
        except ImageNotFound:
            dockerfile = self.settings.dockerfile_path
            if not dockerfile.is_file():
                raise FileNotFoundError(f"Sandbox Dockerfile missing: {dockerfile}")
            logger.info("Building base sandbox image %s from %s", image_tag, dockerfile)
            client.images.build(
                path=str(dockerfile.parent),
                dockerfile=dockerfile.name,
                tag=image_tag,
                rm=True,
            )
            return image_tag

    def bootstrap_audit_image(
        self,
        run_id: str,
        repo_path: Path,
        install_commands: List[str],
        timeout_seconds: Optional[int] = None,
    ) -> tuple[str, List[SandboxCommandResult]]:
        """
        Install target repository dependencies inside a temporary networked container,
        then commit it into an audit-specific image (`bug-auditor-run:<run_id>`).
        All subsequent test runs use that committed image with `--network none` or an internal bridge.
        """
        if self.is_local_fallback_active():
            return LOCAL_FALLBACK_IMAGE, []
        base_image = self.ensure_base_image()
        client = self.get_client()
        timeout = timeout_seconds or self.settings.sandbox_bootstrap_timeout_seconds
        audit_tag = f"bug-auditor-run:{run_id}"
        abs_repo = str(repo_path.resolve())
        results: List[SandboxCommandResult] = []

        if not install_commands:
            return base_image, results

        bootstrap_env = sanitize_sandbox_env(
            {
                "PATH": "/home/auditor/.local/bin:/usr/local/bin:/usr/bin:/bin",
                "PIP_USER": "1",
                "PIP_BREAK_SYSTEM_PACKAGES": "1",
            }
        )

        container = client.containers.create(
            image=base_image,
            command=["sleep", "infinity"],
            user="auditor",
            working_dir="/workspace",
            mem_limit=self.settings.sandbox_mem_limit,
            nano_cpus=self.settings.sandbox_nano_cpus,
            volumes={abs_repo: {"bind": "/workspace", "mode": "rw"}},
            environment=bootstrap_env,
            detach=True,
        )
        try:
            container.start()
            for cmd in install_commands:
                res = self._exec_with_timeout(container, cmd, timeout_seconds=timeout)
                results.append(res)
            container.commit(repository="bug-auditor-run", tag=run_id)
        finally:
            try:
                container.kill()
            except Exception:
                pass
            try:
                container.remove(force=True)
            except Exception:
                pass

        return audit_tag, results

    def start_service_network(
        self,
        run_id: str,
        services: List[ServiceSpec],
        readiness_timeout: int = 35,
    ) -> ServiceNetworkContext:
        """
        Create an isolated internal Docker bridge network (`internal=True`, zero external
        internet access), launch companion service containers, wait for port/health
        readiness, and return service hostnames & connection env vars.
        """
        client = self.get_client()
        base_image = self.ensure_base_image()
        network_name = f"bug-auditor-net-{run_id}"
        network = client.networks.create(
            name=network_name,
            driver="bridge",
            internal=True,
            check_duplicate=True,
        )

        container_ids: List[str] = []
        ready_services: List[str] = []
        service_env: Dict[str, str] = {}

        try:
            for svc in services:
                try:
                    client.images.get(svc.image)
                except ImageNotFound:
                    logger.info("Pulling companion service image %s", svc.image)
                    client.images.pull(svc.image)

                svc_env = sanitize_sandbox_env(svc.environment)
                create_kwargs: Dict[str, object] = {
                    "image": svc.image,
                    "name": f"audit-svc-{run_id}-{svc.name}",
                    "hostname": svc.name,
                    "environment": svc_env,
                    "mem_limit": "1g",
                    "nano_cpus": self.settings.sandbox_nano_cpus,
                    "detach": True,
                }
                if svc.command:
                    create_kwargs["command"] = svc.command

                container = client.containers.create(**create_kwargs)
                container_ids.append(container.id)
                network.connect(container, aliases=[svc.name])
                container.start()

                self._wait_for_service_ready(
                    client=client,
                    probe_image=base_image,
                    network_name=network_name,
                    container=container,
                    svc=svc,
                    timeout_seconds=readiness_timeout,
                )
                ready_services.append(svc.name)
                service_env.update(_derive_service_env_vars(svc))

            return ServiceNetworkContext(
                network_name=network_name,
                container_ids=container_ids,
                service_env=sanitize_sandbox_env(service_env),
                ready_services=ready_services,
            )
        except Exception:
            self.teardown_service_network(
                ServiceNetworkContext(
                    network_name=network_name,
                    container_ids=container_ids,
                    service_env={},
                    ready_services=[],
                )
            )
            raise

    def _wait_for_service_ready(
        self,
        client: docker.DockerClient,
        probe_image: str,
        network_name: str,
        container: object,
        svc: ServiceSpec,
        timeout_seconds: int,
    ) -> None:
        deadline = time.monotonic() + timeout_seconds
        target_port = svc.ports[0] if svc.ports else _default_port_for_image(svc.image)

        while time.monotonic() < deadline:
            container.reload()  # type: ignore[attr-defined]
            state = container.attrs.get("State") or {}  # type: ignore[attr-defined]
            health = (state.get("Health") or {}).get("Status")
            if health == "healthy":
                return
            if not state.get("Running", False):
                raise RuntimeError(f"Companion service '{svc.name}' exited prematurely.")

            if target_port:
                probe_cmd = (
                    f"python -c \"import socket; s=socket.create_connection(('{svc.name}', {target_port}), 1.5); s.close()\""
                )
                probe = client.containers.create(
                    image=probe_image,
                    command=["bash", "-lc", probe_cmd],
                    network=network_name,
                    user="auditor",
                    mem_limit="128m",
                    detach=True,
                )
                try:
                    probe.start()
                    wait_res = probe.wait(timeout=5)
                    if isinstance(wait_res, dict) and wait_res.get("StatusCode") == 0:
                        return
                except Exception:
                    pass
                finally:
                    try:
                        probe.remove(force=True)
                    except Exception:
                        pass
            time.sleep(1.0)

        logger.warning(
            "Timed out waiting for companion service '%s' readiness after %ss; continuing.",
            svc.name,
            timeout_seconds,
        )

    def teardown_service_network(self, ctx: Optional[ServiceNetworkContext]) -> None:
        """Stop & remove all companion containers and delete the internal Docker network."""
        if ctx is None:
            return
        try:
            client = self.get_client()
        except Exception:
            return

        for cid in ctx.container_ids:
            try:
                c = client.containers.get(cid)
                c.kill()
            except Exception:
                pass
            try:
                c = client.containers.get(cid)
                c.remove(force=True)
            except Exception:
                pass

        if ctx.network_name:
            try:
                net = client.networks.get(ctx.network_name)
                net.remove()
            except Exception:
                pass

    def run_offline_command(
        self,
        image_tag: str,
        repo_path: Path,
        command: str,
        timeout_seconds: Optional[int] = None,
        extra_env: Optional[Dict[str, str]] = None,
        network_name: Optional[str] = None,
    ) -> SandboxCommandResult:
        """
        Execute a command inside a fresh ephemeral container (or local temp-dir
        subprocess fallback when Docker is offline and `ALLOW_LOCAL_SANDBOX_FALLBACK=true`).
        """
        if image_tag == LOCAL_FALLBACK_IMAGE or self.is_local_fallback_active():
            return self._run_local_fallback(
                repo_path=repo_path,
                command=command,
                timeout_seconds=timeout_seconds,
                extra_env=extra_env,
            )

        client = self.get_client()
        timeout = timeout_seconds or self.settings.sandbox_timeout_seconds
        abs_repo = str(repo_path.resolve())

        base_env = {
            "HOME": "/home/auditor",
            "PATH": "/home/auditor/.local/bin:/usr/local/bin:/usr/bin:/bin",
            "PYTHONPATH": "/workspace",
            "PYTHONDONTWRITEBYTECODE": "1",
            "CI": "true",
        }
        if extra_env:
            base_env.update(extra_env)
        env = sanitize_sandbox_env(base_env)

        start = time.monotonic()
        timed_out = False
        create_kwargs: Dict[str, object] = {
            "image": image_tag,
            "command": ["bash", "-lc", command],
            "user": "auditor",
            "working_dir": "/workspace",
            "mem_limit": self.settings.sandbox_mem_limit,
            "nano_cpus": self.settings.sandbox_nano_cpus,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "volumes": {abs_repo: {"bind": "/workspace", "mode": "rw"}},
            "environment": env,
            "detach": True,
        }
        if network_name:
            create_kwargs["network"] = network_name
        else:
            create_kwargs["network_mode"] = "none"

        container = client.containers.create(**create_kwargs)

        def _kill_on_timeout() -> None:
            nonlocal timed_out
            timed_out = True
            try:
                container.kill()
            except Exception:
                pass

        timer = threading.Timer(float(timeout), _kill_on_timeout)
        timer.daemon = True
        try:
            container.start()
            timer.start()
            wait_resp = container.wait(timeout=timeout + 5)
            timer.cancel()
            exit_code = int(wait_resp.get("StatusCode", 1)) if isinstance(wait_resp, dict) else 1
            raw_logs = container.logs(stdout=True, stderr=True).decode("utf-8", errors="replace")
            stdout = raw_logs
            stderr = ""
        except Exception as exc:
            timer.cancel()
            try:
                raw_logs = container.logs(stdout=True, stderr=True).decode("utf-8", errors="replace")
            except Exception:
                raw_logs = ""
            if timed_out:
                exit_code = 124
                stdout = raw_logs
                stderr = f"Command timed out after {timeout}s and container was killed."
            else:
                exit_code = 1
                stdout = raw_logs
                stderr = str(exc)
        finally:
            try:
                container.remove(force=True)
            except Exception:
                pass

        duration = round(time.monotonic() - start, 3)
        return SandboxCommandResult(
            command=command,
            exit_code=exit_code,
            stdout=stdout[-24000:],
            stderr=stderr[-8000:],
            timed_out=timed_out,
            duration_seconds=duration,
        )

    def _run_local_fallback(
        self,
        repo_path: Path,
        command: str,
        timeout_seconds: Optional[int] = None,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> SandboxCommandResult:
        """
        Execute a command inside a temporary isolated working directory using Python
        `subprocess` with stripped API-key secrets and strict timeout enforcement.
        Only used when Docker is offline and `ALLOW_LOCAL_SANDBOX_FALLBACK=true`.
        """
        timeout = timeout_seconds or self.settings.sandbox_timeout_seconds
        src_root = repo_path.resolve()
        # Reuse existing isolated temp workspaces (e.g. `audit_verify_*`) to avoid redundant copying
        already_isolated = "audit_verify_" in str(src_root) or "audit_local_" in str(src_root)
        tmp_dir: Optional[Path] = None
        if already_isolated:
            work_dir = src_root
        else:
            tmp_dir = Path(tempfile.mkdtemp(prefix="audit_local_sandbox_"))
            work_dir = tmp_dir / "workspace"
        start = time.monotonic()

        try:
            if not already_isolated:
                shutil.copytree(
                    src_root,
                    work_dir,
                    ignore=shutil.ignore_patterns(
                        ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".env", ".env.*"
                    ),
                )
            base_env = sanitize_sandbox_env(dict(os.environ))
            base_env["PYTHONPATH"] = str(work_dir)
            base_env["PYTHONDONTWRITEBYTECODE"] = "1"
            base_env["CI"] = "true"
            if extra_env:
                base_env.update(sanitize_sandbox_env(extra_env))

            has_shell_ops = any(op in command for op in ("&&", "||", "|", ";", ">", "<"))
            stripped = command.strip()
            if not has_shell_ops:
                parts = shlex.split(stripped, posix=(os.name != "nt"))
                if parts and parts[0] in ("python", "python3"):
                    parts[0] = sys.executable
                run_target: object = parts
                use_shell = False
            else:
                if stripped.startswith("python "):
                    stripped = f'"{sys.executable}" ' + stripped[len("python ") :]
                elif stripped.startswith("python3 "):
                    stripped = f'"{sys.executable}" ' + stripped[len("python3 ") :]
                run_target = stripped
                use_shell = True

            try:
                proc = subprocess.run(
                    run_target,  # type: ignore[arg-type]
                    cwd=str(work_dir),
                    env=base_env,
                    capture_output=True,
                    text=True,
                    timeout=float(timeout),
                    shell=use_shell,
                    check=False,
                )
                exit_code = proc.returncode
                stdout = proc.stdout or ""
                stderr = proc.stderr or ""
                timed_out = False
            except subprocess.TimeoutExpired as exc:
                exit_code = 124
                stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
                stderr = f"Local fallback command timed out after {timeout}s."
                timed_out = True

            # Sync coverage artifacts generated during trace back to `src_root`
            if not already_isolated:
                for artifact in (".coverage", ".audit_repro_cov.json", ".audit_pass_cov.json"):
                    art_src = work_dir / artifact
                    if art_src.is_file():
                        shutil.copy2(art_src, src_root / artifact)

            return SandboxCommandResult(
                command=command,
                exit_code=exit_code,
                stdout=stdout[-24000:],
                stderr=stderr[-8000:],
                timed_out=timed_out,
                duration_seconds=round(time.monotonic() - start, 3),
            )
        finally:
            if tmp_dir is not None:
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def _exec_with_timeout(
        self, container: object, command: str, timeout_seconds: int
    ) -> SandboxCommandResult:
        start = time.monotonic()
        holder: Dict[str, object] = {}

        def _worker() -> None:
            try:
                exit_code, output = container.exec_run(  # type: ignore[attr-defined]
                    cmd=["bash", "-lc", command],
                    user="auditor",
                    workdir="/workspace",
                    demux=True,
                )
                out_b, err_b = output if isinstance(output, tuple) else (output, b"")
                holder["exit_code"] = exit_code
                holder["stdout"] = (out_b or b"").decode("utf-8", errors="replace")
                holder["stderr"] = (err_b or b"").decode("utf-8", errors="replace")
            except Exception as exc:
                holder["exit_code"] = 1
                holder["stdout"] = ""
                holder["stderr"] = str(exc)

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        thread.join(timeout=float(timeout_seconds))
        timed_out = thread.is_alive()
        if timed_out:
            try:
                container.kill()  # type: ignore[attr-defined]
            except Exception:
                pass
            return SandboxCommandResult(
                command=command,
                exit_code=124,
                stdout="",
                stderr=f"Bootstrap command timed out after {timeout_seconds}s",
                timed_out=True,
                duration_seconds=round(time.monotonic() - start, 3),
            )

        return SandboxCommandResult(
            command=command,
            exit_code=int(holder.get("exit_code", 1)),  # type: ignore[arg-type]
            stdout=str(holder.get("stdout", ""))[-16000:],
            stderr=str(holder.get("stderr", ""))[-8000:],
            timed_out=False,
            duration_seconds=round(time.monotonic() - start, 3),
        )

    def cleanup_audit_image(self, image_tag: str) -> None:
        """Remove ephemeral audit-specific committed image if different from base image."""
        if not image_tag or image_tag == self.settings.sandbox_image:
            return
        try:
            client = self.get_client()
            client.images.remove(image=image_tag, force=True)
        except APIError:
            pass
        except Exception:
            pass


def _default_port_for_image(image: str) -> Optional[int]:
    low = image.lower()
    if "postgres" in low:
        return 5432
    if "redis" in low:
        return 6379
    if "mongo" in low:
        return 27017
    if "mysql" in low or "mariadb" in low:
        return 3306
    if "rabbit" in low:
        return 5672
    if "memcache" in low:
        return 11211
    return None


def _derive_service_env_vars(svc: ServiceSpec) -> Dict[str, str]:
    """Build standard internal service host & URL environment variables for tests."""
    env: Dict[str, str] = {}
    low = f"{svc.name} {svc.image}".lower()
    upper_name = re.sub(r"[^A-Z0-9]+", "_", svc.name.upper()).strip("_")
    env[f"{upper_name}_HOST"] = svc.name

    if "postgres" in low:
        user = svc.environment.get("POSTGRES_USER", "postgres")
        password = svc.environment.get("POSTGRES_PASSWORD", "postgres")
        db = svc.environment.get("POSTGRES_DB", "postgres")
        port = str(svc.ports[0] if svc.ports else 5432)
        env.update(
            {
                "PGHOST": svc.name,
                "PGPORT": port,
                "PGUSER": user,
                "PGPASSWORD": password,
                "PGDATABASE": db,
                "POSTGRES_HOST": svc.name,
                "POSTGRES_PORT": port,
                "DATABASE_URL": f"postgresql://{user}:{password}@{svc.name}:{port}/{db}",
            }
        )
    elif "redis" in low:
        port = str(svc.ports[0] if svc.ports else 6379)
        env.update(
            {
                "REDIS_HOST": svc.name,
                "REDIS_PORT": port,
                "REDIS_URL": f"redis://{svc.name}:{port}/0",
            }
        )
    elif "mongo" in low:
        port = str(svc.ports[0] if svc.ports else 27017)
        env.update(
            {
                "MONGO_HOST": svc.name,
                "MONGO_PORT": port,
                "MONGODB_URI": f"mongodb://{svc.name}:{port}",
                "MONGO_URL": f"mongodb://{svc.name}:{port}",
            }
        )
    elif "mysql" in low or "mariadb" in low:
        port = str(svc.ports[0] if svc.ports else 3306)
        env.update({"MYSQL_HOST": svc.name, "MYSQL_PORT": port})

    return env
