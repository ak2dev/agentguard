"""Where scans run.

``DockerSandbox`` (the only option allowed in production) starts one fresh
container per job from the scanner image, with:

* ``--network none``: no network interface except loopback;
* ``--read-only`` root filesystem plus a small noexec tmpfs;
* a non-root user, all capabilities dropped, ``no-new-privileges``;
* CPU, memory, PID and wall-clock limits;
* an optional hardened runtime (``--runtime runsc`` for gVisor);
* no environment, no mounts, no credentials.

The archive and job spec go in on stdin; the report JSON comes back on stdout;
the container is always force-removed afterwards, including on timeout. The container
runs Agent Guard's own scanner, never the scanned code.

``WarmPool`` (used by the dispatcher) starts those containers before the jobs that will
use them, so container start-up and loading the engine are not part of a job's time. A
warm container has the same isolation, serves exactly one job and is removed after it.

``InProcessSandbox`` runs the same entry point in-process, with no isolation;
it exists for tests and local development and is refused in production.
"""

from __future__ import annotations

import io
import json
import logging
import secrets
import subprocess
import threading
from collections import deque
from dataclasses import dataclass
from typing import Protocol

from agentguard.sandbox_entry import frame
from agentguard.sandbox_entry import run as run_entry

MAX_REPORT_BYTES = 32 * 1024 * 1024
log = logging.getLogger("agentguard_web.sandbox")


class SandboxError(RuntimeError):
    pass


class Sandbox(Protocol):
    def run(self, archive: bytes, spec: dict, timeout_s: int) -> str: ...


def _parse(out: str) -> str:
    try:
        doc = json.loads(out)
    except ValueError as exc:
        raise SandboxError("the scanner returned no valid report") from exc
    if isinstance(doc, dict) and "error" in doc and "findings" not in doc:
        raise SandboxError(str(doc["error"])[:300])
    return out


class InProcessSandbox:
    """No isolation — tests and local development only."""

    def run(self, archive: bytes, spec: dict, timeout_s: int) -> str:  # noqa: ARG002
        _code, out = run_entry(io.BytesIO(frame(spec, archive)))
        return _parse(out)


@dataclass
class WarmContainer:
    """A scanner container already running and waiting, on stdin, for its one job."""

    name: str
    proc: subprocess.Popen
    docker: str

    def remove(self) -> None:
        """Force-remove the container and reap the attached `docker start` process."""
        subprocess.run([self.docker, "rm", "-f", self.name], capture_output=True, timeout=30, check=False)  # noqa: S603
        if self.proc.poll() is None:
            self.proc.kill()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        for pipe in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if pipe is not None and not pipe.closed:
                pipe.close()


class DockerSandbox:
    def __init__(self, image: str, *, runtime: str = "", memory: str = "768m", cpus: str = "1",
                 pids: int = 64, docker: str = "docker", pool: WarmPool | None = None) -> None:
        self.image = image
        self.runtime = runtime
        self.memory = memory
        self.cpus = cpus
        self.pids = pids
        self.docker = docker
        self.pool = pool

    def flags(self) -> list[str]:
        """The isolation every scan container gets."""
        flags = [
            "--network", "none",
            "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
            "--user", "65534:65534",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", str(self.pids),
            "--memory", self.memory, "--memory-swap", self.memory,
            "--cpus", self.cpus,
            "--ulimit", "nofile=256:256",
            "--log-driver", "none",
            "--env", "PYTHONDONTWRITEBYTECODE=1",
        ]
        if self.runtime:
            flags += ["--runtime", self.runtime]
        return flags

    def argv(self, name: str) -> list[str]:
        """A one-shot `docker run` with the same isolation (used by check-sandbox)."""
        return [self.docker, "run", "--rm", "-i", "--name", name, *self.flags(), self.image]

    def _docker(self, *args: str, timeout: float = 30, data: bytes | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([self.docker, *args], input=data, capture_output=True, timeout=timeout, check=False)  # noqa: S603

    def run(self, archive: bytes, spec: dict, timeout_s: float) -> str:
        """create (returns once the container exists) → start with a time limit → always remove.
        Separating create from start means a timeout can never leave a container behind.
        With a pool, a container it started ahead of time is used instead, the same way."""
        warm = self.pool.take() if self.pool is not None else None
        if warm is not None:
            return self._run_warm(warm, archive, spec, timeout_s)
        name = f"agw-scan-{secrets.token_hex(8)}"
        try:
            created = self._docker("create", "-i", "--name", name, *self.flags(), self.image)
        except FileNotFoundError as exc:
            raise SandboxError("docker is not available to the dispatcher") from exc
        if created.returncode != 0:
            raise SandboxError(f"could not create the scanner container: {created.stderr.decode(errors='replace').strip()[-200:]}")
        try:
            proc = self._docker("start", "-ai", name, timeout=timeout_s, data=frame(spec, archive))
        except subprocess.TimeoutExpired as exc:
            raise SandboxError(f"scan exceeded {timeout_s} s and was stopped") from exc
        finally:
            self._docker("rm", "-f", name)
        return _result(proc.returncode, proc.stdout, proc.stderr)

    def start_warm(self) -> WarmContainer | None:
        """Create and start a container that waits for its job on stdin (WarmPool). ``--rm`` removes
        it if the dispatcher goes away without cleaning up: its stdin closes and the scanner exits."""
        name = f"agw-scan-{secrets.token_hex(8)}"
        created = self._docker("create", "-i", "--rm", "--name", name, *self.flags(), self.image)
        if created.returncode != 0:
            log.warning("could not create a warm scanner container: %s", created.stderr.decode(errors="replace").strip()[-200:])
            return None
        try:
            proc = subprocess.Popen([self.docker, "start", "-ai", name],  # noqa: S603
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError:
            self._docker("rm", "-f", name)   # created but never started: --rm would not remove it
            raise
        return WarmContainer(name=name, proc=proc, docker=self.docker)

    def _run_warm(self, warm: WarmContainer, archive: bytes, spec: dict, timeout_s: float) -> str:
        try:
            stdout, stderr = warm.proc.communicate(input=frame(spec, archive), timeout=timeout_s)
        except subprocess.TimeoutExpired as exc:
            raise SandboxError(f"scan exceeded {timeout_s} s and was stopped") from exc
        finally:
            warm.remove()
        return _result(warm.proc.returncode, stdout, stderr)


def _result(returncode: int, stdout: bytes, stderr: bytes) -> str:
    if len(stdout) > MAX_REPORT_BYTES:
        raise SandboxError("the scanner's report was too large")
    out = stdout.decode("utf-8", "replace")
    if returncode not in (0, 2):
        raise SandboxError(f"scanner container failed (exit {returncode}): "
                           f"{stderr.decode('utf-8', 'replace').strip()[-200:]}")
    return _parse(out)


class WarmPool:
    """Scanner containers started before the jobs that will use them.

    Each has the isolation of any other (DockerSandbox.flags), serves exactly one job and is
    force-removed after it; it only starts earlier, so that container start-up and loading the
    engine (about 1 s) happen while no one is waiting. A container that exited while it waited is
    never used. ``size`` is how many are kept ready; 0 turns the pool off."""

    def __init__(self, sandbox: DockerSandbox, size: int) -> None:
        self.sandbox = sandbox
        self.size = max(0, size)
        self._ready: deque[WarmContainer] = deque()
        self._starting = 0
        self._closed = False
        self._lock = threading.Lock()

    def take(self) -> WarmContainer | None:
        """A ready container for one job, or None (the caller then starts one as usual)."""
        while True:
            with self._lock:
                warm = self._ready.popleft() if self._ready else None
            self.fill()
            if warm is None or warm.proc.poll() is None:
                return warm
            warm.remove()

    def fill(self) -> None:
        """Start containers in the background until ``size`` are ready or starting."""
        with self._lock:
            missing = self.size - len(self._ready) - self._starting
            if self._closed or missing <= 0:
                return
            self._starting += missing
        for _ in range(missing):
            threading.Thread(target=self._start_one, name="agw-warm-sandbox", daemon=True).start()

    def _start_one(self) -> None:
        warm = None
        try:
            warm = self.sandbox.start_warm()
        except Exception:  # noqa: BLE001 - a job then starts its own container, which reports the problem
            log.exception("could not start a warm scanner container")
        with self._lock:
            self._starting -= 1
            if warm is not None and not self._closed:
                self._ready.append(warm)
                warm = None
        if warm is not None:
            warm.remove()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            ready, self._ready = list(self._ready), deque()
        for warm in ready:
            warm.remove()


def make_sandbox(kind: str, image: str, runtime: str = "", pool: WarmPool | None = None) -> Sandbox:
    if kind == "docker":
        return DockerSandbox(image, runtime=runtime, pool=pool)
    if kind == "inprocess":
        return InProcessSandbox()
    raise ValueError(f"unknown sandbox {kind!r}")
