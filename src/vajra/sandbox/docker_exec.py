"""Ephemeral Docker execution with hard resource/permission limits.

Design goals:
  * Nothing runs on the host — every tool is a throwaway container (``--rm``).
  * Least privilege: drop all capabilities, no-new-privileges, read-only rootfs
    with a small writable tmpfs, bounded memory / CPU / PIDs.
  * Bounded time: a per-call timeout, and the container is killed by name if it
    overruns (the client being interrupted does not leave it running).
  * Testable: the actual subprocess runner is injectable, so command construction
    and result handling can be verified with no Docker daemon present.
"""

from __future__ import annotations

import subprocess
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field


class DockerUnavailableError(RuntimeError):
    """Raised when the Docker daemon cannot be reached."""


@dataclass(frozen=True)
class SandboxLimits:
    memory: str = "1g"
    cpus: str = "1.0"
    pids_limit: int = 256
    timeout_s: int = 300
    # Use a dedicated bridge network for assessments so tool containers cannot see
    # the host's other containers. Created out-of-band; falls back to "bridge".
    network: str = "vajra-net"
    read_only_rootfs: bool = True
    drop_all_caps: bool = True
    no_new_privileges: bool = True
    tmpfs_size: str = "256m"


@dataclass
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool
    command: list[str]

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


# A runner takes an argv + timeout and returns (exit_code, stdout, stderr, timed_out).
Runner = Callable[[Sequence[str], int], tuple[int, str, str, bool]]


def build_docker_command(
    image: str,
    args: Sequence[str],
    limits: SandboxLimits,
    *,
    name: str,
    env: Mapping[str, str] | None = None,
    workdir: str | None = None,
    extra_flags: Sequence[str] | None = None,
) -> list[str]:
    """Construct the ``docker run`` argv for a sandboxed tool invocation."""
    cmd: list[str] = ["docker", "run", "--rm", "--name", name]

    cmd += ["--network", limits.network]
    cmd += ["--memory", limits.memory, f"--memory-swap={limits.memory}"]
    cmd += ["--cpus", limits.cpus]
    cmd += ["--pids-limit", str(limits.pids_limit)]

    if limits.drop_all_caps:
        cmd += ["--cap-drop", "ALL"]
    if limits.no_new_privileges:
        cmd += ["--security-opt", "no-new-privileges"]
    if limits.read_only_rootfs:
        cmd += ["--read-only", "--tmpfs", f"/tmp:rw,size={limits.tmpfs_size}"]

    for key, value in (env or {}).items():
        cmd += ["-e", f"{key}={value}"]
    if workdir:
        cmd += ["-w", workdir]
    if extra_flags:
        cmd += list(extra_flags)

    cmd.append(image)
    cmd += list(args)
    return cmd


def _subprocess_runner(argv: Sequence[str], timeout_s: int) -> tuple[int, str, str, bool]:
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return 124, out, err, True
    except FileNotFoundError as exc:  # docker binary missing
        raise DockerUnavailableError("docker CLI not found on PATH") from exc


def docker_available(runner: Runner | None = None) -> bool:
    """Return True if the Docker daemon is reachable."""
    runner = runner or _subprocess_runner
    try:
        code, _, _, _ = runner(["docker", "info", "--format", "{{.ServerVersion}}"], 10)
    except DockerUnavailableError:
        return False
    return code == 0


def run_sandboxed(
    image: str,
    args: Sequence[str],
    limits: SandboxLimits | None = None,
    *,
    env: Mapping[str, str] | None = None,
    workdir: str | None = None,
    extra_flags: Sequence[str] | None = None,
    runner: Runner | None = None,
    kill_runner: Runner | None = None,
) -> SandboxResult:
    """Run ``image`` with ``args`` in a locked-down container and capture output."""
    limits = limits or SandboxLimits()
    runner = runner or _subprocess_runner
    name = f"vajra-{uuid.uuid4().hex[:12]}"

    cmd = build_docker_command(
        image, args, limits, name=name, env=env, workdir=workdir, extra_flags=extra_flags
    )

    start = time.monotonic()
    exit_code, stdout, stderr, timed_out = runner(cmd, limits.timeout_s)
    duration = time.monotonic() - start

    if timed_out:
        # Make sure the container is actually gone; the interrupted client won't stop it.
        kr = kill_runner or runner
        try:
            kr(["docker", "kill", name], 15)
        except DockerUnavailableError:
            pass

    return SandboxResult(
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_s=round(duration, 3),
        timed_out=timed_out,
        command=cmd,
    )
