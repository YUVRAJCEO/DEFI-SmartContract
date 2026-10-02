"""Hardened sandbox runner for engines that may execute project-influenced code
(e.g. Foundry tests). Build-command logic is pure and unit-tested.

Guarantees enforced by construction:
 - network none (opt-in only via explicit allow_network)
 - read-only root FS, workspace mounted read-only, single writable /output mount
 - all capabilities dropped, no-new-privileges, non-root, pids/memory/cpu limits
 - no privileged mode, no docker socket, no host env vars, no secrets
 - hard wall-clock timeout with container kill
Stronger isolation (gVisor/Firecracker, K8s) is a later production step.
"""
from __future__ import annotations

import os
import subprocess
import uuid
from dataclasses import dataclass


class SandboxError(ValueError):
    pass


@dataclass(frozen=True)
class SandboxPolicy:
    image: str
    memory_mb: int = 1024
    cpus: float = 1.0
    pids: int = 256
    timeout_s: int = 600
    tmpfs_mb: int = 256
    allow_network: bool = False
    max_output_bytes: int = 1_000_000


@dataclass
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool


_FORBIDDEN = ("/var/run", "/run", "/proc", "/sys", "/etc", "/dev", "/root", "/boot")


def _check_path(p: str, label: str) -> str:
    if not os.path.isabs(p):
        raise SandboxError(f"{label} must be absolute")
    if any(c in p for c in (",", ":", "\n", "\x00", "=")):
        raise SandboxError(f"{label} contains illegal characters")
    real = os.path.realpath(p)
    if "docker.sock" in real or real == "/" or any(
            real == f or real.startswith(f + "/") for f in _FORBIDDEN):
        raise SandboxError(f"{label} points at a forbidden location")
    return real


def build_docker_command(policy: SandboxPolicy, workspace: str, command: list[str],
                         container_name: str, output_dir: str | None = None) -> list[str]:
    if not command or not all(isinstance(c, str) for c in command):
        raise SandboxError("command must be a non-empty list of strings")
    if not policy.image or policy.image.startswith("-") or any(c.isspace() for c in policy.image):
        raise SandboxError("invalid image")
    ws = _check_path(workspace, "workspace")
    cmd = ["docker", "run", "--rm", "--name", container_name,
           "--network", "bridge" if policy.allow_network else "none",
           "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "--user", "65534:65534",
           "--pids-limit", str(policy.pids),
           "--memory", f"{policy.memory_mb}m", "--memory-swap", f"{policy.memory_mb}m",
           "--cpus", str(policy.cpus),
           "--tmpfs", f"/tmp:rw,noexec,nosuid,size={policy.tmpfs_mb}m",
           "--mount", f"type=bind,src={ws},dst=/workspace,readonly",
           "--workdir", "/workspace"]
    if output_dir:
        out = _check_path(output_dir, "output_dir")
        cmd += ["--mount", f"type=bind,src={out},dst=/output"]
    return cmd + [policy.image] + command


def run_in_sandbox(policy: SandboxPolicy, workspace: str, command: list[str],
                   output_dir: str | None = None) -> SandboxResult:
    name = f"sentinel-{uuid.uuid4().hex[:12]}"
    argv = build_docker_command(policy, workspace, command, name, output_dir)
    clean_env = {"PATH": "/usr/local/bin:/usr/bin:/bin"}  # no host secrets leak into docker CLI
    try:
        p = subprocess.run(argv, capture_output=True, timeout=policy.timeout_s, env=clean_env)
        return SandboxResult(p.returncode,
                             p.stdout[: policy.max_output_bytes].decode("utf-8", "replace"),
                             p.stderr[: policy.max_output_bytes].decode("utf-8", "replace"), False)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True, env=clean_env)
        return SandboxResult(-1, "", "sandbox timeout", True)
