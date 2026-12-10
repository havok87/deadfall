"""Configuration and runtime detection for per-task container sandboxing (PARITY-041)."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def detect_container_runtime(preferred: str = "auto") -> tuple[str, str]:
    """Detect available container CLI ('docker' or 'podman') and socket path."""
    pref = (preferred or "auto").strip().lower()
    socket_env = os.getenv("DEADFALL_SANDBOX_SOCKET", "").strip() or os.getenv("DOCKER_HOST", "").strip()
    candidates = ("docker", "podman") if pref == "auto" else (pref,)
    for bin_name in candidates:
        exe = shutil.which(bin_name)
        if not exe:
            continue
        if socket_env:
            return bin_name, socket_env
        if bin_name == "docker" and Path("/var/run/docker.sock").exists():
            return "docker", "unix:///var/run/docker.sock"
        if bin_name == "podman":
            for sock in ("/run/podman/podman.sock", f"/run/user/{os.getuid()}/podman/podman.sock"):
                if Path(sock).exists():
                    return "podman", f"unix://{sock}"
        return bin_name, ""
    return "", socket_env


@dataclass(frozen=True)
class SandboxConfig:
    enabled: bool = False
    runtime: str = "auto"
    image: str = "deadfall-worker:local"
    network: str = "bridge"
    memory_mb: int = 1024
    cpus: float = 1.0
    pids_limit: int = 256
    readonly_rootfs: bool = True
    tmpfs_size_mb: int = 256
    socket: str = ""

    @classmethod
    def from_env(cls) -> SandboxConfig:
        return cls(
            enabled=_env_bool("DEADFALL_SANDBOX_ENABLED", False),
            runtime=(os.getenv("DEADFALL_SANDBOX_RUNTIME", "auto") or "auto").strip().lower(),
            image=(os.getenv("DEADFALL_SANDBOX_IMAGE", "deadfall-worker:local") or "deadfall-worker:local").strip(),
            network=(os.getenv("DEADFALL_SANDBOX_NETWORK", "bridge") or "bridge").strip(),
            memory_mb=max(128, int(os.getenv("DEADFALL_SANDBOX_MEMORY_MB", "1024") or 1024)),
            cpus=max(0.25, float(os.getenv("DEADFALL_SANDBOX_CPUS", "1.0") or 1.0)),
            pids_limit=max(32, int(os.getenv("DEADFALL_SANDBOX_PIDS_LIMIT", "256") or 256)),
            readonly_rootfs=_env_bool("DEADFALL_SANDBOX_READONLY_ROOTFS", True),
            tmpfs_size_mb=max(32, int(os.getenv("DEADFALL_SANDBOX_TMPFS_MB", "256") or 256)),
            socket=(os.getenv("DEADFALL_SANDBOX_SOCKET", "") or "").strip(),
        )

    def to_status_dict(self) -> dict[str, Any]:
        detected, sock = detect_container_runtime(self.runtime)
        return {
            "enabled": self.enabled,
            "runtime_configured": self.runtime,
            "runtime_detected": detected or "unavailable",
            "socket": self.socket or sock,
            "image": self.image,
            "network": self.network,
            "memory_mb": self.memory_mb,
            "cpus": self.cpus,
            "pids_limit": self.pids_limit,
            "readonly_rootfs": self.readonly_rootfs,
        }
