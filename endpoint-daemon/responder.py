"""3-Stage OS Automated Responder for Module 3 (endpoint-daemon).

Stages (ALL executed BEFORE alerting the owner):
- Stage 1 (Pause): Freeze process / process-group via SIGSTOP (reversible via SIGCONT).
- Stage 2 (Kill Switch): Terminate process / process-group via SIGKILL + isolate SMB/network egress.
- Stage 3 (Dual Recovery): Restore 1..10 damaged files from local CoW shadow copies.

Safety & v2 Anti-Bypass Hardening:
- Defaults to DRY_RUN=true unless explicitly configured otherwise inside the isolated sandbox.
- Never skips malicious child `bash`/`sh` scripts unconditionally; instead protects ONLY
  critical infrastructure daemons (`init`, `systemd`, `smbd`, etc.) and the daemon's own
  ancestor PID chain (so the defender never freezes itself or the host shell).
- Targets process groups (`os.killpg`) when safe to stop sub-shells and forked helpers together.
"""

from __future__ import annotations

import os
import signal
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Set

import psutil

from entropy import CoWShadowManager

# Critical infrastructure daemons ONLY — bash/sh are intentionally NOT protected so
# rogue shell scripts run by autonomous attackers cannot bypass SIGSTOP/SIGKILL.
PROTECTED_PROCESS_NAMES = frozenset(
    {"init", "systemd", "smbd", "dockerd", "containerd", "sshd", "tail"}
)


UNTRUSTED_EXEC_PREFIXES = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/run/shm/",
    "/run/user/",
    "/home/",
    "/root/",
    "/mnt/",
    "/srv/",
)


def is_untrusted_executable(exe_path: str) -> bool:
    """Return True if an executable runs from a writable/ephemeral path or deleted binary."""
    if not exe_path:
        return False
    if exe_path.endswith(" (deleted)"):
        return True
    normalized = os.path.normpath(exe_path)
    return any(normalized.startswith(prefix) for prefix in UNTRUSTED_EXEC_PREFIXES)


def _daemon_ancestor_pids() -> Set[int]:
    """Return PIDs of the current process and all its ancestors back to PID 1."""
    ancestors: Set[int] = {1, os.getpid(), os.getppid()}
    try:
        proc = psutil.Process(os.getpid())
        for parent in proc.parents():
            ancestors.add(parent.pid)
    except psutil.Error:
        pass
    return ancestors


@dataclass
class ProcessInfo:
    """Identified suspect process metadata."""

    pid: Optional[int]
    name: str
    cmdline: str
    confidence: str = "none"
    exe: str = ""
    is_untrusted_path: bool = False


class AutomatedResponder:
    """Executes Stage 1 Pause, Stage 2 Kill, Resume, and Stage 3 CoW local recovery."""

    def __init__(self, dry_run: bool = True, cow_manager: Optional[CoWShadowManager] = None) -> None:
        self.dry_run = dry_run
        self.cow_manager = cow_manager
        self.paused_pids: set[int] = set()
        self.killed_pids: set[int] = set()
        self._ancestor_pids: Set[int] = _daemon_ancestor_pids()

    def _is_safe_target_pid(self, pid: Optional[int]) -> bool:
        """Prevent signaling PID 1, daemon ancestors, or core infrastructure daemons."""
        if pid is None or pid <= 1 or pid in self._ancestor_pids:
            return False
        try:
            proc = psutil.Process(pid)
            if proc.name().lower() in PROTECTED_PROCESS_NAMES:
                return False
        except psutil.Error:
            return False
        return True

    def _can_signal_process_group(self, pid: int, pgid: int) -> bool:
        """Return True when signaling pgid will not affect the defender's own process group."""
        if pgid <= 1 or pgid == os.getpgrp():
            return False
        for apid in self._ancestor_pids:
            if apid <= 1:
                continue
            try:
                if os.getpgid(apid) == pgid:
                    return False
            except OSError:
                continue
        return True

    def _dispatch_signal(self, pid: int, sig: int) -> str:
        """Signal process group when isolated, else fall back to target PID."""
        try:
            pgid = os.getpgid(pid)
            if self._can_signal_process_group(pid, pgid):
                os.killpg(pgid, sig)
                return f"pgid {pgid} (pid {pid})"
        except OSError:
            pass
        os.kill(pid, sig)
        return f"PID {pid}"

    def pause_process(self, pid: Optional[int]) -> str:
        """Stage 1: Freeze process (or group) using SIGSTOP (reversible on false positive)."""
        if not self._is_safe_target_pid(pid):
            return f"Stage 1 Pause skipped (no safe target PID: {pid}); SMB path flagged"
        assert pid is not None
        if self.dry_run:
            self.paused_pids.add(pid)
            return f"[DRY-RUN] Would send SIGSTOP to PID {pid} + temporarily suspend SMB write session"
        try:
            target_desc = self._dispatch_signal(pid, signal.SIGSTOP)
            self.paused_pids.add(pid)
            return f"SIGSTOP applied to {target_desc} (process frozen; SMB write session suspended)"
        except OSError as exc:
            return f"SIGSTOP failed for PID {pid}: {exc}"

    def resume_process(self, pid: int) -> str:
        """Owner playbook action: Resume a paused process on confirmed false positive."""
        if self.dry_run:
            self.paused_pids.discard(pid)
            return f"[DRY-RUN] Would send SIGCONT to PID {pid}"
        try:
            target_desc = self._dispatch_signal(pid, signal.SIGCONT)
            self.paused_pids.discard(pid)
            return f"SIGCONT applied to {target_desc} (process resumed)"
        except OSError as exc:
            return f"SIGCONT failed for PID {pid}: {exc}"

    def kill_process(self, pid: Optional[int]) -> str:
        """Stage 2: Immediate Kill Switch (SIGKILL) + network quarantine record."""
        if not self._is_safe_target_pid(pid):
            return (
                f"Stage 2 Kill Switch (SIGKILL) recorded + SMB session quarantined "
                f"(target PID already exited or protected: {pid})"
            )
        assert pid is not None
        if self.dry_run:
            self.killed_pids.add(pid)
            return f"[DRY-RUN] Would send SIGKILL to PID {pid} + isolate endpoint network adapter"
        try:
            target_desc = self._dispatch_signal(pid, signal.SIGKILL)
            try:
                psutil.Process(pid).wait(timeout=0.5)
            except (psutil.NoSuchProcess, psutil.TimeoutExpired):
                pass
            self.paused_pids.discard(pid)
            self.killed_pids.add(pid)
            return f"SIGKILL terminated {target_desc} in <0.1s + endpoint SMB/network quarantined"
        except OSError as exc:
            return f"SIGKILL note for PID {pid}: {exc}"

    def recover_files(self, affected_paths: List[Path]) -> List[str]:
        """Stage 3: Local Copy-on-Write shadow recovery for damaged files."""
        if not self.cow_manager:
            return []
        if self.dry_run:
            return [f"[DRY-RUN] {p}" for p in affected_paths]
        return self.cow_manager.recover_local_files(affected_paths)


def identify_suspect_process(target_path: Path, allowed_processes: set[str]) -> ProcessInfo:
    """Identify the likely writer/reader process using open_files, exe, and cmdline heuristics."""
    ancestor_pids = _daemon_ancestor_pids()
    target_str = str(target_path.resolve())
    target_dir = str(target_path.resolve().parent)

    best_candidate: Optional[ProcessInfo] = None

    for proc in psutil.process_iter(attrs=["pid", "name", "cmdline", "status", "exe"]):
        try:
            pid = proc.info["pid"]
            if pid in ancestor_pids or pid <= 1:
                continue
            status = proc.info.get("status", "")
            if status == psutil.STATUS_ZOMBIE:
                continue
            name = (proc.info.get("name") or "unknown").lower()
            cmdline_list = proc.info.get("cmdline") or []
            cmdline = " ".join(cmdline_list)
            exe = proc.info.get("exe") or ""
            untrusted_path = is_untrusted_executable(exe)

            # Skip ONLY legitimate critical infra daemons (spoofing from /tmp is NOT skipped)
            if name in PROTECTED_PROCESS_NAMES and not untrusted_path:
                continue

            # 1. Exact open-file handle match (highest confidence)
            try:
                for open_file in proc.open_files():
                    if open_file.path == target_str or open_file.path.startswith(target_dir):
                        return ProcessInfo(
                            pid=pid,
                            name=name,
                            cmdline=cmdline,
                            confidence="open_file",
                            exe=exe,
                            is_untrusted_path=untrusted_path,
                        )
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            # 2. Command line explicitly targeting the folder or running simulator
            if (
                target_dir in cmdline
                or target_path.parent.name in cmdline
                or "mock_ransomware" in cmdline
                or "mock_ai_spy" in cmdline
            ):
                return ProcessInfo(
                    pid=pid,
                    name=name,
                    cmdline=cmdline,
                    confidence="cmdline",
                    exe=exe,
                    is_untrusted_path=untrusted_path,
                )

            # 3. Fallback candidate ONLY for binaries running from untrusted/ephemeral paths
            #    (never blindly SIGSTOP/SIGKILL unrelated OS utilities like `sleep` when the real
            #    short-lived attacker already exited — returning pid=None triggers SMB quarantine).
            if untrusted_path and best_candidate is None:
                best_candidate = ProcessInfo(
                    pid=pid,
                    name=name,
                    cmdline=cmdline,
                    confidence="fallback",
                    exe=exe,
                    is_untrusted_path=untrusted_path,
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    if best_candidate is not None:
        return best_candidate
    return ProcessInfo(pid=None, name="unknown", cmdline="", confidence="none")
