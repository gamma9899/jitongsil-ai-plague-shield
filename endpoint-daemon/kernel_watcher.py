"""Linux Kernel fanotify Watcher & Process Lineage Inspector (P2 Hardening).

Addresses a core limitation of userspace `watchdog` + `psutil.open_files()`:
- Ephemeral CLI commands (`cat`, `base64`, `python3 -c ...`, static Go/Rust Sliver
  implants) open and close files within microseconds before userspace polling catches
  an open file descriptor.
- When CAP_SYS_ADMIN / root is available on a Linux host/appliance, `fanotify`
  delivers the opening PID directly from the kernel in `fanotify_event_metadata`.
- When running unprivileged (or non-Linux), cleanly reports `"watchdog_fallback"`
  while still enriching any captured PID with `/proc/<pid>` lineage & memfd checks.
"""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
import psutil

FAN_CLASS_NOTIF = 0x00000000
FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_OPEN = 0x00000020
FAN_CLOSE_WRITE = 0x00000008
FAN_MODIFY = 0x00000002
FAN_MARK_ADD = 0x00000001
FAN_MARK_MOUNT = 0x00000010
AT_FDCWD = -100


class FanotifyEventMetadata(ctypes.Structure):
    """Exact ABI layout of Linux struct fanotify_event_metadata."""

    _fields_ = [
        ("event_len", ctypes.c_uint32),
        ("vers", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8),
        ("metadata_len", ctypes.c_uint16),
        ("mask", ctypes.c_uint64),
        ("fd", ctypes.c_int32),
        ("pid", ctypes.c_int32),
    ]


class FanotifyWatcher:
    """Thin ctypes interface to Linux fanotify_init / fanotify_mark."""

    def __init__(self) -> None:
        self._fd: int = -1
        self._libc: Optional[ctypes.CDLL] = None

    def open(self, watch_path: Path) -> bool:
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            fd = int(libc.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, os.O_RDONLY))
            if fd < 0:
                return False
            mask = ctypes.c_uint64(FAN_OPEN | FAN_CLOSE_WRITE | FAN_MODIFY)
            rc = int(
                libc.fanotify_mark(
                    fd,
                    FAN_MARK_ADD,
                    mask,
                    AT_FDCWD,
                    str(watch_path).encode("utf-8"),
                )
            )
            if rc < 0:
                os.close(fd)
                return False
            self._fd = fd
            self._libc = libc
            return True
        except OSError:
            return False

    def close(self) -> None:
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1

    @staticmethod
    def resolve_fd_path(fd: int) -> Optional[str]:
        if fd < 0:
            return None
        try:
            return os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            return None


def detect_watcher_backend(probe_fanotify: bool = True) -> str:
    """Detect whether kernel fanotify is permitted or fallback to watchdog."""
    if not probe_fanotify:
        return "watchdog_fallback"
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        fd = int(libc.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, os.O_RDONLY))
        if fd >= 0:
            os.close(fd)
            return "fanotify"
    except OSError:
        pass
    return "watchdog_fallback"


def inspect_process_lineage(pid: Optional[int], max_depth: int = 5) -> Dict[str, Any]:
    """Capture parent chain, binary path, and suspicious /tmp|/dev/shm|memfd flags."""
    if pid is None or pid <= 0:
        return {"pid": pid, "chain": [], "suspicious_origin": False}

    chain: List[Dict[str, Any]] = []
    suspicious_origin = False
    try:
        cur: Optional[psutil.Process] = psutil.Process(pid)
        depth = 0
        while cur is not None and depth < max_depth:
            try:
                exe = cur.exe()
            except (psutil.Error, OSError):
                exe = ""
            try:
                name = cur.name()
            except psutil.Error:
                name = "unknown"
            if any(marker in exe for marker in ("/tmp/", "/dev/shm/", "memfd:", " (deleted)")):
                suspicious_origin = True
            chain.append({"pid": cur.pid, "name": name, "exe": exe})
            cur = cur.parent()
            depth += 1
    except psutil.Error:
        pass

    return {
        "pid": pid,
        "chain": chain,
        "suspicious_origin": suspicious_origin,
    }
