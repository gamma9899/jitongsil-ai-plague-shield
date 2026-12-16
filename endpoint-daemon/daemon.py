"""Module 3: Real-time 4-Signal Anomaly Detection Daemon (watchdog + psutil).

Zero LLM calls in the real-time path. Runs on lightweight rule + statistical logic:
1. Cold File Tamper: write/rename on files untouched >= 180 days.
2. Process-Folder Affinity Mismatch: unexpected process modifying learned business folder.
3. Velocity + Shannon Entropy Spike: rapid writes + high entropy (7.5 ~ 8.0).
4. Canary File Tamper / Unknown SMB Write: immediate Stage 2 Kill Switch trigger.

Integrates Module 1's tier_policy.json to automatically escalate Tier 1 folders
to MonitoringSensitivity.MAXIMUM.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import time
from collections import deque
from pathlib import Path
from typing import Deque, Dict, List, Optional, Tuple

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

# Allow importing shared.schemas when launched standalone or inside container
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from entropy import (  # noqa: E402
    CANARY_FILENAME,
    READ_HONEYTOKEN_FILENAME,
    CoWShadowManager,
    calculate_shannon_entropy,
)
from kernel_watcher import detect_watcher_backend, inspect_process_lineage  # noqa: E402
from responder import (  # noqa: E402
    AutomatedResponder,
    identify_suspect_process,
    is_untrusted_executable,
)
from shared.schemas import (  # noqa: E402
    AnomalyEvent,
    AnomalySignalType,
    FolderTier,
    MonitoringSensitivity,
    ResponseStage,
    TierLevel,
)

# Learned/expected normal process-to-folder affinity profile
DEFAULT_FOLDER_AFFINITY: Dict[str, set[str]] = {
    "/01_납품도면_최종": {"acad.exe", "autocad", "freecad", "cad_viewer", "solidworks"},
    "/02_회계_ERP백업": {"erp_sync", "excel.exe", "soffice.bin", "mysqldump", "pg_dump"},
    "/03_홍보영상_원본": {"ffmpeg", "premiere", "davinci", "vlc"},
    "/04_임시다운로드": {"chrome", "firefox", "curl", "wget", "unzip"},
}

COLD_FILE_THRESHOLD_DAYS = 180
HIGH_ENTROPY_THRESHOLD = 7.5
VELOCITY_WINDOW_SECONDS = 5.0
MASS_READ_WINDOW_SECONDS = 10.0
MASS_READ_FILE_THRESHOLD = 5
SLOW_READ_WINDOW_SECONDS = 120.0
SLOW_READ_FILE_THRESHOLD = 8
SUSPICIOUS_READ_PROCESSES = frozenset(
    {
        "python",
        "python3",
        "curl",
        "wget",
        "rclone",
        "scp",
        "sftp",
        "nc",
        "ncat",
        "bash",
        "sh",
        "powershell",
        "cmd.exe",
    }
)


class AnomalyDetectorHandler(FileSystemEventHandler):
    """Lightweight real-time filesystem event analyzer and 3-stage auto-responder."""

    def __init__(
        self,
        watch_root: Path,
        cow_manager: CoWShadowManager,
        responder: AutomatedResponder,
        tier_map: Dict[str, FolderTier],
        events_log_path: Path,
        host_name: Optional[str] = None,
        script_read_check: bool = True,
    ) -> None:
        super().__init__()
        self.watch_root = watch_root.resolve()
        self.cow_manager = cow_manager
        self.responder = responder
        self.tier_map = tier_map
        self.events_log_path = events_log_path
        self.events_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.host_name = host_name or socket.gethostname()
        self.script_read_check = script_read_check

        # Sliding window of recent write events per folder: deque of (ts, path, entropy)
        self.recent_writes: Dict[str, Deque[Tuple[float, Path, float]]] = {}
        # Sliding window of recent read/open events per folder: deque of (ts, path)
        self.recent_reads: Dict[str, Deque[Tuple[float, Path]]] = {}
        # Longer sliding window for slow-drip exfiltration across larger intervals
        self.slow_reads: Dict[str, Deque[Tuple[float, Path]]] = {}
        self.handled_pids: set[int] = set()
        self.emitted_events: List[AnomalyEvent] = []
        self._suppress_until: float = 0.0
        self._suppress_paths: Dict[str, float] = {}
        self._ignore_open_until: Dict[str, float] = {}

    def _is_path_suppressed(
        self,
        target_path: Path,
        now: float,
        *,
        deleted: bool = False,
        for_write: bool = True,
    ) -> bool:
        """Suppress ONLY our own CoW recovery echo on restored paths, never other files or new tampering."""
        resolved_key = str(target_path.resolve())
        deadline = self._suppress_paths.get(resolved_key, 0.0)
        if now >= deadline:
            if deadline:
                self._suppress_paths.pop(resolved_key, None)
            return False
        if not for_write:
            return True
        if deleted or not target_path.is_file():
            return False
        baseline = self.cow_manager.lookup_baseline(target_path)
        if baseline and baseline.sha256:
            try:
                import hashlib

                cur_digest = hashlib.sha256(target_path.read_bytes()).hexdigest()
                if cur_digest != baseline.sha256:
                    return False
            except OSError:
                return False
        return True

    @staticmethod
    def _is_trusted_process(proc_info, allowed_procs: set[str]) -> bool:
        if proc_info.name == "unknown" or proc_info.name not in allowed_procs:
            return False
        if getattr(proc_info, "is_untrusted_path", False):
            return False
        exe = getattr(proc_info, "exe", "") or ""
        if exe:
            if is_untrusted_executable(exe):
                return False
            exe_base = os.path.basename(exe.removesuffix(" (deleted)")).lower()
            if exe_base and exe_base not in allowed_procs and exe_base != proc_info.name:
                return False
        return True

    def _folder_key_for(self, path: Path) -> str:
        try:
            rel = path.resolve().relative_to(self.watch_root)
            return f"/{rel.parts[0]}" if rel.parts else "/"
        except ValueError:
            return "/"

    def _tier_info(self, folder_key: str) -> Tuple[TierLevel, MonitoringSensitivity]:
        ft = self.tier_map.get(folder_key)
        if ft:
            return ft.tier, ft.monitoring_sensitivity
        return TierLevel.TIER_3_GENERAL, MonitoringSensitivity.NORMAL

    def _safe_read_sample(self, path: Path) -> Tuple[float, bytes, int]:
        try:
            if path.is_file():
                resolved_key = str(path.resolve())
                self._ignore_open_until[resolved_key] = time.time() + 0.6
                size_bytes = int(path.stat().st_size)
                with path.open("rb") as handle:
                    sample = handle.read(65536)
                return calculate_shannon_entropy(sample), sample[:16], size_bytes
        except OSError:
            pass
        return 0.0, b"", 0

    def _safe_read_entropy(self, path: Path) -> float:
        entropy, _, _ = self._safe_read_sample(path)
        return entropy

    def _record_event(self, event: AnomalyEvent) -> None:
        self.emitted_events.append(event)
        with self.events_log_path.open("a", encoding="utf-8") as handle:
            handle.write(event.model_dump_json() + "\n")
        print(
            f"[endpoint-daemon] {event.stage.value.upper()} | risk={event.risk_score} | "
            f"signals={[s.value for s in event.signals]} | pid={event.process_pid} | "
            f"action={event.action_taken}",
            flush=True,
        )

    def _evaluate_read_open(self, target_path: Path) -> None:
        """Detect silent AI spy recon (Read-Honeytoken access or rapid mass reads)."""
        now = time.time()
        if self._is_path_suppressed(target_path, now, for_write=False):
            return

        resolved_key = str(target_path.resolve())
        if now < self._ignore_open_until.get(resolved_key, 0.0):
            return

        if not target_path.exists() or target_path.is_dir():
            return

        folder_key = self._folder_key_for(target_path)
        tier, sensitivity = self._tier_info(folder_key)
        allowed_procs = DEFAULT_FOLDER_AFFINITY.get(folder_key, set())

        # Case A: Read-Honeytoken bait file opened (never touched by normal workflow)
        if self.cow_manager.is_read_honeytoken(target_path):
            proc_info = identify_suspect_process(target_path, allowed_procs)
            if proc_info.pid and proc_info.pid in self.handled_pids:
                return
            pause_note = self.responder.pause_process(proc_info.pid)
            if proc_info.pid:
                self.handled_pids.add(proc_info.pid)

            signals = [AnomalySignalType.READ_HONEYTOKEN_TRIGGERED]
            if proc_info.name != "unknown" and proc_info.name not in allowed_procs:
                signals.append(AnomalySignalType.PROCESS_FOLDER_MISMATCH)

            event = AnomalyEvent(
                host=self.host_name,
                target_path=str(target_path),
                folder_tier=tier,
                signals=signals,
                process_pid=proc_info.pid,
                process_name=proc_info.name,
                process_cmdline=proc_info.cmdline,
                modified_file_count=1,
                window_seconds=0.0,
                canary_triggered=True,
                challenge_required=True,
                risk_score=95,
                stage=ResponseStage.STAGE_1_PAUSE,
                action_taken=f"{pause_note}; 위병소 수하(암구호 확인) 대기 중",
                dry_run=self.responder.dry_run,
                recoverable_files=[],
                smb_session_quarantined=(proc_info.pid is None),
            )
            self._record_event(event)
            return

        # Skip hidden files & write-canary for read/mass-read inspection
        if target_path.name.startswith(".") or target_path.name == READ_HONEYTOKEN_FILENAME:
            return

        baseline = self.cow_manager.lookup_baseline(target_path)
        is_protected_scope = (
            sensitivity == MonitoringSensitivity.MAXIMUM
            or (baseline is not None and baseline.age_days >= COLD_FILE_THRESHOLD_DAYS)
        )
        if not is_protected_scope:
            return

        # Case B: Single-file Tier 1 read by an unauthorized CLI/script tool (tool mismatch)
        if self.script_read_check and sensitivity == MonitoringSensitivity.MAXIMUM:
            proc_info = identify_suspect_process(target_path, allowed_procs)
            if (
                proc_info.confidence in ("open_file", "cmdline")
                and proc_info.pid is not None
                and not self._is_trusted_process(proc_info, allowed_procs)
            ):
                if proc_info.pid in self.handled_pids:
                    return
                pause_note = self.responder.pause_process(proc_info.pid)
                self.handled_pids.add(proc_info.pid)
                event = AnomalyEvent(
                    host=self.host_name,
                    target_path=str(target_path),
                    folder_tier=tier,
                    signals=[
                        AnomalySignalType.TIER1_SCRIPT_READ,
                        AnomalySignalType.PROCESS_FOLDER_MISMATCH,
                    ],
                    process_pid=proc_info.pid,
                    process_name=proc_info.name,
                    process_cmdline=proc_info.cmdline,
                    modified_file_count=1,
                    window_seconds=0.0,
                    cold_file_age_days=baseline.age_days if baseline else None,
                    canary_triggered=False,
                    challenge_required=True,
                    risk_score=82,
                    stage=ResponseStage.STAGE_1_PAUSE,
                    action_taken=(
                        f"{pause_note}; 핵심 폴더({folder_key}) 비인가 스크립트({proc_info.name}) "
                        "단건 열람 적발 — 위병소 암구호 수하 발동"
                    ),
                    dry_run=self.responder.dry_run,
                    recoverable_files=[],
                )
                self._record_event(event)
                return

        # Case C: Silent Mass-Read Exfiltration on Tier 1 / Cold Archive files
        read_window = self.recent_reads.setdefault(folder_key, deque())
        read_window.append((now, target_path))
        while read_window and (now - read_window[0][0]) > MASS_READ_WINDOW_SECONDS:
            read_window.popleft()

        slow_window = self.slow_reads.setdefault(folder_key, deque())
        slow_window.append((now, target_path))
        while slow_window and (now - slow_window[0][0]) > SLOW_READ_WINDOW_SECONDS:
            slow_window.popleft()

        unique_read_files = {p for _, p in read_window}
        unique_slow_files = {p for _, p in slow_window}
        fast_mass_read = len(unique_read_files) >= MASS_READ_FILE_THRESHOLD
        slow_mass_read = len(unique_slow_files) >= SLOW_READ_FILE_THRESHOLD
        if not fast_mass_read and not slow_mass_read:
            return

        proc_info = identify_suspect_process(target_path, allowed_procs)
        if proc_info.pid and proc_info.pid in self.handled_pids:
            return

        pause_note = self.responder.pause_process(proc_info.pid)
        if proc_info.pid:
            self.handled_pids.add(proc_info.pid)

        signals = [AnomalySignalType.MASS_READ_EXFILTRATION]
        if proc_info.name != "unknown" and not self._is_trusted_process(proc_info, allowed_procs):
            signals.append(AnomalySignalType.PROCESS_FOLDER_MISMATCH)

        use_slow = slow_mass_read and not fast_mass_read
        active_window = slow_window if use_slow else read_window
        read_count = len(unique_slow_files) if use_slow else len(unique_read_files)
        smb_quarantined = proc_info.pid is None
        action_suffix = "대량 읽기 반출 의심 — 위병소 암구호 수하 발동"
        if use_slow:
            action_suffix = "저속 분산 대량 읽기(slow-drip) 의심 — 위병소 암구호 수하 발동"
        if smb_quarantined:
            action_suffix = f"{action_suffix}; 단명 프로세스 SMB 세션 차단 격리"

        event = AnomalyEvent(
            host=self.host_name,
            target_path=str(target_path),
            folder_tier=tier,
            signals=signals,
            process_pid=proc_info.pid,
            process_name=proc_info.name,
            process_cmdline=proc_info.cmdline,
            modified_file_count=read_count,
            window_seconds=round(now - active_window[0][0], 2) if active_window else 0.0,
            cold_file_age_days=baseline.age_days if baseline else None,
            canary_triggered=False,
            challenge_required=True,
            risk_score=85,
            stage=ResponseStage.STAGE_1_PAUSE,
            action_taken=f"{pause_note}; {action_suffix}",
            dry_run=self.responder.dry_run,
            recoverable_files=[],
            smb_session_quarantined=smb_quarantined,
        )
        self._record_event(event)
        read_window.clear()
        slow_window.clear()

    def _evaluate_path(
        self,
        target_path: Path,
        deleted: bool = False,
        canary_renamed: bool = False,
    ) -> None:
        now = time.time()
        # Ignore ONLY our own CoW recovery write echo for the exact restored path
        if self._is_path_suppressed(target_path, now, deleted=deleted, for_write=True):
            return

        canary_hit = canary_renamed or self.cow_manager.is_canary(target_path)
        folder_key = self._folder_key_for(target_path)
        tier, sensitivity = self._tier_info(folder_key)
        allowed_procs = DEFAULT_FOLDER_AFFINITY.get(folder_key, set())
        baseline = self.cow_manager.lookup_baseline(target_path)

        tier1_deleted = bool(
            deleted and baseline is not None and sensitivity == MonitoringSensitivity.MAXIMUM
        )
        if deleted and not canary_hit and not tier1_deleted:
            return
        if not deleted and not target_path.exists() and not canary_hit:
            return

        signals: List[AnomalySignalType] = []
        risk_score = 0

        # Compute entropy, magic header, and size early so accidental canary touch stays at Stage 1
        if deleted:
            entropy, cur_header, cur_size = 0.0, b"", 0
        else:
            entropy, cur_header, cur_size = self._safe_read_sample(target_path)

        # Signal 4: Hidden Canary decoy tamper (Pause on low-entropy touch, Kill on delete/rename/high-entropy)
        canary_high_confidence = False
        if canary_hit:
            signals.append(AnomalySignalType.UNKNOWN_SMB_OR_CANARY)
            if (
                deleted
                or canary_renamed
                or entropy >= HIGH_ENTROPY_THRESHOLD
                or target_path.name != CANARY_FILENAME
            ):
                canary_high_confidence = True
                risk_score += 90
            else:
                risk_score += 65

        # Signal 1: Cold File tamper (>= 180 days untouched)
        cold_age: Optional[int] = None
        if baseline and baseline.age_days >= COLD_FILE_THRESHOLD_DAYS:
            cold_age = baseline.age_days
            signals.append(AnomalySignalType.COLD_FILE_TAMPER)
            risk_score += 40 if sensitivity == MonitoringSensitivity.MAXIMUM else 25

        # Structural destructive tamper (Base64/Hex/XOR, zero-fill/truncation, magic-header mutation, Tier 1 deletion)
        structural_tamper = False
        high_conf_destruction = False
        safe_canary_touch = (
            canary_hit and not canary_high_confidence and entropy < HIGH_ENTROPY_THRESHOLD
        )
        if baseline is not None and not safe_canary_touch:
            zero_or_collapse = baseline.size_bytes >= 64 and (
                cur_size == 0 or (entropy < 0.25 and baseline.entropy >= 1.5)
            )
            header_mutated_with_delta = bool(
                baseline.header_bytes
                and len(cur_header) >= 4
                and cur_header[:8] != baseline.header_bytes[:8]
                and abs(entropy - baseline.entropy) >= 0.8
            )
            binary_magic_destroyed = bool(
                sensitivity == MonitoringSensitivity.MAXIMUM
                and baseline.header_bytes[:4] in (b"AC10", b"%PDF", b"PK\x03\x04", b"SQLi")
                and len(cur_header) >= 4
                and cur_header[:4] != baseline.header_bytes[:4]
            )
            if (
                tier1_deleted
                or zero_or_collapse
                or header_mutated_with_delta
                or binary_magic_destroyed
            ):
                structural_tamper = True
            if (
                sensitivity == MonitoringSensitivity.MAXIMUM
                and (tier1_deleted or zero_or_collapse or binary_magic_destroyed)
            ):
                high_conf_destruction = True

        # Signal 3: Velocity + Shannon Entropy / Structural Tamper Spike
        window = self.recent_writes.setdefault(folder_key, deque())
        window.append((now, target_path, entropy))
        while window and (now - window[0][0]) > VELOCITY_WINDOW_SECONDS:
            window.popleft()

        unique_files = {p for _, p, _ in window}
        bulk_low_entropy_write = (
            len(unique_files) >= 3 and sensitivity == MonitoringSensitivity.MAXIMUM
        )
        if entropy >= HIGH_ENTROPY_THRESHOLD or structural_tamper or bulk_low_entropy_write:
            signals.append(AnomalySignalType.VELOCITY_ENTROPY_SPIKE)
            if high_conf_destruction:
                risk_score += 80
            elif structural_tamper:
                risk_score += 60 if sensitivity == MonitoringSensitivity.MAXIMUM else 40
            else:
                risk_score += 45 if sensitivity == MonitoringSensitivity.MAXIMUM else 30
            if len(unique_files) >= 2:
                risk_score += 20

        if not signals:
            return

        # Signal 2: Process-Folder affinity mismatch (including untrusted binary path / prctl spoofing)
        proc_info = identify_suspect_process(target_path, allowed_procs)
        if proc_info.name != "unknown" and not self._is_trusted_process(proc_info, allowed_procs):
            signals.append(AnomalySignalType.PROCESS_FOLDER_MISMATCH)
            risk_score += 25

        risk_score = min(100, risk_score)

        # Tier 1 MAXIMUM sensitivity escalation:
        # - Stage 2 Kill Switch + Stage 3 CoW Recovery on high-confidence Canary OR multi-signal explosion
        # - Stage 1 SIGSTOP Pause on single high-risk suspicion or low-entropy Canary touch (safe against false positives)
        kill_threshold = 80 if sensitivity == MonitoringSensitivity.MAXIMUM else 90
        pause_threshold = 50 if sensitivity == MonitoringSensitivity.MAXIMUM else 65

        if canary_hit and not canary_high_confidence and entropy < HIGH_ENTROPY_THRESHOLD:
            risk_score = min(risk_score, kill_threshold - 5)

        affected_paths = list(unique_files)
        if target_path not in affected_paths:
            affected_paths.append(target_path)

        if risk_score >= kill_threshold or canary_high_confidence:
            # Stage 1 immediate freeze first to halt in-flight I/O, then Stage 2 Kill + Stage 3 CoW Recovery
            if proc_info.pid and proc_info.pid not in self.handled_pids:
                self.responder.pause_process(proc_info.pid)
                kill_note = self.responder.kill_process(proc_info.pid)
                self.handled_pids.add(proc_info.pid)
            else:
                kill_note = self.responder.kill_process(proc_info.pid)

            suppress_deadline = time.time() + 1.5
            for ap in affected_paths:
                self._suppress_paths[str(ap.resolve())] = suppress_deadline
                if ap.name.endswith(".sim_locked"):
                    orig_candidate = ap.with_name(ap.name[: -len(".sim_locked")])
                    self._suppress_paths[str(orig_candidate.resolve())] = suppress_deadline
            recovered = self.responder.recover_files(affected_paths)
            for rec in recovered:
                clean_rec = rec.removeprefix("[DRY-RUN] ").strip()
                if clean_rec:
                    self._suppress_paths[str(Path(clean_rec).resolve())] = suppress_deadline
            stage = ResponseStage.STAGE_3_RECOVER if recovered else ResponseStage.STAGE_2_KILL
            action_desc = f"{kill_note}; CoW local recovery restored {len(recovered)} file(s)"
            event = AnomalyEvent(
                host=self.host_name,
                target_path=str(target_path),
                folder_tier=tier,
                signals=signals,
                process_pid=proc_info.pid,
                process_name=proc_info.name,
                process_cmdline=proc_info.cmdline,
                shannon_entropy=entropy,
                modified_file_count=len(unique_files),
                window_seconds=round(now - window[0][0], 2) if window else 0.0,
                cold_file_age_days=cold_age,
                canary_triggered=canary_hit,
                risk_score=risk_score,
                stage=stage,
                action_taken=action_desc,
                dry_run=self.responder.dry_run,
                recoverable_files=recovered,
                smb_session_quarantined=(proc_info.pid is None),
            )
            self._record_event(event)
            window.clear()
        elif risk_score >= pause_threshold:
            if proc_info.pid and proc_info.pid in self.handled_pids:
                return
            pause_note = self.responder.pause_process(proc_info.pid)
            if proc_info.pid:
                self.handled_pids.add(proc_info.pid)
            event = AnomalyEvent(
                host=self.host_name,
                target_path=str(target_path),
                folder_tier=tier,
                signals=signals,
                process_pid=proc_info.pid,
                process_name=proc_info.name,
                process_cmdline=proc_info.cmdline,
                shannon_entropy=entropy,
                modified_file_count=len(unique_files),
                window_seconds=round(now - window[0][0], 2) if window else 0.0,
                cold_file_age_days=cold_age,
                canary_triggered=canary_hit,
                risk_score=risk_score,
                stage=ResponseStage.STAGE_1_PAUSE,
                action_taken=pause_note,
                dry_run=self.responder.dry_run,
                recoverable_files=[str(p) for p in affected_paths],
            )
            self._record_event(event)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._evaluate_path(Path(str(event.src_path)))

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._evaluate_path(Path(str(event.src_path)))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            src_is_canary = self.cow_manager.is_canary(Path(str(event.src_path)))
            self._evaluate_path(Path(str(event.dest_path)), canary_renamed=src_is_canary)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._evaluate_path(Path(str(event.src_path)), deleted=True)

    def on_opened(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._evaluate_read_open(Path(str(event.src_path)))


def load_tier_map(policy_file: Optional[Path]) -> Dict[str, FolderTier]:
    """Load Module 1 FolderTier policy so Tier 1 folders get MAXIMUM sensitivity."""
    if not policy_file or not policy_file.exists():
        return {}
    raw = json.loads(policy_file.read_text(encoding="utf-8"))
    tiers = [FolderTier.model_validate(item) for item in raw]
    return {t.folder_path: t for t in tiers}


def run_daemon(
    watch_root: Path,
    policy_file: Optional[Path],
    shadow_root: Path,
    events_log: Path,
    dry_run: bool,
    duration_seconds: float = 0.0,
    script_read_check: bool = True,
) -> int:
    """Start real-time watchdog daemon with CoW baseline and 3-stage response."""
    tier_map = load_tier_map(policy_file)
    tier1_folders = {
        path for path, ft in tier_map.items() if ft.tier == TierLevel.TIER_1_CRITICAL
    }
    if not tier1_folders:
        tier1_folders = {"/01_납품도면_최종", "/02_회계_ERP백업"}

    cow = CoWShadowManager(watch_root=watch_root, shadow_root=shadow_root)
    indexed = cow.build_baseline_and_plant_canaries(tier1_folders=tier1_folders)

    responder = AutomatedResponder(dry_run=dry_run, cow_manager=cow)
    handler = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=responder,
        tier_map=tier_map,
        events_log_path=events_log,
        script_read_check=script_read_check,
    )

    watcher_backend = detect_watcher_backend()
    observer = Observer()
    observer.schedule(handler, str(watch_root), recursive=True)
    observer.start()

    print(
        f"[endpoint-daemon] Online | backend={watcher_backend} | watch={watch_root} | indexed={indexed} files | "
        f"tier1={sorted(tier1_folders)} | dry_run={dry_run} | pid={os.getpid()}",
        flush=True,
    )

    stop_requested = False

    def _stop(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    start_ts = time.time()
    try:
        while not stop_requested:
            time.sleep(0.1)
            if duration_seconds > 0 and (time.time() - start_ts) >= duration_seconds:
                break
    finally:
        observer.stop()
        observer.join(timeout=3.0)
        print(
            f"[endpoint-daemon] Stopped cleanly. Emitted {len(handler.emitted_events)} event(s).",
            flush=True,
        )
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SME Immune System Module 3 Endpoint Daemon")
    parser.add_argument("--watch-root", default="/mnt/nas_share")
    parser.add_argument("--policy-file", default="/app/tier_policy.json")
    parser.add_argument("--shadow-root", default="/var/lib/sme-daemon/cow_shadow")
    parser.add_argument("--events-log", default="/var/lib/sme-daemon/events.jsonl")
    parser.add_argument(
        "--live-sandbox",
        action="store_true",
        help="Disable DRY_RUN inside isolated sandbox to execute real SIGSTOP/SIGKILL + CoW recovery.",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Optional run duration in seconds (0 = run until SIGTERM/SIGINT).",
    )
    parser.add_argument(
        "--no-script-read-pause",
        action="store_true",
        help="Skip single-file script read SIGSTOP so write-encryption CoW drills can execute writes.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    env_dry_run = os.environ.get("DRY_RUN", "true").lower() != "false"
    dry_run = False if args.live_sandbox else env_dry_run
    policy_path = Path(args.policy_file) if args.policy_file else None
    return run_daemon(
        watch_root=Path(args.watch_root),
        policy_file=policy_path,
        shadow_root=Path(args.shadow_root),
        events_log=Path(args.events_log),
        dry_run=dry_run,
        duration_seconds=args.duration,
        script_read_check=not args.no_script_read_pause,
    )


if __name__ == "__main__":
    raise SystemExit(main())
