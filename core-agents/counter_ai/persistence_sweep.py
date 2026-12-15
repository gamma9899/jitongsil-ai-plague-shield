"""Persistence Anchor Sweep (v2 Expanded): detects reboot implants across 8+ host vectors.

Upgrades over v1:
- Expands coverage beyond cron/profile.d/ssh/UID0 to cover `systemd` unit/timer files,
  `/etc/ld.so.preload` library hijacking, user shell rc scripts (`/root/.bashrc`),
  `sudoers.d` privilege escalation drops, and custom SUID/webshell directories.
- Safely removes sandbox-marked mock implants across all newly covered anchor paths.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
from typing import Any, Dict, List, Literal, Optional, Tuple

from shared.schemas import (
    AnomalyEvent,
    AnomalySignalType,
    PersistenceAnchor,
    PersistenceDriftReport,
    ResponseStage,
    TierLevel,
)

AnchorCategory = Literal[
    "cron",
    "profile_d",
    "ssh_key",
    "privileged_user",
    "systemd",
    "ld_preload",
    "shell_rc",
    "sudoers",
    "suid_binary",
    "webshell",
]

MOCK_IMPLANT_MARKER = "SME_SANDBOX_MOCK_PERSISTENCE_ONLY"
SANDBOX_MOCK_IMPLANT_PATHS = (
    "/etc/profile.d/99-sme-mock-implant.sh",
    "/etc/periodic/daily/sme-mock-implant",
    "/etc/systemd/system/sme-mock-implant.service",
    "/etc/sudoers.d/99-sme-mock-implant",
    "/etc/ld.so.preload",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scan_persistence_anchors_local(
    dir_map: Dict[AnchorCategory, Path],
    passwd_file: Optional[Path] = None,
) -> List[PersistenceAnchor]:
    """Scan local directories/files and hash persistence anchors deterministically."""
    anchors: List[PersistenceAnchor] = []
    for category, root in sorted(dir_map.items(), key=lambda kv: (kv[0], str(kv[1]))):
        if not root.exists():
            continue
        if root.is_file():
            try:
                raw = root.read_bytes()
            except OSError:
                continue
            anchors.append(
                PersistenceAnchor(
                    category=category,
                    path=str(root),
                    sha256=_sha256_bytes(raw),
                    summary=f"file ({len(raw)} bytes)",
                )
            )
            continue
        for fpath in sorted(p for p in root.rglob("*") if p.is_file()):
            try:
                raw = fpath.read_bytes()
            except OSError:
                continue
            anchors.append(
                PersistenceAnchor(
                    category=category,
                    path=str(fpath),
                    sha256=_sha256_bytes(raw),
                    summary=f"file ({len(raw)} bytes)",
                )
            )

    if passwd_file is not None and passwd_file.is_file():
        lines = passwd_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        uid0_users = []
        for line in lines:
            parts = line.split(":")
            if len(parts) >= 3 and parts[2] == "0":
                uid0_users.append(parts[0])
        anchors.append(
            PersistenceAnchor(
                category="privileged_user",
                path=str(passwd_file),
                sha256=_sha256_bytes("\n".join(sorted(uid0_users)).encode("utf-8")),
                summary=f"uid0={','.join(sorted(uid0_users))}",
            )
        )

    return anchors


def diff_persistence_baselines(
    host: str,
    baseline: List[PersistenceAnchor],
    current: List[PersistenceAnchor],
) -> PersistenceDriftReport:
    """Compute exact baseline drift across added, modified, and removed anchors."""
    base_map = {(a.category, a.path): a for a in baseline}
    curr_map = {(a.category, a.path): a for a in current}

    added = [curr_map[k] for k in sorted(curr_map.keys() - base_map.keys())]
    removed = [base_map[k] for k in sorted(base_map.keys() - curr_map.keys())]
    modified = [
        curr_map[k]
        for k in sorted(base_map.keys() & curr_map.keys())
        if curr_map[k].sha256 != base_map[k].sha256
    ]

    clean = not (added or modified or removed)
    if clean:
        summary_ko = f"{host} 잠복 말뚝 점검 완료: 기준선 {len(baseline)}개 모두 정상 (변경 없음)"
    else:
        summary_ko = (
            f"{host} 잠복 말뚝(Persistence) 변조 탐지! "
            f"신규 {len(added)}건, 변경 {len(modified)}건, 삭제 {len(removed)}건"
        )

    return PersistenceDriftReport(
        host=host,
        baseline_count=len(baseline),
        current_count=len(current),
        added_anchors=added,
        modified_anchors=modified,
        removed_anchors=removed,
        clean=clean,
        summary_ko=summary_ko,
    )


class PersistenceSweepManager:
    """Stores per-host baselines and runs persistence sweeps with AnomalyEvent emission."""

    def __init__(self) -> None:
        self._baselines: Dict[str, List[PersistenceAnchor]] = {}

    def has_baseline(self, host: str) -> bool:
        """Return True if a baseline snapshot is already captured for host."""
        return host in self._baselines

    def capture_baseline(self, host: str, anchors: List[PersistenceAnchor]) -> None:
        """Save clean persistence baseline for host."""
        self._baselines[host] = list(anchors)

    def sweep(
        self, host: str, current_anchors: List[PersistenceAnchor]
    ) -> Tuple[PersistenceDriftReport, Optional[AnomalyEvent]]:
        """Sweep host against baseline; auto-captures first baseline if missing."""
        if host not in self._baselines:
            self.capture_baseline(host, current_anchors)
            report = PersistenceDriftReport(
                host=host,
                baseline_count=len(current_anchors),
                current_count=len(current_anchors),
                clean=True,
                summary_ko=(
                    f"{host} 초기 잠복 말뚝 기준선 {len(current_anchors)}개 등록 완료 (정상)"
                ),
            )
            return report, None

        report = diff_persistence_baselines(host, self._baselines[host], current_anchors)
        if report.clean:
            return report, None

        flagged = [a.path for a in (report.added_anchors + report.modified_anchors)]
        event = AnomalyEvent(
            host=host,
            target_path=", ".join(flagged[:3]) or "/etc/profile.d",
            folder_tier=TierLevel.TIER_1_CRITICAL,
            signals=[AnomalySignalType.PERSISTENCE_ANCHOR_DRIFT],
            process_pid=None,
            process_name="persistence_sweep",
            process_cmdline=f"added={len(report.added_anchors)} modified={len(report.modified_anchors)}",
            modified_file_count=len(flagged),
            window_seconds=0.0,
            canary_triggered=False,
            challenge_required=True,
            risk_score=85,
            stage=ResponseStage.STAGE_1_PAUSE,
            action_taken=(
                f"재부팅 잠복 말뚝({', '.join(flagged[:2])}) 발견 -> "
                "관리자 확인 및 1클릭 제거 대기"
            ),
            dry_run=False,
            recoverable_files=[],
        )
        return report, event


def collect_sandbox_victim_pc_anchors(
    container: str = "sme-victim-pc",
) -> List[PersistenceAnchor]:
    """Read and hash expanded autostart/privilege anchors inside sme-victim-pc."""
    script = (
        "import hashlib, json\n"
        "from pathlib import Path\n"
        "out = []\n"
        "scans = [\n"
        "    ('cron', Path('/etc/periodic')),\n"
        "    ('cron', Path('/etc/crontabs')),\n"
        "    ('cron', Path('/etc/cron.d')),\n"
        "    ('profile_d', Path('/etc/profile.d')),\n"
        "    ('ssh_key', Path('/root/.ssh/authorized_keys')),\n"
        "    ('systemd', Path('/etc/systemd/system')),\n"
        "    ('ld_preload', Path('/etc/ld.so.preload')),\n"
        "    ('shell_rc', Path('/root/.bashrc')),\n"
        "    ('shell_rc', Path('/root/.profile')),\n"
        "    ('sudoers', Path('/etc/sudoers.d')),\n"
        "]\n"
        "for cat, root in scans:\n"
        "    if not root.exists():\n"
        "        continue\n"
        "    files = [root] if root.is_file() else sorted(p for p in root.rglob('*') if p.is_file())\n"
        "    for f in files:\n"
        "        try:\n"
        "            raw = f.read_bytes()\n"
        "            out.append({'category': cat, 'path': str(f), 'sha256': hashlib.sha256(raw).hexdigest(), 'summary': f'file ({len(raw)} bytes)'})\n"
        "        except OSError:\n"
        "            pass\n"
        "pw = Path('/etc/passwd')\n"
        "if pw.is_file():\n"
        "    uid0 = sorted(ln.split(':')[0] for ln in pw.read_text(errors='ignore').splitlines() if len(ln.split(':')) >= 3 and ln.split(':')[2] == '0')\n"
        "    out.append({'category': 'privileged_user', 'path': '/etc/passwd', 'sha256': hashlib.sha256('\\n'.join(uid0).encode()).hexdigest(), 'summary': 'uid0=' + ','.join(uid0)})\n"
        "print(json.dumps(out))\n"
    )
    proc = subprocess.run(
        ["docker", "exec", container, "python3", "-c", script],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Persistence scan failed on {container}: {proc.stderr or proc.stdout}")
    raw = json.loads(proc.stdout.strip())
    return [PersistenceAnchor.model_validate(item) for item in raw]


def remove_sandbox_mock_implant(
    container: str = "sme-victim-pc",
    dry_run: bool = True,
) -> Dict[str, Any]:
    """Safely remove ONLY sandbox-marked mock persistence implants inside sme-victim-pc."""
    script = (
        "import json\n"
        "from pathlib import Path\n"
        f"targets = {list(SANDBOX_MOCK_IMPLANT_PATHS)!r}\n"
        f"marker = {MOCK_IMPLANT_MARKER!r}\n"
        f"dry_run = {dry_run!r}\n"
        "removed = []\n"
        "skipped = []\n"
        "for t in targets:\n"
        "    p = Path(t)\n"
        "    if not p.exists():\n"
        "        continue\n"
        "    txt = p.read_text(encoding='utf-8', errors='ignore')\n"
        "    if marker not in txt:\n"
        "        skipped.append({'path': t, 'reason': 'missing_sandbox_marker'})\n"
        "        continue\n"
        "    if not dry_run:\n"
        "        p.unlink()\n"
        "    removed.append(t)\n"
        "for rc in ['/root/.bashrc', '/root/.profile']:\n"
        "    rp = Path(rc)\n"
        "    if rp.is_file():\n"
        "        lines = rp.read_text(encoding='utf-8', errors='ignore').splitlines()\n"
        "        kept = [ln for ln in lines if marker not in ln]\n"
        "        if len(kept) != len(lines):\n"
        "            if not dry_run:\n"
        "                rp.write_text('\\n'.join(kept) + ('\\n' if kept else ''), encoding='utf-8')\n"
        "            removed.append(rc)\n"
        "print(json.dumps({'removed': removed, 'skipped': skipped, 'dry_run': dry_run}))\n"
    )
    proc = subprocess.run(
        ["docker", "exec", container, "python3", "-c", script],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Remove mock implant failed: {proc.stderr or proc.stdout}")
    return json.loads(proc.stdout.strip())
