"""NAS-less Local Safe-Zone Vault & Environment Storage Advisor.

Provides:
1. Local Safe-Zone Vault provisioning (`0700` isolated vault dir + `0444`/`0555` sealed
   read-only snapshots + SHA-256 manifest verification) for offices without a separate NAS.
2. Storage environment diagnosis checking dedicated Pull Vault isolation, physical disk
   separation, free space headroom, and generating targeted hardware purchase guidance.
3. Budget-tiered hardware & post-purchase setup recommendations (0 KRW / <100k KRW / ~300k KRW).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional

from shared.schemas import (
    HardwareRecommendation,
    LocalSafeZoneStatus,
    StorageDiagnosis,
)

SKIP_FILENAMES = frozenset({"00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt"})
SKIP_SUFFIXES = (".sim_locked", ".locked", ".enc", ".crypt")

DEFAULT_HARDWARE_RECOMMENDATIONS: List[HardwareRecommendation] = [
    HardwareRecommendation(
        tier_id="zero-cost-safe-zone",
        budget_label_ko="0원 (지금 바로 적용)",
        title_ko="기존 PC/서버 여유 공간 기반 로컬 불변 보안구역 (Safe-Zone)",
        hardware_spec_ko="추가 장비 구매 없음 — 현재 PC/서버 남는 SSD/HDD 파티션(권장 여유 공간 3배 이상)",
        security_level_ko="중상 (OS 권한 격리 0700 + 읽기 전용 봉인 0444/0555 + SHA-256 위변조 검증)",
        setup_steps_ko=[
            "대시보드 [상태 점검 · 항목별 제어] 페이지에서 '여유 공간에 로컬 불변 보안구역 생성' 버튼 클릭",
            "시스템이 Tier 1 핵심 폴더를 복사한 뒤 파일 쓰기 권한을 즉시 제거(0444/0555)하고 SHA-256 지문 봉인",
            "주기적으로 '무결성 검증' 버튼을 누르거나 24시간 자율 순찰로 변조 여부 자동 확인",
            "주의: 동일 물리 디스크 고장(화재/파손) 대비를 위해 월 1회 USB 외장하드 추가 복사를 권장합니다",
        ],
    ),
    HardwareRecommendation(
        tier_id="budget-offline-airgap",
        budget_label_ko="10만 원 이하 (최소 비용 물리 분리)",
        title_ko="USB 외장하드 2대 주간 교대 오프라인 보관 (Air-Gap) 또는 불변 클라우드 Object Lock",
        hardware_spec_ko="2TB USB 3.0 외장하드 2대(또는 Cloudflare R2 / Backblaze B2 불변 버킷 월 수천 원)",
        security_level_ko="상 (케이블을 뽑아두거나 Object Lock 적용 시 PC가 100% 해킹돼도 백업 수정 불가)",
        setup_steps_ko=[
            "1호 외장하드에 로컬 보안구역 스냅샷 폴더를 복사한 뒤 PC에서 안전 제거 후 서랍 보관",
            "다음 주에는 2호 외장하드를 연결해 백업하고 교대(랜섬웨어 감염 시에도 1대는 항상 생존)",
            "원격 자동화가 필요하면 Restic 저장소를 Object Lock(삭제 잠금)이 켜진 클라우드 버킷으로 연결",
        ],
    ),
    HardwareRecommendation(
        tier_id="dedicated-n100-bunker",
        budget_label_ko="25~35만 원대 (권장 — 24시간 무관리 전용 벙커)",
        title_ko="저전력 Intel N100 미니PC(또는 2-Bay NAS) 전용 Pull 백업 벙커 구축",
        hardware_spec_ko="Intel N100 미니PC (16GB RAM / 1TB NVMe SSD) + Ubuntu Server LTS 또는 보급형 NAS",
        security_level_ko="최상 (인바운드 방화벽 100% 차단 INPUT=DROP + 읽기 전용 vault_ro Pull 백업)",
        setup_steps_ko=[
            "1) 구매한 N100 미니PC 또는 NAS를 사내 공유기 LAN 포트에 직접 연결합니다 (모니터 불필요)",
            "2) 공유기 관리자 화면에서 해당 장비에 고정 내부 IP(예: 192.168.0.40)를 할당합니다",
            "3) 기존 업무 폴더에는 vault_ro 읽기 전용 계정을 만들고, 전용 벙커는 backup-vault 컨테이너로 실행합니다",
            "4) 벙커 방화벽을 INPUT=DROP으로 잠그면 직원 PC·NAS가 모두 뚫려도 벙커 내부 Restic 스냅샷은 절대 안 지워집니다",
            "5) .env 파일의 BACKUP_VAULT_IP만 새 장비 IP로 바꾸고 대시보드에서 [상태 다시 점검]을 누르면 즉시 연동 완료!",
        ],
    ),
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _unlock_tree_best_effort(path: Path) -> None:
    """Restore owner write bits carefully when cleaning up temp/test directories."""
    if not path.exists():
        return
    for root, dirs, files in os.walk(path):
        root_p = Path(root)
        try:
            root_p.chmod(0o755)
        except OSError:
            pass
        for d in dirs:
            try:
                (root_p / d).chmod(0o755)
            except OSError:
                pass
        for f in files:
            try:
                (root_p / f).chmod(0o644)
            except OSError:
                pass


def provision_local_safe_zone(
    source_roots: List[Path],
    safe_zone_root: Path,
    dry_run: bool = False,
) -> LocalSafeZoneStatus:
    """Create a permission-isolated (0700), read-only sealed (0444/0555) SHA-256 snapshot."""
    safe_root = safe_zone_root.resolve()
    snapshots_dir = safe_root / "snapshots"
    snap_id = datetime.now(timezone.utc).strftime("sz-%Y%m%d-%H%M%S-%f")
    snap_dir = snapshots_dir / snap_id

    free_bytes = int(
        shutil.disk_usage(safe_root if safe_root.exists() else safe_root.parent).free
    )

    if dry_run:
        return LocalSafeZoneStatus(
            active=False,
            root_path=str(safe_root),
            snapshot_count=0,
            latest_snapshot_id=None,
            sealed_read_only=False,
            integrity_verified=False,
            manifest_sha256=None,
            protected_file_count=0,
            protected_bytes=0,
            free_space_bytes=free_bytes,
            detail_ko=f"[DRY-RUN] {safe_root}에 로컬 보안구역 생성을 시뮬레이션했습니다.",
        )

    safe_root.mkdir(parents=True, exist_ok=True)
    safe_root.chmod(0o700)
    snapshots_dir.mkdir(parents=True, exist_ok=True)
    snapshots_dir.chmod(0o700)
    snap_dir.mkdir(parents=True, exist_ok=True)

    file_records: List[Dict[str, Any]] = []
    protected_bytes = 0
    copied_files: List[Path] = []
    created_dirs: List[Path] = []

    for src_root in source_roots:
        resolved_src = src_root.resolve()
        if not resolved_src.exists() or not resolved_src.is_dir():
            continue
        folder_dest_base = snap_dir / resolved_src.name
        folder_dest_base.mkdir(parents=True, exist_ok=True)
        created_dirs.append(folder_dest_base)

        for dp, _, filenames in os.walk(resolved_src):
            dp_path = Path(dp)
            for fname in sorted(filenames):
                if (
                    fname.startswith(".")
                    or fname in SKIP_FILENAMES
                    or fname.endswith(SKIP_SUFFIXES)
                ):
                    continue
                src_file = dp_path / fname
                rel = src_file.relative_to(resolved_src)
                dest_file = folder_dest_base / rel
                dest_file.parent.mkdir(parents=True, exist_ok=True)
                if dest_file.parent not in created_dirs:
                    created_dirs.append(dest_file.parent)
                shutil.copy2(src_file, dest_file)
                digest = _sha256_file(dest_file)
                size = int(dest_file.stat().st_size)
                protected_bytes += size
                copied_files.append(dest_file)
                file_records.append(
                    {
                        "rel_path": f"{resolved_src.name}/{rel.as_posix()}",
                        "size_bytes": size,
                        "sha256": digest,
                    }
                )

    file_records.sort(key=lambda r: r["rel_path"])
    canonical_files = json.dumps(file_records, sort_keys=True, ensure_ascii=False)
    manifest_digest = hashlib.sha256(canonical_files.encode("utf-8")).hexdigest()

    manifest_obj = {
        "snapshot_id": snap_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "file_count": len(file_records),
        "protected_bytes": protected_bytes,
        "manifest_sha256": manifest_digest,
        "files": file_records,
    }
    manifest_path = snap_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest_obj, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    copied_files.append(manifest_path)

    # Seal files 0444 and snapshot directories 0555 so normal processes cannot modify/delete
    for fpath in copied_files:
        fpath.chmod(0o444)
    for dpath in sorted(created_dirs, key=lambda p: len(p.parts), reverse=True):
        dpath.chmod(0o555)
    snap_dir.chmod(0o555)

    snap_count = len([p for p in snapshots_dir.iterdir() if p.is_dir()])
    free_after = int(shutil.disk_usage(safe_root).free)

    return LocalSafeZoneStatus(
        active=True,
        root_path=str(safe_root),
        snapshot_count=snap_count,
        latest_snapshot_id=snap_id,
        sealed_read_only=True,
        integrity_verified=True,
        manifest_sha256=manifest_digest,
        protected_file_count=len(file_records),
        protected_bytes=protected_bytes,
        free_space_bytes=free_after,
        detail_ko=(
            f"로컬 불변 보안구역 스냅샷({snap_id}) 생성 및 읽기 전용(0444/0555) 봉인 완료 — "
            f"핵심 파일 {len(file_records)}개 보호 중"
        ),
    )


def verify_local_safe_zone_integrity(safe_zone_root: Path) -> Dict[str, Any]:
    """Re-compute SHA-256 of every sealed file in the latest snapshot against manifest.json."""
    safe_root = safe_zone_root.resolve()
    snapshots_dir = safe_root / "snapshots"
    if not snapshots_dir.exists():
        return {
            "verified": False,
            "snapshot_id": None,
            "checked_files": 0,
            "mismatches": [],
            "message_ko": "아직 생성된 로컬 보안구역 스냅샷이 없습니다.",
        }

    snap_dirs = sorted(p for p in snapshots_dir.iterdir() if p.is_dir())
    if not snap_dirs:
        return {
            "verified": False,
            "snapshot_id": None,
            "checked_files": 0,
            "mismatches": [],
            "message_ko": "아직 생성된 로컬 보안구역 스냅샷이 없습니다.",
        }

    latest_dir = snap_dirs[-1]
    manifest_path = latest_dir / "manifest.json"
    if not manifest_path.is_file():
        return {
            "verified": False,
            "snapshot_id": latest_dir.name,
            "checked_files": 0,
            "mismatches": ["manifest.json 누락"],
            "message_ko": f"스냅샷({latest_dir.name})에서 manifest.json을 찾을 수 없습니다.",
        }

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    records: List[Dict[str, Any]] = manifest.get("files", [])
    canonical = json.dumps(
        sorted(records, key=lambda r: r["rel_path"]),
        sort_keys=True,
        ensure_ascii=False,
    )
    expected_manifest_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    mismatches: List[str] = []
    if manifest.get("manifest_sha256") != expected_manifest_digest:
        mismatches.append("manifest.json 전체 체크섬 불일치")

    checked = 0
    for rec in records:
        rel_path = rec["rel_path"]
        target = latest_dir / rel_path
        if not target.is_file():
            mismatches.append(f"파일 유실: {rel_path}")
            continue
        actual_sha = _sha256_file(target)
        checked += 1
        if actual_sha != rec["sha256"]:
            mismatches.append(f"변조 탐지: {rel_path}")

    verified = len(mismatches) == 0
    return {
        "verified": verified,
        "snapshot_id": latest_dir.name,
        "manifest_sha256": manifest.get("manifest_sha256"),
        "checked_files": checked,
        "protected_bytes": int(manifest.get("protected_bytes", 0)),
        "mismatches": mismatches,
        "message_ko": (
            f"무결성 검증 통과: 스냅샷({latest_dir.name}) 파일 {checked}개 모두 SHA-256 100% 일치"
            if verified
            else f"경고! 로컬 보안구역 변조 의심 ({', '.join(mismatches[:3])})"
        ),
    }


def inspect_local_safe_zone(safe_zone_root: Path) -> LocalSafeZoneStatus:
    """Inspect current state of the NAS-less Local Safe-Zone Vault without modifying it."""
    safe_root = safe_zone_root.resolve()
    probe_for_disk = safe_root
    while not probe_for_disk.exists() and probe_for_disk != probe_for_disk.parent:
        probe_for_disk = probe_for_disk.parent
    free_bytes = int(shutil.disk_usage(probe_for_disk).free)

    snapshots_dir = safe_root / "snapshots"
    if not snapshots_dir.exists():
        return LocalSafeZoneStatus(
            active=False,
            root_path=str(safe_root),
            snapshot_count=0,
            latest_snapshot_id=None,
            sealed_read_only=False,
            integrity_verified=False,
            manifest_sha256=None,
            protected_file_count=0,
            protected_bytes=0,
            free_space_bytes=free_bytes,
            detail_ko="로컬 불변 보안구역이 아직 구성되지 않았습니다.",
        )

    snap_dirs = sorted(p for p in snapshots_dir.iterdir() if p.is_dir())
    if not snap_dirs:
        return LocalSafeZoneStatus(
            active=False,
            root_path=str(safe_root),
            snapshot_count=0,
            latest_snapshot_id=None,
            sealed_read_only=False,
            integrity_verified=False,
            manifest_sha256=None,
            protected_file_count=0,
            protected_bytes=0,
            free_space_bytes=free_bytes,
            detail_ko="보안구역 디렉토리는 있으나 스냅샷이 0건입니다.",
        )

    latest_dir = snap_dirs[-1]
    dir_mode = latest_dir.stat().st_mode
    sealed = (dir_mode & 0o222) == 0
    verify_res = verify_local_safe_zone_integrity(safe_root)

    return LocalSafeZoneStatus(
        active=True,
        root_path=str(safe_root),
        snapshot_count=len(snap_dirs),
        latest_snapshot_id=latest_dir.name,
        sealed_read_only=sealed,
        integrity_verified=bool(verify_res["verified"]),
        manifest_sha256=verify_res.get("manifest_sha256"),
        protected_file_count=int(verify_res.get("checked_files", 0)),
        protected_bytes=int(verify_res.get("protected_bytes", 0)),
        free_space_bytes=free_bytes,
        detail_ko=verify_res["message_ko"],
    )


def diagnose_storage_environment(
    *,
    has_dedicated_pull_vault: bool,
    vault_inbound_drop: bool,
    source_path: Optional[Path],
    safe_zone_root: Path,
    tier1_bytes: int,
    workstation_count: int = 1,
    simulate_no_nas: bool = False,
    min_headroom_bytes: int = 512 * 1024 * 1024,
) -> StorageDiagnosis:
    """Diagnose backup storage topology and advise on Local Safe-Zone vs hardware purchase."""
    safe_zone = inspect_local_safe_zone(safe_zone_root)
    free_bytes = safe_zone.free_space_bytes
    required_headroom = max(int(min_headroom_bytes), int(tier1_bytes) * 3)

    if simulate_no_nas:
        effective_vault = False
        effective_drop = False
        same_disk = True
    else:
        effective_vault = has_dedicated_pull_vault
        effective_drop = vault_inbound_drop
        same_disk = False
        if source_path is not None and source_path.exists():
            sz_probe = safe_zone_root
            while not sz_probe.exists() and sz_probe != sz_probe.parent:
                sz_probe = sz_probe.parent
            try:
                same_disk = os.stat(source_path).st_dev == os.stat(sz_probe).st_dev
            except OSError:
                same_disk = False

    reasons: List[str] = []
    if effective_vault and effective_drop:
        return StorageDiagnosis(
            mode="pull_bunker_optimal",
            security_score=96,
            has_dedicated_pull_vault=True,
            vault_inbound_drop=True,
            same_physical_disk=False,
            free_space_bytes=free_bytes,
            required_headroom_bytes=required_headroom,
            purchase_alert_required=False,
            headline_ko="전용 불변 Pull 백업 벙커(INPUT=DROP)가 물리·네트워크 분리 상태로 정상 보호 중입니다.",
            reasons_ko=[
                "전용 백업 금고 컨테이너/장비의 인바운드 방화벽이 100% 차단(DROP)되어 있습니다.",
                "읽기 전용 계정(vault_ro)으로만 데이터를 당겨와 Restic 스냅샷을 안전하게 보관합니다.",
            ],
            safe_zone=safe_zone,
            recommendations=DEFAULT_HARDWARE_RECOMMENDATIONS,
        )

    if free_bytes < required_headroom:
        reasons.append(
            f"디스크 여유 공간 부족: 현재 {free_bytes // (1024 * 1024)} MB < "
            f"권장 최소 여유 공간 {required_headroom // (1024 * 1024)} MB"
        )
    if same_disk:
        reasons.append(
            "원본 폴더와 백업 위치가 같은 물리 디스크를 사용 중입니다 (디스크 고장·화재 시 동시 손실 위험)."
        )
    if workstation_count >= 3:
        reasons.append(
            f"사내 PC가 {workstation_count}대 이상이므로 중앙 집중형 전용 Pull 벙커(N100 미니PC 등) 구성을 권장합니다."
        )
    if not safe_zone.active:
        reasons.append(
            "물리 분리 NAS가 없고 아직 로컬 불변 보안구역(Safe-Zone)도 생성되지 않았습니다."
        )
    elif not safe_zone.integrity_verified:
        reasons.append("로컬 보안구역 무결성 검증이 필요하거나 불일치가 감지되었습니다.")

    if safe_zone.active and safe_zone.integrity_verified and free_bytes >= required_headroom:
        score = 78 if (same_disk or workstation_count >= 3) else 86
        purchase_needed = bool(same_disk or workstation_count >= 3)
        headline = (
            "로컬 불변 보안구역(0700 + 읽기 전용 봉인 + SHA-256)이 핵심 파일을 즉시 보호 중입니다!"
        )
        if purchase_needed:
            headline += " (단, 장기 안전을 위해 물리 분리 저장소 추가를 권장합니다)"
        return StorageDiagnosis(
            mode="local_safe_zone_active",
            security_score=score,
            has_dedicated_pull_vault=False,
            vault_inbound_drop=False,
            same_physical_disk=same_disk,
            free_space_bytes=free_bytes,
            required_headroom_bytes=required_headroom,
            purchase_alert_required=purchase_needed,
            headline_ko=headline,
            reasons_ko=reasons
            or ["로컬 보안구역이 정상 가동 중입니다. 월 1회 USB 외장하드 오프라인 복사를 권장합니다."],
            safe_zone=safe_zone,
            recommendations=DEFAULT_HARDWARE_RECOMMENDATIONS,
        )

    return StorageDiagnosis(
        mode="hardware_recommended",
        security_score=58 if free_bytes >= required_headroom else 45,
        has_dedicated_pull_vault=False,
        vault_inbound_drop=False,
        same_physical_disk=same_disk,
        free_space_bytes=free_bytes,
        required_headroom_bytes=required_headroom,
        purchase_alert_required=True,
        headline_ko=(
            "저장소 보안 진단 알림: NAS가 없거나 물리 분리가 안 되어 있습니다 — "
            "지금 바로 '로컬 보안구역'을 만들거나 아래 예산별 저장소 추가를 권장합니다."
        ),
        reasons_ko=reasons
        or ["전용 NAS/백업 벙커가 없는 환경으로 진단되었습니다."],
        safe_zone=safe_zone,
        recommendations=DEFAULT_HARDWARE_RECOMMENDATIONS,
    )


def export_sandbox_tier1_for_local_safe_zone(safe_zone_root: Path) -> LocalSafeZoneStatus:
    """Stage clean Tier 1 folders from sme-victim-nas and seal them in Local Safe-Zone."""
    with tempfile.TemporaryDirectory(prefix="sme_sz_stage_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        sources: List[Path] = []
        for folder in ("01_납품도면_최종", "02_회계_ERP백업"):
            proc = subprocess.run(
                [
                    "docker",
                    "cp",
                    f"sme-victim-nas:/share/{folder}",
                    str(tmp_path / folder),
                ],
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            if proc.returncode == 0 and (tmp_path / folder).is_dir():
                sources.append(tmp_path / folder)

        if not sources:
            fallback = tmp_path / "01_핵심업무_임시샘플"
            fallback.mkdir(parents=True, exist_ok=True)
            (fallback / "sample_blueprint.dwg").write_bytes(b"SME_SAFE_ZONE_BASELINE")
            sources.append(fallback)

        return provision_local_safe_zone(sources, safe_zone_root, dry_run=False)
