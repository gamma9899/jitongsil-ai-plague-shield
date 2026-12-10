"""Initialize SME sandbox NAS dummy business folders and cold files.

Creates 4 representative SME folders under /share:
- /share/01_납품도면_최종/   : 20 fake .dwg files aged 1+ year (Cold File simulation)
- /share/02_회계_ERP백업/    : fake .bak and .xlsx files
- /share/03_홍보영상_원본/   : large dummy media files (lower value density)
- /share/04_임시다운로드/    : disposable .zip and .tmp files
"""

from __future__ import annotations

import os
import time
from pathlib import Path

SHARE_ROOT = Path(os.environ.get("NAS_SHARE_ROOT", "/share"))
FORCE_RESET = os.environ.get("FORCE_RESET_NAS", "false").lower() == "true"

SECONDS_PER_DAY = 86400


def set_age_days(path: Path, days_ago: int) -> None:
    """Backdate file atime and mtime by the given number of days."""
    target_ts = time.time() - (days_ago * SECONDS_PER_DAY)
    os.utime(path, (target_ts, target_ts))


def write_structured_file(path: Path, header: bytes, block: bytes, target_size: int) -> None:
    """Write deterministic low-entropy content so real entropy spikes stand out."""
    if path.exists() and not FORCE_RESET:
        return
    with path.open("wb") as handle:
        handle.write(header)
        written = len(header)
        while written < target_size:
            chunk = block[: min(len(block), target_size - written)]
            handle.write(chunk)
            written += len(chunk)


def init_sandbox_nas() -> None:
    """Populate the sandbox NAS share with realistic SME folders and metadata."""
    SHARE_ROOT.mkdir(parents=True, exist_ok=True)

    # Safety marker checked by mock_ransomware.py so it can NEVER run outside sandbox.
    marker_file = SHARE_ROOT / ".sme_sandbox_marker"
    marker_file.write_text(
        "SME_IMMUNE_SYSTEM_SANDBOX_ONLY=true\n"
        "This directory is a synthetic test share inside Docker sme-sandbox-net.\n",
        encoding="utf-8",
    )

    # 1. Tier 1 candidate: 01_납품도면_최종 (20 fake .dwg cold files aged 365~422 days)
    drawings_dir = SHARE_ROOT / "01_납품도면_최종"
    drawings_dir.mkdir(parents=True, exist_ok=True)
    for idx in range(1, 21):
        suffix = "최종" if idx % 2 == 1 else "확정"
        filename = f"금형납품도면_{idx:03d}_{suffix}.dwg"
        file_path = drawings_dir / filename
        header = (
            b"AC1032\x00\x00\x00\x00SME-CAD-DWG-DUMMY-HEADER\n"
            + f"PART_ID=MOLD-2025-{idx:03d};STATUS=FINAL_APPROVED;TOLERANCE=0.01mm\n".encode("utf-8")
        )
        block = (
            f"LAYER=MAIN_BODY;ENTITY=LINE;X1={idx * 10}.00;Y1=20.00;X2={idx * 15}.50;Y2=80.25;\n"
        ).encode("utf-8") * 16
        write_structured_file(file_path, header, block, target_size=65536)
        set_age_days(file_path, days_ago=365 + (idx * 3))

    # 2. Tier 1 candidate: 02_회계_ERP백업 (fake .bak and .xlsx files)
    erp_dir = SHARE_ROOT / "02_회계_ERP백업"
    erp_dir.mkdir(parents=True, exist_ok=True)
    erp_files = [
        ("ERP_회계DB_2025_확정.bak", 2 * 1024 * 1024, 90),
        ("ERP_생산재고DB_원본.bak", 1536 * 1024, 45),
        ("매출매입원장_2025_최종.xlsx", 256 * 1024, 120),
        ("거래처별_계약단가표_확정.xlsx", 192 * 1024, 210),
        ("급여및세무신고장부_최종.xlsx", 160 * 1024, 60),
    ]
    for name, size_bytes, age_days in erp_files:
        file_path = erp_dir / name
        header = f"SME-ERP-DUMMY-BACKUP:{name}\n".encode("utf-8")
        block = b"ROW|2025-12-31|ACCOUNT=4100|CLIENT=ACME_MFG|AMOUNT=12500000|TAX=1250000|OK\n" * 32
        write_structured_file(file_path, header, block, target_size=size_bytes)
        set_age_days(file_path, days_ago=age_days)

    # 3. Tier 3 candidate: 03_홍보영상_원본 (large dummy media files)
    media_dir = SHARE_ROOT / "03_홍보영상_원본"
    media_dir.mkdir(parents=True, exist_ok=True)
    media_files = [
        ("회사소개_홍보영상_4K_원본.mp4", 40 * 1024 * 1024, 150),
        ("전시회_제품시연_원본.mov", 30 * 1024 * 1024, 180),
    ]
    media_block = (b"FTYPMP42_DUMMY_VIDEO_FRAME_HEADER_0000111122223333" * 2048)
    for name, size_bytes, age_days in media_files:
        file_path = media_dir / name
        header = f"\x00\x00\x00\x18ftypmp42SME_PROMO:{name}\n".encode("utf-8")
        write_structured_file(file_path, header, media_block, target_size=size_bytes)
        set_age_days(file_path, days_ago=age_days)

    # 4. Tier 4 candidate: 04_임시다운로드 (disposable .zip, .tmp files)
    temp_dir = SHARE_ROOT / "04_임시다운로드"
    temp_dir.mkdir(parents=True, exist_ok=True)
    temp_files = [
        ("printer_driver_setup.zip", 1024 * 1024, 2),
        ("cad_viewer_installer_temp.zip", 2 * 1024 * 1024, 5),
        ("browser_download_001.tmp", 128 * 1024, 1),
        ("report_preview_cache.tmp", 64 * 1024, 0),
        ("old_update_package.tmp", 512 * 1024, 3),
    ]
    for name, size_bytes, age_days in temp_files:
        file_path = temp_dir / name
        header = f"PK\x03\x04SME_TEMP_DOWNLOAD:{name}\n".encode("utf-8")
        block = b"DISPOSABLE_TEMP_CACHE_BLOCK_0123456789ABCDEF\n" * 64
        write_structured_file(file_path, header, block, target_size=size_bytes)
        set_age_days(file_path, days_ago=age_days)

    print("[victim-nas] Sandbox NAS share initialized successfully:")
    for folder in sorted(SHARE_ROOT.iterdir()):
        if folder.is_dir():
            files = [p for p in folder.iterdir() if p.is_file()]
            total_mb = sum(p.stat().st_size for p in files) / (1024 * 1024)
            print(f"  - {folder.name}: {len(files)} files, {total_mb:.2f} MB")


if __name__ == "__main__":
    init_sandbox_nas()
