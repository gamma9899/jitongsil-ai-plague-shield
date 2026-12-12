"""Metadata-only directory tree scanner for Module 1 (value_triage).

Security invariant:
- Reads ZERO file-body bytes. Uses filesystem stat metadata only (name, extension,
  size, mtime, folder structure). Never opens or reads any target file.
"""

from __future__ import annotations

import os
import time
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional

from shared.schemas import FolderMetadataSummary

SECONDS_PER_DAY = 86400


def scan_folder_metadata(
    root_path: str | Path,
    shared_reference_map: Optional[Dict[str, int]] = None,
) -> List[FolderMetadataSummary]:
    """Scan immediate business folders under root_path using metadata only.

    Never opens any file content. Returns compact FolderMetadataSummary entries
    suitable for a single batch LLM call (a few KB total).
    """
    root = Path(root_path)
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Share root does not exist: {root}")

    ref_map = shared_reference_map or {}
    now = time.time()
    summaries: List[FolderMetadataSummary] = []

    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if not entry.is_dir() or entry.name.startswith("."):
            continue

        file_count = 0
        total_size_bytes = 0
        ext_counter: Counter[str] = Counter()
        sample_filenames: List[str] = []
        oldest_days = 0
        newest_days: Optional[int] = None

        for dirpath, _dirnames, filenames in os.walk(entry):
            for fname in sorted(filenames):
                if (
                    fname.startswith(".")
                    or fname == "00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt"
                ):
                    continue
                fpath = Path(dirpath) / fname
                try:
                    st = fpath.stat()
                except OSError:
                    continue

                file_count += 1
                total_size_bytes += int(st.st_size)
                ext = fpath.suffix.lower() or "<no_ext>"
                ext_counter[ext] += 1

                if len(sample_filenames) < 20:
                    sample_filenames.append(fname)

                age_days = max(0, int((now - st.st_mtime) // SECONDS_PER_DAY))
                if age_days > oldest_days:
                    oldest_days = age_days
                if newest_days is None or age_days < newest_days:
                    newest_days = age_days

        rel_path = f"/{entry.name}"
        ref_count = ref_map.get(entry.name, ref_map.get(rel_path, 1))
        if any(k in entry.name for k in ("회계", "ERP", "도면", "공용", "납품")):
            ref_count = max(ref_count, 4)

        summaries.append(
            FolderMetadataSummary(
                folder_path=rel_path,
                file_count=file_count,
                total_size_bytes=total_size_bytes,
                extension_counts=dict(ext_counter),
                sample_filenames=sample_filenames,
                oldest_mtime_days=oldest_days,
                newest_mtime_days=newest_days if newest_days is not None else 0,
                shared_reference_count=ref_count,
            )
        )

    return summaries
