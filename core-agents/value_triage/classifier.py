"""Module 1: 5-criteria business-value classifier and knapsack backup allocator.

Evaluates SME folders from metadata ONLY (zero file-body bytes):
1. Business criticality (aligned with 1-line industry & core asset onboarding input)
2. Irreplaceability (installers/tmp = ~0, proprietary CAD drawings / ERP DB = ~100)
3. Lifecycle & finality signals (최종, 확정, 계약, 원본, 납품 + cold file permanence)
4. Value density (business importance per MB of storage)
5. Reference & sharing centrality (multi-PC / ERP shared access)
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field

from llm_factory import GenerationSource, LLMFactory
from shared.schemas import (
    FolderMetadataSummary,
    FolderTier,
    MonitoringSensitivity,
    TierLevel,
)

DISPOSABLE_EXTENSIONS = {".tmp", ".temp", ".cache", ".log", ".zip", ".exe", ".msi", ".dmg"}
CRITICAL_EXTENSIONS = {".dwg", ".dxf", ".step", ".stp", ".bak", ".sql", ".xlsx", ".xls", ".db"}
MEDIA_EXTENSIONS = {".mp4", ".mov", ".avi", ".mkv", ".wav", ".raw"}

FINALITY_KEYWORDS = ("최종", "확정", "계약", "원본", "납품", "장부", "원장", "백업", "final", "approved")
DISPOSABLE_KEYWORDS = ("임시", "다운로드", "temp", "tmp", "cache", "installer", "setup", "trash")
CRITICAL_DOMAIN_KEYWORDS = ("도면", "납품", "회계", "erp", "세무", "급여", "거래처", "단가", "계약", "설계")

_NOISE_TOKENS = frozenset(
    {
        "업종",
        "기업",
        "회사",
        "사무소",
        "스튜디오",
        "센터",
        "공장",
        "기반",
        "중심",
        "관련",
        "파일",
        "자료",
        "폴더",
        "자동",
        "분석",
        "업무",
        "일반",
        "중소기업",
    }
)


class BusinessProfile(BaseModel):
    """Optional 1-line onboarding profile (empty triggers zero-click auto inference)."""

    model_config = ConfigDict(extra="forbid")

    industry: str = Field(default="")
    core_assets: str = Field(default="")
    custom_extensions: List[str] = Field(default_factory=list)
    custom_keywords: List[str] = Field(default_factory=list)


class TierBatchResult(BaseModel):
    """Structured batch output returned from a single LLM/mock/fallback triage call."""

    model_config = ConfigDict(extra="forbid")

    tiers: List[FolderTier]
    summary_ko: str


def _extract_dynamic_profile_signals(profile: BusinessProfile) -> Tuple[set[str], set[str]]:
    """Extract normalized extensions and domain keywords from arbitrary free-text profile input."""
    combined = f"{profile.industry} {profile.core_assets}".lower()

    extensions: set[str] = set()
    for match in re.findall(r"\.[a-z0-9]{1,8}", combined):
        extensions.add(match.lower())
    for ext in profile.custom_extensions:
        norm = ext.strip().lower()
        if not norm:
            continue
        if not norm.startswith("."):
            norm = f".{norm}"
        extensions.add(norm)

    keywords: set[str] = set()
    for raw_tok in re.findall(r"[0-9a-zA-Z가-힣_]{2,}", combined):
        tok = raw_tok.lower().strip("_")
        if len(tok) < 2 or tok in _NOISE_TOKENS or tok.isdigit():
            continue
        if f".{tok}" in extensions:
            continue
        keywords.add(tok)
    for kw in profile.custom_keywords:
        tok = kw.strip().lower()
        if len(tok) >= 2 and tok not in _NOISE_TOKENS:
            keywords.add(tok)

    return extensions, keywords


def _score_folder_heuristic(
    summary: FolderMetadataSummary,
    profile: BusinessProfile,
) -> FolderTier:
    """Deterministic 5-criteria domain-agnostic metadata scoring for Mock & static fallback."""
    folder_lower = summary.folder_path.lower()
    filenames_blob = " ".join(summary.sample_filenames).lower()
    combined_text = f"{folder_lower} {filenames_blob}"
    profile_blob = f"{profile.industry} {profile.core_assets}".lower()
    exts = {e.lower() for e in summary.extension_counts.keys()}

    custom_exts, custom_kws = _extract_dynamic_profile_signals(profile)
    all_critical_exts = CRITICAL_EXTENSIONS | custom_exts
    all_critical_kws = set(CRITICAL_DOMAIN_KEYWORDS) | custom_kws

    is_disposable = (
        any(k in folder_lower for k in DISPOSABLE_KEYWORDS)
        or (bool(exts) and exts.issubset(DISPOSABLE_EXTENSIONS))
    )
    is_media = bool(exts) and bool(exts.intersection(MEDIA_EXTENSIONS)) and not bool(
        exts.intersection(custom_exts)
    )
    has_custom_ext = bool(exts.intersection(custom_exts))
    has_custom_kw = any(kw in combined_text for kw in custom_kws)
    has_critical_ext = bool(exts.intersection(all_critical_exts))
    has_critical_kw = any(k in combined_text for k in all_critical_kws)
    has_finality_archive = (
        not is_disposable
        and not is_media
        and summary.oldest_mtime_days >= 180
        and any(kw in combined_text for kw in FINALITY_KEYWORDS)
    )

    # 1. Business criticality (0-100)
    if is_disposable:
        business_criticality = 5
    elif has_custom_ext or has_custom_kw:
        business_criticality = 99
    elif has_critical_ext or has_critical_kw:
        business_criticality = 95
        if any(ext in profile_blob for ext in exts):
            business_criticality = 99
    elif has_finality_archive:
        business_criticality = 92
    elif is_media:
        business_criticality = 42
    else:
        business_criticality = 55

    # 2. Irreplaceability (0-100)
    if is_disposable:
        irreplaceability = 5
    elif has_custom_ext or (has_critical_ext and bool(exts.intersection({".dwg", ".bak", ".xlsx", ".sql"}))):
        irreplaceability = 98
    elif has_finality_archive or has_custom_kw:
        irreplaceability = 95
    elif is_media:
        irreplaceability = 58
    else:
        irreplaceability = 50

    # 3. Lifecycle & finality signals (0-100)
    finality_hits = sum(1 for kw in FINALITY_KEYWORDS if kw in combined_text)
    if is_disposable:
        lifecycle = 5
    else:
        lifecycle = min(100, 45 + finality_hits * 15)
        # Cold files (aged >= 180 days) with finality signals are survival archives.
        if summary.oldest_mtime_days >= 180 and not is_media:
            lifecycle = min(100, lifecycle + 20)

    # 4. Value density: importance relative to storage footprint (0-100)
    size_mb = max(summary.total_size_bytes / (1024 * 1024), 0.1)
    raw_value = (business_criticality * 0.55) + (irreplaceability * 0.45)
    density_penalty = math.log10(1.0 + size_mb) * 18.0
    if is_disposable:
        value_density = 5
    else:
        value_density = int(max(10, min(100, round(raw_value - density_penalty + 15.0))))

    # 5. Reference & sharing centrality (0-100)
    if is_disposable:
        centrality = 10
    elif summary.shared_reference_count >= 4:
        centrality = 88
    elif summary.shared_reference_count >= 2:
        centrality = 65
    else:
        centrality = 35

    composite = round(
        (business_criticality * 0.30)
        + (irreplaceability * 0.30)
        + (lifecycle * 0.15)
        + (value_density * 0.15)
        + (centrality * 0.10),
        1,
    )

    industry_label = profile.industry.strip() or "자동 분석 업무"
    if is_disposable or composite < 30.0:
        tier = TierLevel.TIER_4_EXCLUDE
        sensitivity = MonitoringSensitivity.LOW
        rationale = (
            f"{summary.folder_path}: 설치파일·임시파일 위주로 재생성이 가능해 백업 제외(Tier 4)로 분류했습니다."
        )
    elif composite >= 80.0:
        tier = TierLevel.TIER_1_CRITICAL
        sensitivity = MonitoringSensitivity.MAXIMUM
        cold_note = (
            f", {summary.oldest_mtime_days}일 이상 장기 보존 냉동 파일 포함"
            if summary.oldest_mtime_days >= 180
            else ""
        )
        rationale = (
            f"{summary.folder_path}: {industry_label} 핵심 자산(재생성 불가{cold_note})으로 "
            "생존 필수(Tier 1) 및 최고 감시 감도로 지정했습니다."
        )
    elif composite >= 60.0:
        tier = TierLevel.TIER_2_IMPORTANT
        sensitivity = MonitoringSensitivity.HIGH
        rationale = (
            f"{summary.folder_path}: 주요 업무 자료로 판단되어 우선 백업 대상(Tier 2)으로 지정했습니다."
        )
    else:
        tier = TierLevel.TIER_3_GENERAL
        sensitivity = MonitoringSensitivity.NORMAL
        rationale = (
            f"{summary.folder_path}: 용량({size_mb:.1f}MB) 대비 핵심 가치 밀도가 낮아 "
            "여유 디스크가 남을 때만 백업하는 일반 등급(Tier 3)으로 분류했습니다."
        )

    return FolderTier(
        folder_path=summary.folder_path,
        tier=tier,
        business_criticality_score=business_criticality,
        irreplaceability_score=irreplaceability,
        lifecycle_signal_score=lifecycle,
        value_density_score=value_density,
        reference_centrality_score=centrality,
        composite_score=composite,
        total_size_bytes=summary.total_size_bytes,
        file_count=summary.file_count,
        oldest_mtime_days=summary.oldest_mtime_days,
        backup_included=False,
        allocated_backup_bytes=0,
        monitoring_sensitivity=sensitivity,
        rationale_ko=rationale,
        user_confirmed=False,
    )


def allocate_backup_budget(
    tiers: List[FolderTier],
    max_disk_bytes: int,
) -> List[FolderTier]:
    """Allocate vault disk space using tier-first + value-density knapsack selection.

    Rules:
    - Tier 4 is always excluded.
    - Tier 1 folders are prioritized first so survival assets are protected even on tight disks.
    - Remaining space is allocated greedily by (composite_score / size_bytes) across Tier 2 & 3.
    """
    remaining = max(0, max_disk_bytes)
    updated: Dict[str, FolderTier] = {}

    eligible = [t for t in tiers if t.tier != TierLevel.TIER_4_EXCLUDE]
    excluded = [t for t in tiers if t.tier == TierLevel.TIER_4_EXCLUDE]

    for item in excluded:
        updated[item.folder_path] = item.model_copy(
            update={"backup_included": False, "allocated_backup_bytes": 0}
        )

    # Sort: Tier 1 first, then by value density (composite_score per MB) descending.
    def knapsack_key(item: FolderTier) -> Tuple[int, float, float]:
        tier_priority = 0 if item.tier == TierLevel.TIER_1_CRITICAL else int(item.tier)
        size_mb = max(item.total_size_bytes / (1024 * 1024), 0.01)
        density = item.composite_score / size_mb
        return (tier_priority, -density, -item.composite_score)

    for item in sorted(eligible, key=knapsack_key):
        if item.total_size_bytes <= remaining:
            remaining -= item.total_size_bytes
            updated[item.folder_path] = item.model_copy(
                update={
                    "backup_included": True,
                    "allocated_backup_bytes": item.total_size_bytes,
                }
            )
        else:
            updated[item.folder_path] = item.model_copy(
                update={"backup_included": False, "allocated_backup_bytes": 0}
            )

    return [updated[t.folder_path] for t in tiers]


def classify_folders(
    summaries: List[FolderMetadataSummary],
    profile: Optional[BusinessProfile] = None,
    max_disk_bytes: int = 20 * 1024 * 1024,
    llm_factory: Optional[LLMFactory] = None,
) -> Tuple[TierBatchResult, GenerationSource]:
    """Classify all folders in a SINGLE batch LLM call (metadata only) + knapsack allocation."""
    biz = profile or BusinessProfile()
    factory = llm_factory or LLMFactory()

    payload: Dict[str, Any] = {
        "business_profile": biz.model_dump(),
        "vault_budget_bytes": max_disk_bytes,
        "folders": [s.model_dump() for s in summaries],
    }

    system_prompt = (
        "You are an SME business-value triage engine. "
        "You receive ONLY folder metadata (zero file contents). "
        "Classify each folder into Tier 1 (survival critical) to Tier 4 (exclude) "
        "using the 5 criteria: business criticality, irreplaceability, lifecycle/finality "
        "signals (including cold archives), value density per MB, and sharing centrality. "
        "Write concise Korean rationale_ko for a non-expert factory owner."
    )

    def deterministic_eval(_payload: Dict[str, Any]) -> TierBatchResult:
        scored = [_score_folder_heuristic(s, biz) for s in summaries]
        allocated = allocate_backup_budget(scored, max_disk_bytes)
        t1_names = [t.folder_path for t in allocated if t.tier == TierLevel.TIER_1_CRITICAL]
        inc_names = [t.folder_path for t in allocated if t.backup_included]
        summary_ko = (
            f"총 {len(allocated)}개 폴더 메타데이터 분석 완료: "
            f"생존 필수(Tier 1) {len(t1_names)}개({', '.join(t1_names)}), "
            f"백업 예산 내 포함 {len(inc_names)}개({', '.join(inc_names)})."
        )
        return TierBatchResult(tiers=allocated, summary_ko=summary_ko)

    result, source = factory.generate_structured(
        task_name="value_triage_batch",
        system_prompt=system_prompt,
        user_payload=payload,
        schema_model=TierBatchResult,
        mock_fn=deterministic_eval,
        fallback_fn=deterministic_eval,
    )

    # Always run deterministic knapsack allocator on final output so disk limits are strictly obeyed.
    allocated_tiers = allocate_backup_budget(result.tiers, max_disk_bytes)
    final_result = TierBatchResult(tiers=allocated_tiers, summary_ko=result.summary_ko)
    return final_result, source


def confirm_and_save_policy(
    tiers: List[FolderTier],
    policy_path: str | Path,
    owner_confirmed: bool = True,
) -> List[FolderTier]:
    """Persist owner-confirmed Tier policy for backup-vault and Module 3 endpoint-daemon."""
    confirmed = [t.model_copy(update={"user_confirmed": owner_confirmed}) for t in tiers]
    target = Path(policy_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = [t.model_dump(mode="json") for t in confirmed]
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return confirmed


def load_tier_policy(policy_path: str | Path) -> List[FolderTier]:
    """Load persisted FolderTier policy JSON."""
    target = Path(policy_path)
    if not target.exists():
        return []
    raw = json.loads(target.read_text(encoding="utf-8"))
    return [FolderTier.model_validate(item) for item in raw]
