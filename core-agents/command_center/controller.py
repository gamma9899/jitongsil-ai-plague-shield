"""Command Center Controller: Zero-click bootstrap pipeline across Modules 1, 2, and 4."""

from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, ConfigDict

from command_center.profiler import infer_company_profile
from llm_factory import LLMFactory
from red_blue_loop import run_red_blue_cycle
from shared.schemas import (
    AssetNode,
    CompanyAdaptiveProfile,
    FolderMetadataSummary,
    FolderTier,
    PentestFinding,
    TranslatedReport,
)
from value_triage.classifier import BusinessProfile, classify_folders


class CommandCenterResult(BaseModel):
    """Unified output of a zero-click Command Center adaptive bootstrap run."""

    model_config = ConfigDict(extra="forbid")

    profile: CompanyAdaptiveProfile
    tiers: List[FolderTier]
    assets: List[AssetNode]
    findings: List[PentestFinding]
    reports: List[TranslatedReport]
    bootstrap_log: List[str]


def run_adaptive_bootstrap(
    *,
    summaries: List[FolderMetadataSummary],
    assets: List[AssetNode],
    max_disk_bytes: int = 20 * 1024 * 1024,
    user_override: Optional[BusinessProfile] = None,
    llm_factory: Optional[LLMFactory] = None,
    run_red_blue: bool = True,
) -> CommandCenterResult:
    """Execute full zero-click adaptive profiling, value triage, and tailored Red/Blue check.

    Safe by default: Red/Blue runs strictly non-destructive templates (auto_remediate=False, dry_run=True).
    """
    factory = llm_factory or LLMFactory()
    bootstrap_log: List[str] = []

    # Step A: Adaptive company & threat-surface profiling (0 file-body bytes)
    profile, prof_src = infer_company_profile(
        summaries=summaries,
        assets=assets,
        user_override=user_override,
        llm_factory=factory,
    )
    bootstrap_log.append(
        f"[1단계] 지휘통제실 자동 프로파일링 완료 ({prof_src}): '{profile.inferred_industry}'"
    )

    # Step B: Domain-agnostic Module 1 value triage + knapsack budget allocation
    adaptive_biz = BusinessProfile(
        industry=profile.inferred_industry,
        core_assets=profile.inferred_core_assets,
        custom_extensions=profile.detected_critical_extensions,
        custom_keywords=profile.detected_domain_keywords,
    )
    triage_res, triage_src = classify_folders(
        summaries=summaries,
        profile=adaptive_biz,
        max_disk_bytes=max_disk_bytes,
        llm_factory=factory,
    )
    tiers = triage_res.tiers
    tier1_paths = [t.folder_path for t in tiers if t.tier.value == 1]
    bootstrap_log.append(
        f"[2단계] 핵심 자산 자동 분류 완료 ({triage_src}): Tier 1 {len(tier1_paths)}개 ({', '.join(tier1_paths)})"
    )

    # Step C: Tailored non-destructive Red/Blue strategy + Module 4 Korean translation
    findings: List[PentestFinding] = []
    reports: List[TranslatedReport] = []
    if run_red_blue:
        rb_state = run_red_blue_cycle(
            tiers=tiers,
            auto_remediate=False,
            dry_run=True,
            llm_factory=factory,
            pre_discovered_assets=assets,
            adaptive_profile=profile,
        )
        findings = rb_state.get("findings", [])
        reports = rb_state.get("translated_reports", [])
        bootstrap_log.append(
            f"[3단계] 맞춤형 비파괴 진단 및 3줄 통역 완료: 자산 {len(assets)}대, 진단 {len(findings)}건"
        )

    return CommandCenterResult(
        profile=profile,
        tiers=tiers,
        assets=assets,
        findings=findings,
        reports=reports,
        bootstrap_log=bootstrap_log,
    )
