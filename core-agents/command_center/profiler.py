"""Command Center Adaptive Profiler: Zero-click company & attack-surface inference.

Reads ONLY folder metadata (zero file-body bytes) and auto-discovered LAN assets
to infer ANY company's industry, critical extensions, and tailored Red/Blue scenarios
without forcing users to pick from a rigid preset list.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from llm_factory import GenerationSource, LLMFactory
from shared.schemas import (
    AdaptiveScenario,
    AssetNode,
    AssetType,
    CheckMode,
    CompanyAdaptiveProfile,
    FolderMetadataSummary,
)
from value_triage.classifier import (
    DISPOSABLE_EXTENSIONS,
    DISPOSABLE_KEYWORDS,
    FINALITY_KEYWORDS,
    MEDIA_EXTENSIONS,
    BusinessProfile,
    _extract_dynamic_profile_signals,
)

_GENERIC_FOLDER_WORDS = frozenset(
    {
        "share",
        "shared",
        "data",
        "files",
        "backup",
        "final",
        "approved",
        "최종",
        "확정",
        "원본",
        "백업",
        "공용",
        "폴더",
        "문서",
        "자료",
    }
)


def build_adaptive_scenarios(
    assets: List[AssetNode],
    critical_folders: List[str],
    inferred_industry: str,
) -> List[AdaptiveScenario]:
    """Synthesize company-tailored Red/Blue diagnostic scenarios with OT protection."""
    scenarios: List[AdaptiveScenario] = []
    target_desc = ", ".join(critical_folders) if critical_folders else "/share"

    for asset in assets:
        if asset.is_ot_device or asset.passive_only or asset.asset_type == AssetType.OT_PLC:
            scenarios.append(
                AdaptiveScenario(
                    scenario_id=f"scn-ot-{asset.hostname}",
                    name_ko=f"공장 설비({asset.hostname}) 비파괴 패시브 보호",
                    target_ip=asset.ip_address,
                    target_hostname=asset.hostname,
                    check_mode=CheckMode.PASSIVE_CHECK,
                    template_id="tpl-ot-passive-guardrail",
                    target_tier1_paths=[],
                    rationale_ko=(
                        f"산업용 포트({asset.open_ports})가 감지되어 공격 패킷을 "
                        "코드 레벨에서 차단하고 정상 여부만 패시브 관찰합니다."
                    ),
                )
            )
        elif asset.asset_type == AssetType.NAS or 445 in asset.open_ports:
            scenarios.append(
                AdaptiveScenario(
                    scenario_id=f"scn-smb-tier1-{asset.hostname}",
                    name_ko=f"{inferred_industry} 핵심 폴더 침투 경로 진단",
                    target_ip=asset.ip_address,
                    target_hostname=asset.hostname,
                    check_mode=CheckMode.NON_DESTRUCTIVE_TEMPLATE,
                    template_id="tpl-smb-weak-creds",
                    target_tier1_paths=list(critical_folders),
                    rationale_ko=(
                        f"사내 공유 NAS({asset.ip_address})의 약한 비밀번호를 통해 "
                        f"핵심 자산({target_desc})에 접근 가능한지 비파괴 점검합니다."
                    ),
                )
            )
        elif asset.asset_type == AssetType.BACKUP_VAULT:
            scenarios.append(
                AdaptiveScenario(
                    scenario_id=f"scn-vault-stealth-{asset.hostname}",
                    name_ko="불변 Pull 백업 금고 외부 은폐 검증",
                    target_ip=asset.ip_address,
                    target_hostname=asset.hostname,
                    check_mode=CheckMode.PASSIVE_CHECK,
                    template_id="tpl-vault-inbound-stealth",
                    target_tier1_paths=[],
                    rationale_ko=(
                        "랜섬웨어에 감염된 PC가 사내망에서 백업 금고를 "
                        "탐색하거나 접근할 수 없는지 인바운드 차단 상태를 검증합니다."
                    ),
                )
            )

    return scenarios


def _extract_metadata_signals(
    summaries: List[FolderMetadataSummary],
) -> Tuple[List[str], List[str], List[str]]:
    """Extract non-disposable critical extensions, domain keywords, and candidate Tier 1 paths."""
    exts_found: List[str] = []
    seen_exts: set[str] = set()
    keywords_found: List[str] = []
    seen_kws: set[str] = set()
    candidate_folders: List[str] = []

    for summary in summaries:
        folder_lower = summary.folder_path.lower()
        folder_exts = {e.lower() for e in summary.extension_counts.keys()}

        is_disposable = (
            any(k in folder_lower for k in DISPOSABLE_KEYWORDS)
            or (bool(folder_exts) and folder_exts.issubset(DISPOSABLE_EXTENSIONS))
        )
        is_media_only = bool(folder_exts) and folder_exts.issubset(MEDIA_EXTENSIONS)
        if is_disposable or is_media_only:
            continue

        candidate_folders.append(summary.folder_path)

        for ext in sorted(folder_exts):
            if ext not in DISPOSABLE_EXTENSIONS and ext != "<no_ext>" and ext not in seen_exts:
                seen_exts.add(ext)
                exts_found.append(ext)

        text_blob = f"{summary.folder_path} {' '.join(summary.sample_filenames)}"
        for tok in re.findall(r"[0-9a-zA-Z가-힣]{2,}", text_blob):
            lowered = tok.lower()
            if (
                lowered.isdigit()
                or lowered in _GENERIC_FOLDER_WORDS
                or lowered in FINALITY_KEYWORDS
                or f".{lowered}" in seen_exts
            ):
                continue
            if lowered not in seen_kws:
                seen_kws.add(lowered)
                keywords_found.append(lowered)

    return exts_found, keywords_found[:20], candidate_folders


def _infer_industry_label(
    exts: set[str],
    keywords: set[str],
    candidate_folders: List[str],
    has_ot: bool,
) -> str:
    """Infer plain-Korean industry classification from observed metadata without rigid presets."""
    blob = " ".join(keywords)

    cad_exts = {".dwg", ".dxf", ".step", ".stp"}
    design_exts = {".clip", ".psd", ".ai", ".indd", ".fig", ".sai", ".kra"}
    dental_exts = {".stl", ".obj", ".dcm", ".ply"}
    erp_exts = {".bak", ".xlsx", ".xls", ".sql", ".db"}

    if exts.intersection(cad_exts) or any(t in blob for t in ("도면", "금형", "cad", "설계")):
        return "정밀금형·CAD 제조 공장 (OT 설비 혼재)" if has_ot else "설계·CAD 엔지니어링"

    if exts.intersection(design_exts) or any(
        t in blob for t in ("원고", "웹툰", "디자인", "시안", "작화", "일러스트")
    ):
        return "디지털 콘텐츠·디자인 스튜디오"

    if exts.intersection(dental_exts) or any(t in blob for t in ("기공", "구강", "스캔", "보철", "치과")):
        return "치과 기공·3D 모델링 센터"

    if any(t in blob for t in ("배합", "레시피", "성분", "임상", "화장품")):
        return "제조·배합 R&D 기업"

    if exts.intersection(erp_exts) or any(t in blob for t in ("회계", "erp", "세무", "원장", "정산", "급여")):
        return "회계·ERP 기반 제조/유통 중소기업" if has_ot else "회계·ERP 기반 일반 중소기업"

    top_parts = [f.strip("/") for f in candidate_folders[:2]]
    if top_parts:
        return f"자체 업무 자료 중심 기업 ({', '.join(top_parts)})"
    if has_ot:
        return "생산 설비(OT) 보유 중소 제조업"
    return "일반 중소기업"


def infer_company_profile(
    summaries: List[FolderMetadataSummary],
    assets: List[AssetNode],
    user_override: Optional[BusinessProfile] = None,
    llm_factory: Optional[LLMFactory] = None,
) -> Tuple[CompanyAdaptiveProfile, GenerationSource]:
    """Automatically profile any company from metadata + LAN topology (0 file-body bytes)."""
    factory = llm_factory or LLMFactory()
    auto_exts, auto_kws, candidate_folders = _extract_metadata_signals(summaries)
    ot_labels = [
        f"{a.hostname} ({a.ip_address})"
        for a in assets
        if a.is_ot_device or a.passive_only or a.asset_type == AssetType.OT_PLC
    ]
    has_ot = bool(ot_labels)

    auto_industry = _infer_industry_label(
        exts=set(auto_exts),
        keywords=set(auto_kws),
        candidate_folders=candidate_folders,
        has_ot=has_ot,
    )
    ext_desc = ", ".join(auto_exts[:6]) if auto_exts else "주요 문서/업무 파일"
    folder_desc = ", ".join(candidate_folders[:3]) if candidate_folders else "/share"
    auto_core_assets = f"{folder_desc} 내 핵심 자산 ({ext_desc})"

    has_user_override = bool(
        user_override
        and (user_override.industry.strip() or user_override.core_assets.strip())
    )

    if has_user_override and user_override is not None:
        dyn_exts, dyn_kws = _extract_dynamic_profile_signals(user_override)
        merged_exts = sorted(set(auto_exts) | dyn_exts)
        merged_kws = sorted(set(auto_kws) | dyn_kws)[:25]
        final_industry = user_override.industry.strip() or auto_industry
        final_core = user_override.core_assets.strip() or auto_core_assets
        profile_source = "user_overridden"
    else:
        merged_exts = auto_exts
        merged_kws = auto_kws
        final_industry = auto_industry
        final_core = auto_core_assets
        profile_source = "auto_profiled"

    scenarios = build_adaptive_scenarios(
        assets=assets,
        critical_folders=candidate_folders,
        inferred_industry=final_industry,
    )

    compressed_payload: Dict[str, Any] = {
        "user_override": user_override.model_dump() if has_user_override and user_override else None,
        "folders": [s.model_dump() for s in summaries],
        "assets": [
            {
                "ip": a.ip_address,
                "hostname": a.hostname,
                "asset_type": a.asset_type.value,
                "open_ports": a.open_ports,
                "is_ot_device": a.is_ot_device,
            }
            for a in assets
        ],
    }

    system_prompt = (
        "You are an autonomous SME Security Command Center profiler. "
        "Using ONLY folder metadata (zero file contents) and discovered network assets, "
        "infer the company's industry, core critical extensions/files, and tailored non-destructive "
        "Red/Blue diagnostic scenarios. Any OT/PLC device MUST strictly use PASSIVE_CHECK."
    )

    def deterministic_profile(_payload: Dict[str, Any]) -> CompanyAdaptiveProfile:
        ot_note = (
            f" 공장 설비 {len(ot_labels)}대({', '.join(ot_labels)})는 공격 금지 보호 대상으로 자동 잠금했습니다."
            if ot_labels
            else ""
        )
        action_verb = "사용자 입력을 반영해" if has_user_override else "사전 클릭 없이 파일 이름과 네트워크만 탐색해"
        summary_ko = (
            f"지휘통제실이 {action_verb} '{final_industry}' 환경으로 자동 파악했습니다. "
            f"핵심 확장자({ext_desc}) 중심으로 {len(scenarios)}개 맞춤형 진단 전략을 편성했습니다.{ot_note}"
        )
        return CompanyAdaptiveProfile(
            inferred_industry=final_industry,
            inferred_core_assets=final_core,
            detected_critical_extensions=merged_exts,
            detected_domain_keywords=merged_kws,
            ot_assets_detected=ot_labels,
            confidence=0.95 if has_user_override else 0.88,
            source=profile_source,
            summary_ko=summary_ko,
            tailored_scenarios=scenarios,
            generated_by="mock",
        )

    profile, gen_src = factory.generate_structured(
        task_name="command_center_adaptive_profile",
        system_prompt=system_prompt,
        user_payload=compressed_payload,
        schema_model=CompanyAdaptiveProfile,
        mock_fn=deterministic_profile,
        fallback_fn=deterministic_profile,
    )

    # Always enforce deterministic scenario safety & preserve user override source
    safe_scenarios = profile.tailored_scenarios or scenarios
    return (
        profile.model_copy(
            update={
                "source": profile_source,
                "tailored_scenarios": safe_scenarios,
                "generated_by": gen_src,
            }
        ),
        gen_src,
    )
