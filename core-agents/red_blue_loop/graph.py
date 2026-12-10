"""LangGraph StateGraph for Module 2 (Autonomous Red/Blue Loop) + Module 4 Translation.

Graph flow:
  discover_assets -> ot_guardrail_check -> red_non_destructive -> llm_summarize
    -> blue_remediate_and_verify -> translate_reports -> END
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, TypedDict

from langgraph.graph import END, StateGraph
from pydantic import BaseModel, ConfigDict

from llm_factory import GenerationSource, LLMFactory
from red_blue_loop.orchestrator import (
    apply_blue_remediation,
    discover_sandbox_assets,
    enforce_ot_guardrail,
    run_non_destructive_checks,
)
from shared.schemas import (
    AssetNode,
    CompanyAdaptiveProfile,
    FolderTier,
    PentestFinding,
    TranslatedReport,
)
from translator import translate_pentest_finding


class RedBlueSummary(BaseModel):
    """Single batch LLM synthesis of discovered attack paths and risk posture."""

    model_config = ConfigDict(extra="forbid")

    posture_grade: str
    executive_summary_ko: str
    highest_risk_path_ko: str


class RedBlueState(TypedDict, total=False):
    """State passed across LangGraph nodes."""

    tiers: List[FolderTier]
    auto_remediate: bool
    dry_run: bool
    pre_discovered_assets: Optional[List[AssetNode]]
    adaptive_profile: Optional[CompanyAdaptiveProfile]
    assets: List[AssetNode]
    active_targets: List[AssetNode]
    ot_protected_assets: List[AssetNode]
    findings: List[PentestFinding]
    summary: RedBlueSummary
    summary_source: GenerationSource
    translated_reports: List[TranslatedReport]


def build_red_blue_graph(llm_factory: Optional[LLMFactory] = None):
    """Compile the LangGraph Red/Blue orchestration state machine."""
    factory = llm_factory or LLMFactory()

    def node_discover(state: RedBlueState) -> RedBlueState:
        pre_assets = state.get("pre_discovered_assets")
        if pre_assets:
            return {"assets": pre_assets}
        assets = discover_sandbox_assets()
        return {"assets": assets}

    def node_ot_guardrail(state: RedBlueState) -> RedBlueState:
        active_targets, ot_protected = enforce_ot_guardrail(state.get("assets", []))
        return {
            "active_targets": active_targets,
            "ot_protected_assets": ot_protected,
        }

    def node_red_templates(state: RedBlueState) -> RedBlueState:
        findings = run_non_destructive_checks(
            assets=state.get("assets", []),
            tiers=state.get("tiers", []),
        )
        return {"findings": findings}

    def node_llm_synthesis(state: RedBlueState) -> RedBlueState:
        findings = state.get("findings", [])
        profile = state.get("adaptive_profile")
        industry_prefix = (
            f"[{profile.inferred_industry}] " if profile and profile.inferred_industry else ""
        )
        compressed: Dict[str, Any] = {
            "inferred_industry": profile.inferred_industry if profile else None,
            "tailored_scenarios": (
                [s.template_id for s in profile.tailored_scenarios] if profile else []
            ),
            "asset_count": len(state.get("assets", [])),
            "ot_protected_count": len(state.get("ot_protected_assets", [])),
            "findings": [
                {
                    "template_id": f.template_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "reaches_tier1": f.reaches_tier1,
                    "ot_guardrail_skipped": f.ot_guardrail_skipped,
                }
                for f in findings
            ],
        }

        def deterministic_summary(_payload: Dict[str, Any]) -> RedBlueSummary:
            tier1_exposed = [f for f in findings if f.reaches_tier1 and not f.verified_fixed]
            if tier1_exposed:
                top = tier1_exposed[0]
                return RedBlueSummary(
                    posture_grade="위험 (즉시 치료 권장)",
                    executive_summary_ko=(
                        f"{industry_prefix}사내망 자산 {len(state.get('assets', []))}대 맞춤형 점검 완료: "
                        f"공장 OT 설비 {len(state.get('ot_protected_assets', []))}대는 안전 보호했고, "
                        f"핵심 Tier 1 자산에 도달 가능한 취약점 {len(tier1_exposed)}건을 발견했습니다."
                    ),
                    highest_risk_path_ko=" -> ".join(top.attack_path),
                )
            return RedBlueSummary(
                posture_grade="안전 (양호)",
                executive_summary_ko=(
                    f"{industry_prefix}사내망 자산 {len(state.get('assets', []))}대 맞춤형 점검 완료: "
                    "핵심 Tier 1 노출 경로가 없으며 백업 금고와 OT 설비가 모두 안전하게 보호 중입니다."
                ),
                highest_risk_path_ko="외부/내부에서 Tier 1 핵심 폴더로 도달 가능한 미조치 경로 없음",
            )

        summary, source = factory.generate_structured(
            task_name="red_blue_daily_synthesis",
            system_prompt=(
                "Summarize the SME non-destructive security scan results in plain Korean "
                "focusing on whether Tier 1 survival assets are reachable and OT devices were protected."
            ),
            user_payload=compressed,
            schema_model=RedBlueSummary,
            mock_fn=deterministic_summary,
            fallback_fn=deterministic_summary,
        )
        return {"summary": summary, "summary_source": source}

    def node_blue_remediate(state: RedBlueState) -> RedBlueState:
        findings = state.get("findings", [])
        if not state.get("auto_remediate", False):
            return {"findings": findings}
        dry_run = state.get("dry_run", True)
        updated = [
            apply_blue_remediation(f, dry_run=dry_run) if f.remediation_script_id else f
            for f in findings
        ]
        return {"findings": updated}

    def node_translate(state: RedBlueState) -> RedBlueState:
        reports: List[TranslatedReport] = []
        for finding in state.get("findings", []):
            report, _src = translate_pentest_finding(finding, llm_factory=factory)
            reports.append(report)
        return {"translated_reports": reports}

    graph = StateGraph(RedBlueState)
    graph.add_node("discover_assets", node_discover)
    graph.add_node("ot_guardrail", node_ot_guardrail)
    graph.add_node("red_templates", node_red_templates)
    graph.add_node("llm_synthesis", node_llm_synthesis)
    graph.add_node("blue_remediate", node_blue_remediate)
    graph.add_node("translate_reports", node_translate)

    graph.set_entry_point("discover_assets")
    graph.add_edge("discover_assets", "ot_guardrail")
    graph.add_edge("ot_guardrail", "red_templates")
    graph.add_edge("red_templates", "llm_synthesis")
    graph.add_edge("llm_synthesis", "blue_remediate")
    graph.add_edge("blue_remediate", "translate_reports")
    graph.add_edge("translate_reports", END)
    return graph.compile()


def run_red_blue_cycle(
    tiers: Optional[List[FolderTier]] = None,
    auto_remediate: bool = False,
    dry_run: bool = True,
    llm_factory: Optional[LLMFactory] = None,
    pre_discovered_assets: Optional[List[AssetNode]] = None,
    adaptive_profile: Optional[CompanyAdaptiveProfile] = None,
) -> RedBlueState:
    """Execute one full LangGraph Red/Blue security assessment cycle."""
    app = build_red_blue_graph(llm_factory=llm_factory)
    initial_state: RedBlueState = {
        "tiers": tiers or [],
        "auto_remediate": auto_remediate,
        "dry_run": dry_run,
        "pre_discovered_assets": pre_discovered_assets,
        "adaptive_profile": adaptive_profile,
    }
    return app.invoke(initial_state)
