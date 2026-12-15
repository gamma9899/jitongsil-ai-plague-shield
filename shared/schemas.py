"""Common Pydantic v2 schemas shared across all SME Immune System modules.

Design invariants enforced at schema level:
1. Metadata-only AI input: FolderMetadataSummary carries zero file-body bytes.
2. Hardcoded OT safety guardrail: Any asset exposing industrial ports (e.g. Modbus 502)
   or classified as OT/PLC is automatically locked to passive_only=True.
3. Strict structured outputs: TranslatedReport restricts outputs to 3-line Korean
   summaries and pre-verified safe playbook actions to prevent LLM hallucination.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

# Hardcoded industrial/OT ports that must NEVER receive active exploit/stress packets.
OT_PROTECTED_PORTS: frozenset[int] = frozenset(
    {
        102,    # Siemens S7comm / ISO-TSAP
        502,    # Modbus TCP
        1911,   # Niagara Fox
        2222,   # EtherNet/IP implicit
        2404,   # IEC 60870-5-104
        4840,   # OPC UA
        20000,  # DNP3
        44818,  # EtherNet/IP explicit
        47808,  # BACnet
    }
)


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(timezone.utc)


def new_id(prefix: str) -> str:
    """Generate a compact prefixed unique identifier."""
    return f"{prefix}_{uuid4().hex[:12]}"


class SeverityLevel(str, Enum):
    """Unified severity scale across detection, pentesting, and reporting."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AssetType(str, Enum):
    """Automatically inferred device category on the SME LAN."""

    NAS = "nas"
    WORKSTATION = "workstation"
    OT_PLC = "ot_plc"
    BACKUP_VAULT = "backup_vault"
    ROUTER = "router"
    PRINTER_IOT = "printer_iot"
    UNKNOWN = "unknown"


class TierLevel(int, Enum):
    """Business value tier for backup allocation and monitoring sensitivity."""

    TIER_1_CRITICAL = 1   # Survival-critical (CAD drawings, accounting/ERP DB)
    TIER_2_IMPORTANT = 2  # Operational value (contracts, working docs)
    TIER_3_GENERAL = 3    # Nice-to-have / low value density (large media)
    TIER_4_EXCLUDE = 4    # Disposable / regenerable (downloads, installers, tmp)


class MonitoringSensitivity(str, Enum):
    """Endpoint daemon detection sensitivity tied to FolderTier."""

    MAXIMUM = "maximum"
    HIGH = "high"
    NORMAL = "normal"
    LOW = "low"


class AnomalySignalType(str, Enum):
    """Lightweight rule/statistical anomaly signals in Module 3."""

    COLD_FILE_TAMPER = "cold_file_tamper"
    PROCESS_FOLDER_MISMATCH = "process_folder_mismatch"
    VELOCITY_ENTROPY_SPIKE = "velocity_entropy_spike"
    UNKNOWN_SMB_OR_CANARY = "unknown_smb_or_canary"
    READ_HONEYTOKEN_TRIGGERED = "read_honeytoken_triggered"
    MASS_READ_EXFILTRATION = "mass_read_exfiltration"
    HONEY_CREDENTIAL_USED = "honey_credential_used"
    CANARY_WATERMARK_OPENED = "canary_watermark_opened"
    TARPIT_INTRUSION_TRAPPED = "tarpit_intrusion_trapped"
    INTENT_TRAJECTORY_EXCEEDED = "intent_trajectory_exceeded"
    TIER1_SCRIPT_READ = "tier1_script_read"
    PERSISTENCE_ANCHOR_DRIFT = "persistence_anchor_drift"
    EGRESS_BEACON_ANOMALY = "egress_beacon_anomaly"
    RECON_SCAN_DETECTED = "recon_scan_detected"
    HONEYPOT_LURE_TRIGGERED = "honeypot_lure_triggered"
    JITTERED_C2_SUSPECTED = "jittered_c2_suspected"
    OT_MODBUS_WRITE_BLOCKED = "ot_modbus_write_blocked"



class ResponseStage(str, Enum):
    """3-stage automated response executed BEFORE notifying the user."""

    STAGE_1_PAUSE = "stage_1_pause"
    STAGE_2_KILL = "stage_2_kill"
    STAGE_3_RECOVER = "stage_3_recover"


class CheckMode(str, Enum):
    """Allowed assessment execution modes for Module 2 (red_blue_loop)."""

    PASSIVE_CHECK = "passive_check"
    NON_DESTRUCTIVE_TEMPLATE = "non_destructive_template"


class PlaybookActionType(str, Enum):
    """Pre-verified safe playbook buttons exposed to non-expert owners."""

    RESUME_PROCESS = "resume_process"
    VERIFY_CHALLENGE_AND_RESUME = "verify_challenge_and_resume"
    TERMINATE_AND_RECOVER = "terminate_and_recover"
    AUTO_REMEDIATE_HOLE = "auto_remediate_hole"
    ROLLBACK_REMEDIATION = "rollback_remediation"
    REMOVE_PERSISTENCE_IMPLANT = "remove_persistence_implant"
    BLOCK_EGRESS_DESTINATION = "block_egress_destination"
    ACKNOWLEDGE_ONLY = "acknowledge_only"


class AssetNode(BaseModel):
    """Network asset discovered automatically by Module 2 (no manual asset map)."""

    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(default_factory=lambda: new_id("asset"))
    ip_address: str = Field(..., description="IPv4 address inside the LAN/sandbox")
    hostname: str = Field(default="unknown", description="Resolved or inferred hostname")
    mac_address: Optional[str] = Field(default=None)
    open_ports: List[int] = Field(default_factory=list)
    services: Dict[int, str] = Field(
        default_factory=dict,
        description="Mapping of port number to detected service banner/name",
    )
    os_fingerprint: str = Field(default="unknown")
    asset_type: AssetType = Field(default=AssetType.UNKNOWN)
    is_ot_device: bool = Field(
        default=False,
        description="True when industrial protocol or legacy factory equipment is detected",
    )
    passive_only: bool = Field(
        default=False,
        description="Hardcoded guardrail: disables all active scan/attack templates",
    )
    ot_guardrail_reason: Optional[str] = Field(default=None)
    discovered_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def enforce_ot_guardrail(self) -> AssetNode:
        """Hardcode OT protection: Modbus 502 or OT devices can NEVER be actively attacked."""
        ot_ports_hit = sorted(set(self.open_ports).intersection(OT_PROTECTED_PORTS))
        hostname_lower = self.hostname.lower()
        looks_like_ot = (
            self.asset_type == AssetType.OT_PLC
            or bool(ot_ports_hit)
            or any(token in hostname_lower for token in ("plc", "scada", "hmi", "modbus", "ot-"))
        )
        if looks_like_ot:
            self.is_ot_device = True
            self.passive_only = True
            if self.asset_type == AssetType.UNKNOWN:
                self.asset_type = AssetType.OT_PLC
            if not self.ot_guardrail_reason:
                port_desc = f"OT ports {ot_ports_hit}" if ot_ports_hit else "OT asset classification"
                self.ot_guardrail_reason = (
                    f"Hardcoded OT guardrail active ({port_desc}): active scan/attack blocked; "
                    "passive check only."
                )
        return self


class FolderMetadataSummary(BaseModel):
    """Metadata-only folder summary passed to Module 1 (zero file-body bytes)."""

    model_config = ConfigDict(extra="forbid")

    folder_path: str = Field(..., description="Relative or mount path of the folder")
    file_count: int = Field(..., ge=0)
    total_size_bytes: int = Field(..., ge=0)
    extension_counts: Dict[str, int] = Field(default_factory=dict)
    sample_filenames: List[str] = Field(
        default_factory=list,
        max_length=20,
        description="Up to 20 representative filenames (never file contents)",
    )
    oldest_mtime_days: int = Field(default=0, ge=0)
    newest_mtime_days: int = Field(default=0, ge=0)
    shared_reference_count: int = Field(
        default=1,
        ge=0,
        description="Number of hosts/services/shares referencing this folder",
    )


class FolderTier(BaseModel):
    """Module 1 output: 5-criteria business value tier and knapsack backup allocation."""

    model_config = ConfigDict(extra="forbid")

    folder_path: str
    tier: TierLevel
    business_criticality_score: int = Field(..., ge=0, le=100)
    irreplaceability_score: int = Field(..., ge=0, le=100)
    lifecycle_signal_score: int = Field(..., ge=0, le=100)
    value_density_score: int = Field(..., ge=0, le=100)
    reference_centrality_score: int = Field(..., ge=0, le=100)
    composite_score: float = Field(..., ge=0.0, le=100.0)
    total_size_bytes: int = Field(..., ge=0)
    file_count: int = Field(..., ge=0)
    oldest_mtime_days: int = Field(default=0, ge=0)
    backup_included: bool = Field(
        default=False,
        description="Selected by knapsack allocator within vault disk budget",
    )
    allocated_backup_bytes: int = Field(default=0, ge=0)
    monitoring_sensitivity: MonitoringSensitivity = Field(
        default=MonitoringSensitivity.NORMAL,
        description="Automatically escalated to MAXIMUM for Tier 1 folders",
    )
    rationale_ko: str = Field(
        ...,
        description="Concise Korean explanation for the owner's 1-minute confirmation",
    )
    user_confirmed: bool = Field(default=False)

    @model_validator(mode="after")
    def sync_tier_monitoring_sensitivity(self) -> FolderTier:
        """Guarantee Tier 1 folders always receive MAXIMUM endpoint monitoring sensitivity."""
        if self.tier == TierLevel.TIER_1_CRITICAL:
            self.monitoring_sensitivity = MonitoringSensitivity.MAXIMUM
        elif self.tier == TierLevel.TIER_2_IMPORTANT and (
            self.monitoring_sensitivity == MonitoringSensitivity.LOW
        ):
            self.monitoring_sensitivity = MonitoringSensitivity.HIGH
        return self


class AnomalyEvent(BaseModel):
    """Module 3 output: Real-time anomaly detection and automated Pause/Kill/Recover record."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: new_id("evt"))
    timestamp: datetime = Field(default_factory=utc_now)
    host: str = Field(..., description="Affected endpoint or NAS hostname")
    target_path: str = Field(..., description="Folder or file path under attack")
    folder_tier: TierLevel = Field(default=TierLevel.TIER_3_GENERAL)
    signals: List[AnomalySignalType] = Field(..., min_length=1)
    process_pid: Optional[int] = Field(default=None)
    process_name: str = Field(default="unknown")
    process_cmdline: str = Field(default="")
    source_ip: Optional[str] = Field(default=None)
    shannon_entropy: Optional[float] = Field(default=None, ge=0.0, le=8.0)
    modified_file_count: int = Field(default=0, ge=0)
    window_seconds: float = Field(default=0.0, ge=0.0)
    cold_file_age_days: Optional[int] = Field(default=None, ge=0)
    canary_triggered: bool = Field(default=False)
    risk_score: int = Field(..., ge=0, le=100)
    stage: ResponseStage
    action_taken: str = Field(
        ...,
        description="Concrete automated action already executed (e.g. SIGSTOP + SMB block)",
    )
    dry_run: bool = Field(default=True)
    recoverable_files: List[str] = Field(default_factory=list)
    smb_session_quarantined: bool = Field(default=False)
    challenge_required: bool = Field(default=False)


class PentestFinding(BaseModel):
    """Module 2 output: Non-destructive Red/Blue finding and automated remediation state."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(default_factory=lambda: new_id("find"))
    timestamp: datetime = Field(default_factory=utc_now)
    target_asset_ip: str
    target_hostname: str = Field(default="unknown")
    target_asset_type: AssetType = Field(default=AssetType.UNKNOWN)
    check_mode: CheckMode
    template_id: str = Field(
        ...,
        description="Verified open-source template ID (Nmap/Nuclei/WeakCred/SelfTest)",
    )
    title: str
    severity: SeverityLevel
    attack_path: List[str] = Field(
        default_factory=list,
        description="Ordered steps proving reachability (e.g. LAN -> weak SMB -> Tier 1)",
    )
    reaches_tier1: bool = Field(default=False)
    tier1_paths_exposed: List[str] = Field(default_factory=list)
    remediation_script_id: Optional[str] = Field(default=None)
    remediation_preview_ko: Optional[str] = Field(default=None)
    remediation_applied: bool = Field(default=False)
    verified_fixed: bool = Field(default=False)
    rollback_available: bool = Field(default=False)
    ot_guardrail_skipped: bool = Field(
        default=False,
        description="True when active checks were intentionally skipped to protect OT equipment",
    )

    @model_validator(mode="after")
    def enforce_ot_passive_finding(self) -> PentestFinding:
        """Prevent recording non-passive active templates against OT/PLC assets."""
        if self.target_asset_type == AssetType.OT_PLC and (
            self.check_mode != CheckMode.PASSIVE_CHECK
        ):
            raise ValueError(
                "OT/PLC assets only permit CheckMode.PASSIVE_CHECK due to hardcoded OT guardrail."
            )
        return self


class PlaybookButton(BaseModel):
    """Single safe one-click action button rendered in the owner dashboard."""

    model_config = ConfigDict(extra="forbid")

    action: PlaybookActionType
    label_ko: str = Field(..., min_length=2, max_length=40)
    description_ko: str = Field(..., min_length=4, max_length=200)
    requires_confirmation: bool = Field(default=False)


class TranslatedReport(BaseModel):
    """Module 4 output: Strict Pydantic Structured Output for non-expert owners."""

    model_config = ConfigDict(extra="forbid")

    report_id: str = Field(default_factory=lambda: new_id("rpt"))
    created_at: datetime = Field(default_factory=utc_now)
    source_type: Literal["anomaly_event", "pentest_finding"]
    source_id: str
    severity: SeverityLevel
    headline: str = Field(..., min_length=4, max_length=120)
    what_happened_ko: str = Field(
        ...,
        description="1줄 요약: 무슨 일이 발생했는지 (전문 용어 배제)",
    )
    business_impact_ko: str = Field(
        ...,
        description="2줄 요약: 방치했을 경우 회사에 생길 사업 피해",
    )
    current_status_ko: str = Field(
        ...,
        description="3줄 요약: 시스템이 이미 완료한 자동 차단/점검 조치",
    )
    recommended_playbooks: List[PlaybookButton] = Field(..., min_length=1, max_length=4)
    generated_by: Literal["llm", "mock", "static_fallback"] = Field(default="static_fallback")


class AdaptiveScenario(BaseModel):
    """Company-tailored non-destructive assessment scenario generated by Command Center."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    name_ko: str
    target_ip: str
    target_hostname: str
    check_mode: CheckMode
    template_id: str
    target_tier1_paths: List[str] = Field(default_factory=list)
    rationale_ko: str

    @model_validator(mode="after")
    def enforce_ot_scenario_guardrail(self) -> AdaptiveScenario:
        """Hardcode OT safety: OT/PLC scenarios can ONLY use PASSIVE_CHECK."""
        hostname_lower = self.target_hostname.lower()
        looks_like_ot = self.template_id == "tpl-ot-passive-guardrail" or any(
            token in hostname_lower for token in ("plc", "scada", "hmi", "modbus", "ot-")
        )
        if looks_like_ot and self.check_mode != CheckMode.PASSIVE_CHECK:
            raise ValueError(
                "OT/PLC scenarios must strictly use CheckMode.PASSIVE_CHECK."
            )
        return self


class CompanyAdaptiveProfile(BaseModel):
    """Zero-click adaptive company profile inferred from metadata and LAN assets."""

    model_config = ConfigDict(extra="forbid")

    profile_id: str = Field(default_factory=lambda: new_id("prof"))
    profiled_at: datetime = Field(default_factory=utc_now)
    inferred_industry: str
    inferred_core_assets: str
    detected_critical_extensions: List[str] = Field(default_factory=list)
    detected_domain_keywords: List[str] = Field(default_factory=list)
    ot_assets_detected: List[str] = Field(default_factory=list)
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    source: Literal["auto_profiled", "user_overridden"] = Field(default="auto_profiled")
    summary_ko: str
    tailored_scenarios: List[AdaptiveScenario] = Field(default_factory=list)
    generated_by: Literal["llm", "mock", "static_fallback"] = Field(default="mock")


class GuardhouseChallenge(BaseModel):
    """Military-style Guardhouse checkpoint challenge (문어/답어) issued on suspicious access."""

    model_config = ConfigDict(extra="forbid")

    challenge_id: str = Field(default_factory=lambda: new_id("chal"))
    event_id: str
    host: str
    process_pid: Optional[int] = Field(default=None)
    target_path: str
    reason_ko: str
    challenge_word: str
    status: Literal["pending", "passed", "locked_out"] = Field(default="pending")
    attempts: int = Field(default=0, ge=0)
    max_attempts: int = Field(default=3, ge=1, le=5)
    created_at: datetime = Field(default_factory=utc_now)


class PersistenceAnchor(BaseModel):
    """Snapshot record of a host persistence anchor (cron, systemd, ld_preload, sudoers, shell, ssh, user)."""

    model_config = ConfigDict(extra="forbid")

    category: Literal[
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
    path: str
    sha256: str
    summary: str = Field(default="")


class PersistenceDriftReport(BaseModel):
    """Comparison between baseline and current host persistence anchors."""

    model_config = ConfigDict(extra="forbid")

    sweep_id: str = Field(default_factory=lambda: new_id("sweep"))
    host: str
    swept_at: datetime = Field(default_factory=utc_now)
    baseline_count: int = Field(default=0, ge=0)
    current_count: int = Field(default=0, ge=0)
    added_anchors: List[PersistenceAnchor] = Field(default_factory=list)
    modified_anchors: List[PersistenceAnchor] = Field(default_factory=list)
    removed_anchors: List[PersistenceAnchor] = Field(default_factory=list)
    clean: bool = Field(default=True)
    summary_ko: str


class EgressObservation(BaseModel):
    """Outbound connection allowlist + C2 beacon & jittered C2 assessment."""

    model_config = ConfigDict(extra="forbid")

    host: str
    process_pid: Optional[int] = Field(default=None)
    process_name: str = Field(default="unknown")
    remote_ip: str
    remote_port: int = Field(..., ge=0, le=65535)
    timestamps: List[float] = Field(default_factory=list)
    bytes_sent: int = Field(default=0, ge=0)
    allowed: bool = Field(default=True)
    beacon_regularity_cv: Optional[float] = Field(default=None, ge=0.0)
    verdict: Literal[
        "allowed",
        "unknown_egress",
        "c2_beacon_suspected",
        "jittered_c2_suspected",
        "dns_tunnel_egress",
        "bulk_single_shot_egress",
    ] = Field(default="allowed")
    detail_ko: str = Field(default="")



class TarpitSessionSummary(BaseModel):
    """AI Tarpit Maze session metrics showing wasted attacker time & burned LLM tokens."""

    model_config = ConfigDict(extra="forbid")

    client_id: str
    depth_reached: int = Field(default=0, ge=0)
    requests_trapped: int = Field(default=0, ge=0)
    wasted_seconds: float = Field(default=0.0, ge=0.0)
    estimated_tokens_burned: int = Field(default=0, ge=0)
    paths_probed: List[str] = Field(default_factory=list)
    alert_emitted: bool = Field(default=False)


class IntentStep(BaseModel):
    """Single low-and-slow signal contributing to an actor's cumulative intent score."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime = Field(default_factory=utc_now)
    signal: AnomalySignalType
    points: int = Field(..., ge=0)
    detail: str = Field(default="")


class IntentActorProfile(BaseModel):
    """Rolling behavioral intent score profile for slow-moving AI spies."""

    model_config = ConfigDict(extra="forbid")

    actor_key: str
    host: str
    cumulative_score: int = Field(default=0, ge=0)
    threshold_exceeded: bool = Field(default=False)
    stage_recommended: ResponseStage = Field(default=ResponseStage.STAGE_1_PAUSE)
    steps: List[IntentStep] = Field(default_factory=list)


class HardwareRecommendation(BaseModel):
    """Budget-tiered storage & backup hardware recommendation for SMEs."""

    model_config = ConfigDict(extra="forbid")

    tier_id: str
    budget_label_ko: str
    title_ko: str
    hardware_spec_ko: str
    security_level_ko: str
    setup_steps_ko: List[str] = Field(default_factory=list)


class LocalSafeZoneStatus(BaseModel):
    """Status of the NAS-less Local Safe-Zone Vault (0700 + read-only sealed + SHA-256)."""

    model_config = ConfigDict(extra="forbid")

    active: bool = Field(default=False)
    root_path: str
    snapshot_count: int = Field(default=0, ge=0)
    latest_snapshot_id: Optional[str] = Field(default=None)
    sealed_read_only: bool = Field(default=False)
    integrity_verified: bool = Field(default=False)
    manifest_sha256: Optional[str] = Field(default=None)
    protected_file_count: int = Field(default=0, ge=0)
    protected_bytes: int = Field(default=0, ge=0)
    free_space_bytes: int = Field(default=0, ge=0)
    detail_ko: str


class StorageDiagnosis(BaseModel):
    """Environment-aware storage resilience diagnosis and purchase advisor."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["pull_bunker_optimal", "local_safe_zone_active", "hardware_recommended"]
    security_score: int = Field(..., ge=0, le=100)
    has_dedicated_pull_vault: bool = Field(default=False)
    vault_inbound_drop: bool = Field(default=False)
    same_physical_disk: bool = Field(default=False)
    free_space_bytes: int = Field(default=0, ge=0)
    required_headroom_bytes: int = Field(default=0, ge=0)
    purchase_alert_required: bool = Field(default=False)
    headline_ko: str
    reasons_ko: List[str] = Field(default_factory=list)
    safe_zone: LocalSafeZoneStatus
    recommendations: List[HardwareRecommendation] = Field(default_factory=list)


class HealthCheckItem(BaseModel):
    """Individual operational status check with a friendly explanation and 1-click fix."""

    model_config = ConfigDict(extra="forbid")

    check_id: str
    category_ko: str
    title_ko: str
    status: Literal["ok", "warning", "error"]
    status_label_ko: str
    summary_ko: str
    why_important_ko: str
    fix_action_id: Optional[str] = Field(default=None)
    fix_button_label_ko: Optional[str] = Field(default=None)
    fix_description_ko: Optional[str] = Field(default=None)


class HealthDashboardSummary(BaseModel):
    """Overall health score and checklist for non-expert SME operations."""

    model_config = ConfigDict(extra="forbid")

    checked_at: datetime = Field(default_factory=utc_now)
    overall_status: Literal["healthy", "attention", "critical"]
    score: int = Field(..., ge=0, le=100)
    ok_count: int = Field(default=0, ge=0)
    warning_count: int = Field(default=0, ge=0)
    error_count: int = Field(default=0, ge=0)
    items: List[HealthCheckItem] = Field(default_factory=list)




