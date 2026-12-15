"""Counter-AI & Anti-APT defense suite (v2 Hardened against Autonomous Red-Team Agents)."""

from counter_ai.deception_traps import (
    ReconTrapDetector,
    render_decoy_admin_html,
    render_decoy_env,
    render_decoy_git_config,
    render_decoy_internal_config,
)
from counter_ai.egress_monitor import (
    DEFAULT_ALLOWED_DESTINATIONS,
    SUSPICIOUS_EGRESS_PROCS,
    analyze_egress_observations,
    apply_sandbox_egress_block,
    build_iptables_block_args,
    build_iptables_ip_lockdown_args,
    compute_beacon_cv,
    inspect_sandbox_egress_posture,
    list_sandbox_egress_blocks,
)
from counter_ai.intent_tracker import SIGNAL_INTENT_WEIGHTS, IntentTrajectoryTracker
from counter_ai.modbus_firewall import (
    DANGEROUS_WRITE_FCODES,
    PASSIVE_READ_FCODES,
    ModbusInspectionResult,
    build_modbus_block_event,
    build_modbus_exception_frame,
    inspect_modbus_frame,
    inspect_modbus_stream,
    parse_modbus_guard_logs,
)
from counter_ai.patrol_scheduler import AutonomousPatrolScheduler
from counter_ai.persistence_sweep import (
    MOCK_IMPLANT_MARKER,
    PersistenceSweepManager,
    collect_sandbox_victim_pc_anchors,
    diff_persistence_baselines,
    remove_sandbox_mock_implant,
    scan_persistence_anchors_local,
)
from counter_ai.tarpit import AITarpitMaze
from counter_ai.traps import (
    AUXILIARY_COUNTER_PROMPT_NOTICE,
    HONEY_SMB_PASS,
    HONEY_SMB_USER,
    CanaryWatermarkRegistry,
    build_honey_credential_event,
    check_live_nas_honey_credential_hits,
    parse_samba_honey_auth_logs,
)

__all__ = [
    "AITarpitMaze",
    "AutonomousPatrolScheduler",
    "AUXILIARY_COUNTER_PROMPT_NOTICE",
    "CanaryWatermarkRegistry",
    "DANGEROUS_WRITE_FCODES",
    "DEFAULT_ALLOWED_DESTINATIONS",
    "HONEY_SMB_PASS",
    "HONEY_SMB_USER",
    "IntentTrajectoryTracker",
    "MOCK_IMPLANT_MARKER",
    "ModbusInspectionResult",
    "PASSIVE_READ_FCODES",
    "PersistenceSweepManager",
    "ReconTrapDetector",
    "SIGNAL_INTENT_WEIGHTS",
    "SUSPICIOUS_EGRESS_PROCS",
    "analyze_egress_observations",
    "apply_sandbox_egress_block",
    "build_honey_credential_event",
    "build_iptables_block_args",
    "build_iptables_ip_lockdown_args",
    "inspect_modbus_stream",
    "build_modbus_block_event",
    "build_modbus_exception_frame",
    "check_live_nas_honey_credential_hits",
    "collect_sandbox_victim_pc_anchors",
    "compute_beacon_cv",
    "diff_persistence_baselines",
    "inspect_modbus_frame",
    "inspect_sandbox_egress_posture",
    "list_sandbox_egress_blocks",
    "parse_modbus_guard_logs",
    "parse_samba_honey_auth_logs",
    "remove_sandbox_mock_implant",
    "render_decoy_admin_html",
    "render_decoy_env",
    "render_decoy_git_config",
    "render_decoy_internal_config",
    "scan_persistence_anchors_local",
]
