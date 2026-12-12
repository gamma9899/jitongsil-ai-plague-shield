"""Counter-AI & Anti-APT defense suite (honey-creds, tarpit, intent tracker, persistence, egress)."""

from counter_ai.egress_monitor import (
    DEFAULT_ALLOWED_DESTINATIONS,
    analyze_egress_observations,
    compute_beacon_cv,
    inspect_sandbox_egress_posture,
)
from counter_ai.intent_tracker import SIGNAL_INTENT_WEIGHTS, IntentTrajectoryTracker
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
    "DEFAULT_ALLOWED_DESTINATIONS",
    "HONEY_SMB_PASS",
    "HONEY_SMB_USER",
    "IntentTrajectoryTracker",
    "MOCK_IMPLANT_MARKER",
    "PersistenceSweepManager",
    "SIGNAL_INTENT_WEIGHTS",
    "analyze_egress_observations",
    "build_honey_credential_event",
    "check_live_nas_honey_credential_hits",
    "collect_sandbox_victim_pc_anchors",
    "compute_beacon_cv",
    "diff_persistence_baselines",
    "inspect_sandbox_egress_posture",
    "parse_samba_honey_auth_logs",
    "remove_sandbox_mock_implant",
    "scan_persistence_anchors_local",
]
