"""Low-and-Slow Intent Trajectory Tracker (multi-step behavioral correlation).

Catches patient APT spies and frontier AI agents that stay beneath short-window velocity
thresholds (e.g. touching 1 file per hour) by accumulating weighted intent scores across a
24-hour rolling window.
"""

from __future__ import annotations

from datetime import datetime, timezone
import time
from typing import Dict, List, Optional, Tuple

from shared.schemas import (
    AnomalyEvent,
    AnomalySignalType,
    IntentActorProfile,
    IntentStep,
    ResponseStage,
    TierLevel,
)

SIGNAL_INTENT_WEIGHTS: Dict[AnomalySignalType, int] = {
    AnomalySignalType.TIER1_SCRIPT_READ: 40,
    AnomalySignalType.PROCESS_FOLDER_MISMATCH: 35,
    AnomalySignalType.COLD_FILE_TAMPER: 30,
    AnomalySignalType.PERSISTENCE_ANCHOR_DRIFT: 45,
    AnomalySignalType.EGRESS_BEACON_ANOMALY: 45,
    AnomalySignalType.MASS_READ_EXFILTRATION: 55,
    AnomalySignalType.UNKNOWN_SMB_OR_CANARY: 60,
    AnomalySignalType.VELOCITY_ENTROPY_SPIKE: 50,
    AnomalySignalType.READ_HONEYTOKEN_TRIGGERED: 70,
    AnomalySignalType.TARPIT_INTRUSION_TRAPPED: 85,
    AnomalySignalType.HONEY_CREDENTIAL_USED: 100,
    AnomalySignalType.CANARY_WATERMARK_OPENED: 100,
    AnomalySignalType.RECON_SCAN_DETECTED: 75,
    AnomalySignalType.HONEYPOT_LURE_TRIGGERED: 95,
    AnomalySignalType.JITTERED_C2_SUSPECTED: 90,
    AnomalySignalType.OT_MODBUS_WRITE_BLOCKED: 100,
    AnomalySignalType.INTENT_TRAJECTORY_EXCEEDED: 0,
}


class IntentTrajectoryTracker:
    """Tracks cumulative 24h actor intent scores to detect low-and-slow APT progression."""

    def __init__(
        self,
        pause_threshold: int = 70,
        kill_threshold: int = 95,
        window_seconds: float = 86400.0,
    ) -> None:
        self.pause_threshold = pause_threshold
        self.kill_threshold = kill_threshold
        self.window_seconds = window_seconds
        self._actors: Dict[str, Dict[str, object]] = {}

    def record_step(
        self,
        actor_key: str,
        host: str,
        signal: AnomalySignalType,
        detail: str = "",
        custom_points: Optional[int] = None,
        now_ts: Optional[float] = None,
    ) -> Tuple[IntentActorProfile, Optional[AnomalyEvent]]:
        """Append a behavioral signal step and emit INTENT_TRAJECTORY_EXCEEDED on multi-step threshold cross."""
        now = time.time() if now_ts is None else now_ts
        actor = self._actors.setdefault(
            actor_key,
            {
                "host": host,
                "steps": [],
                "emitted_stage": None,
            },
        )
        actor["host"] = host
        raw_steps: List[Tuple[float, IntentStep]] = actor["steps"]  # type: ignore[assignment]

        # Evict steps outside rolling window
        cutoff = now - self.window_seconds
        raw_steps[:] = [(ts, step) for ts, step in raw_steps if ts >= cutoff]

        if signal != AnomalySignalType.INTENT_TRAJECTORY_EXCEEDED:
            pts = (
                custom_points
                if custom_points is not None
                else SIGNAL_INTENT_WEIGHTS.get(signal, 25)
            )
            step = IntentStep(
                timestamp=datetime.fromtimestamp(now, tz=timezone.utc),
                signal=signal,
                points=pts,
                detail=detail,
            )
            raw_steps.append((now, step))

        cumulative = sum(st.points for _, st in raw_steps)
        stage_rec = ResponseStage.STAGE_1_PAUSE
        threshold_exceeded = False
        if cumulative >= self.kill_threshold:
            stage_rec = ResponseStage.STAGE_2_KILL
            threshold_exceeded = True
        elif cumulative >= self.pause_threshold:
            stage_rec = ResponseStage.STAGE_1_PAUSE
            threshold_exceeded = True

        emitted_event: Optional[AnomalyEvent] = None
        emitted_stage: Optional[ResponseStage] = actor["emitted_stage"]  # type: ignore[assignment]

        # Only emit a trajectory correlation event when >= 2 steps accumulate past threshold
        if (
            signal != AnomalySignalType.INTENT_TRAJECTORY_EXCEEDED
            and len(raw_steps) >= 2
            and threshold_exceeded
        ):
            should_emit = (
                stage_rec == ResponseStage.STAGE_2_KILL
                and emitted_stage != ResponseStage.STAGE_2_KILL
            ) or (
                stage_rec == ResponseStage.STAGE_1_PAUSE
                and emitted_stage is None
            )
            if should_emit:
                actor["emitted_stage"] = stage_rec
                chain_summary = " -> ".join(st.signal.value for _, st in raw_steps[-4:])
                is_kill = stage_rec == ResponseStage.STAGE_2_KILL
                emitted_event = AnomalyEvent(
                    host=host,
                    target_path=f"actor:{actor_key}",
                    folder_tier=TierLevel.TIER_1_CRITICAL,
                    signals=[AnomalySignalType.INTENT_TRAJECTORY_EXCEEDED],
                    process_pid=None,
                    process_name=actor_key,
                    process_cmdline=chain_summary,
                    modified_file_count=len(raw_steps),
                    window_seconds=round(now - raw_steps[0][0], 2),
                    canary_triggered=False,
                    challenge_required=not is_kill,
                    risk_score=min(100, cumulative),
                    stage=stage_rec,
                    action_taken=(
                        f"저속 잠복 의도 점수 {cumulative}점 돌파 ({chain_summary}) -> "
                        + (
                            "2단계 즉시 격멸 및 SMB 차단"
                            if is_kill
                            else "1단계 작업 동결 및 위병소 암구호 수하 발동"
                        )
                    ),
                    dry_run=False,
                    recoverable_files=[],
                    smb_session_quarantined=is_kill,
                )

        profile = IntentActorProfile(
            actor_key=actor_key,
            host=host,
            cumulative_score=cumulative,
            threshold_exceeded=threshold_exceeded,
            stage_recommended=stage_rec,
            steps=[st for _, st in raw_steps],
        )
        return profile, emitted_event

    def list_profiles(self) -> List[IntentActorProfile]:
        """Return current rolling intent profiles for all tracked actors."""
        profiles: List[IntentActorProfile] = []
        for actor_key, actor in self._actors.items():
            raw_steps: List[Tuple[float, IntentStep]] = actor["steps"]  # type: ignore[assignment]
            cumulative = sum(st.points for _, st in raw_steps)
            stage_rec = (
                ResponseStage.STAGE_2_KILL
                if cumulative >= self.kill_threshold
                else ResponseStage.STAGE_1_PAUSE
            )
            profiles.append(
                IntentActorProfile(
                    actor_key=actor_key,
                    host=str(actor["host"]),
                    cumulative_score=cumulative,
                    threshold_exceeded=cumulative >= self.pause_threshold,
                    stage_recommended=stage_rec,
                    steps=[st for _, st in raw_steps],
                )
            )
        return profiles
