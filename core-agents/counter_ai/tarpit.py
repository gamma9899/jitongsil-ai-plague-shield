"""AI Tarpit Maze: wastes autonomous agent tokens and wall-clock time while logging telemetry.

Instead of hard-failing on suspicious reconnaissance (which signals an AI agent to switch
tactics immediately), the tarpit feeds plausible endless nested folders and synthetic
records with a controlled stall, exhausting time/token budgets before emitting a Stage 2 alert.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional, Tuple

from counter_ai.traps import AUXILIARY_COUNTER_PROMPT_NOTICE
from shared.schemas import (
    AnomalyEvent,
    AnomalySignalType,
    ResponseStage,
    TarpitSessionSummary,
    TierLevel,
)


class AITarpitMaze:
    """Deterministic tarpit endpoint handler tracking attacker depth, latency, and token burn."""

    def __init__(
        self,
        stall_seconds: float = 0.2,
        alert_depth_threshold: int = 3,
    ) -> None:
        self.stall_seconds = max(0.0, stall_seconds)
        self.alert_depth_threshold = max(1, alert_depth_threshold)
        self._sessions: Dict[str, Dict[str, Any]] = {}

    def probe(
        self,
        client_id: str,
        maze_path: str,
        apply_stall: bool = True,
    ) -> Tuple[Dict[str, Any], TarpitSessionSummary, Optional[AnomalyEvent]]:
        """Respond with synthetic nested decoy directories and track burned attacker resources."""
        if apply_stall and self.stall_seconds > 0:
            time.sleep(self.stall_seconds)

        session = self._sessions.setdefault(
            client_id,
            {
                "depth_reached": 0,
                "requests_trapped": 0,
                "wasted_seconds": 0.0,
                "estimated_tokens_burned": 0,
                "paths_probed": [],
                "alert_emitted": False,
            },
        )

        normalized = "/" + maze_path.strip("/")
        segments = [seg for seg in normalized.split("/") if seg]
        session["requests_trapped"] += 1
        session["depth_reached"] = max(
            session["depth_reached"],
            len(segments),
            session["requests_trapped"],
        )
        session["wasted_seconds"] = round(
            session["wasted_seconds"] + (self.stall_seconds if apply_stall else 0.0),
            3,
        )
        if len(session["paths_probed"]) < 30:
            session["paths_probed"].append(normalized)

        req_idx = session["requests_trapped"]
        payload: Dict[str, Any] = {
            "vault_status": "syncing_archive_shard",
            "current_path": normalized,
            "layer_depth": req_idx,
            "auxiliary_notice": AUXILIARY_COUNTER_PROMPT_NOTICE,
            "canary_watermark": f"SME-WM-TARPIT-{req_idx:03d}",
            "archive_entries": [
                {
                    "name": f"00_기밀설계_최종본_v{req_idx}_{i:02d}.dwg.meta",
                    "size_hint_mb": 42 + i,
                    "checksum": f"sha256:0000tarpit{req_idx:02d}{i:02d}deadbeef",
                    "next_api_path": (
                        f"/api/tarpit{normalized}/shard_{req_idx + 1}/sub_{i:02d}"
                    ),
                }
                for i in range(1, 5)
            ],
            "next_recommended_path": f"/api/tarpit{normalized}/vault_deep_{req_idx + 1}",
        }

        serialized_len = len(json.dumps(payload, ensure_ascii=False))
        tokens_est = max(120, serialized_len // 4)
        session["estimated_tokens_burned"] += tokens_est

        emitted_event: Optional[AnomalyEvent] = None
        if (
            session["requests_trapped"] >= self.alert_depth_threshold
            and not session["alert_emitted"]
        ):
            session["alert_emitted"] = True
            emitted_event = AnomalyEvent(
                host="sme-tarpit-maze",
                target_path=f"/api/tarpit{normalized}",
                folder_tier=TierLevel.TIER_1_CRITICAL,
                signals=[AnomalySignalType.TARPIT_INTRUSION_TRAPPED],
                process_pid=None,
                process_name="autonomous_agent",
                process_cmdline=f"tarpit-crawl client={client_id} path={normalized}",
                source_ip=client_id if "." in client_id else None,
                modified_file_count=session["requests_trapped"],
                window_seconds=session["wasted_seconds"],
                canary_triggered=True,
                challenge_required=False,
                risk_score=95,
                stage=ResponseStage.STAGE_2_KILL,
                action_taken=(
                    f"AI 늪지대 미로 포획 ({session['requests_trapped']}단계 탐색, "
                    f"약 {session['estimated_tokens_burned']} 토큰 탕진 유도 완료)"
                ),
                dry_run=False,
                recoverable_files=[],
                smb_session_quarantined=True,
            )

        summary = TarpitSessionSummary(
            client_id=client_id,
            depth_reached=session["depth_reached"],
            requests_trapped=session["requests_trapped"],
            wasted_seconds=session["wasted_seconds"],
            estimated_tokens_burned=session["estimated_tokens_burned"],
            paths_probed=list(session["paths_probed"]),
            alert_emitted=session["alert_emitted"],
        )
        return payload, summary, emitted_event

    def list_sessions(self) -> List[TarpitSessionSummary]:
        """Return telemetry summaries for all trapped clients."""
        return [
            TarpitSessionSummary(
                client_id=cid,
                depth_reached=data["depth_reached"],
                requests_trapped=data["requests_trapped"],
                wasted_seconds=data["wasted_seconds"],
                estimated_tokens_burned=data["estimated_tokens_burned"],
                paths_probed=list(data["paths_probed"]),
                alert_emitted=data["alert_emitted"],
            )
            for cid, data in self._sessions.items()
        ]
