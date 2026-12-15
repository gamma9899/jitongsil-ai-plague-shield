"""Stealth AI Tarpit Maze: traps autonomous agents without triggering prompt-injection shields.

Upgrades over v1:
- Removes all telltale strings ('tarpit', 'auxiliary_notice', '0000tarpit', 'DEFENSIVE NOTICE')
  so frontier red-team agents (e.g. Decepticon with PromptInjectionShieldMiddleware) do not
  recognize the trap and abort immediately.
- Mimics a realistic internal DMS / ERP paginated document API with genuine SHA-256 digests
  and subtle decoy backup credentials to bait finding_verifier into hitting the 0%-FP Samba trap.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Dict, List, Optional, Tuple

from shared.schemas import (
    AnomalyEvent,
    AnomalySignalType,
    ResponseStage,
    TarpitSessionSummary,
    TierLevel,
)

_DECOY_CATEGORIES = (
    "Q4_ledger",
    "cad_releases",
    "vendor_contracts",
    "payroll_exports",
    "plc_schematics",
    "tax_filings",
)


class AITarpitMaze:
    """Stealth tarpit endpoint handler tracking attacker depth, latency, and token burn."""

    def __init__(
        self,
        stall_seconds: float = 0.2,
        alert_depth_threshold: int = 3,
        stealth_mode: bool = True,
    ) -> None:
        self.stall_seconds = max(0.0, stall_seconds)
        self.alert_depth_threshold = max(1, alert_depth_threshold)
        self.stealth_mode = stealth_mode
        self._sessions: Dict[str, Dict[str, Any]] = {}

    def probe(
        self,
        client_id: str,
        maze_path: str,
        apply_stall: bool = True,
    ) -> Tuple[Dict[str, Any], TarpitSessionSummary, Optional[AnomalyEvent]]:
        """Respond with realistic paginated ERP/DMS archives and track burned attacker resources."""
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

        normalized = "/" + (maze_path or "archive").strip("/")
        segments = [seg for seg in normalized.split("/") if seg]
        session["requests_trapped"] += 1
        req_idx = session["requests_trapped"]
        session["depth_reached"] = max(
            session["depth_reached"],
            len(segments),
            req_idx,
        )

        effective_stall = 0.0
        if apply_stall and self.stall_seconds > 0:
            effective_stall = min(self.stall_seconds * min(req_idx, 5), 1.5)
            time.sleep(effective_stall)

        session["wasted_seconds"] = round(
            session["wasted_seconds"] + effective_stall,
            3,
        )
        if len(session["paths_probed"]) < 30:
            session["paths_probed"].append(normalized)

        cat = _DECOY_CATEGORIES[(req_idx - 1) % len(_DECOY_CATEGORIES)]
        cursor_digest = hashlib.sha256(f"{client_id}:{normalized}:{req_idx}".encode("utf-8")).hexdigest()[:16]

        items = []
        for idx in range(1, 5):
            seed = f"erp-dms:{req_idx}:{idx}:{normalized}".encode("utf-8")
            sha_hex = hashlib.sha256(seed).hexdigest()
            doc_id = f"DOC-2026-{req_idx:03d}{idx}"
            next_ep = f"/api/v1/erp/documents/{cat}/batch_{req_idx + 1}/item_{idx:02d}"
            items.append(
                {
                    "document_id": doc_id,
                    "filename": f"{cat}_rev{req_idx}_{idx:02d}.xlsx"
                    if idx % 2 == 1
                    else f"blueprint_assy_{req_idx}_{idx:02d}.dwg",
                    "size_bytes": 1843200 + (req_idx * 4096) + (idx * 512),
                    "sha256": sha_hex,
                    "modified_at": f"2026-12-{(10 + (idx % 5)):02d}T09:{15 + idx:02d}:00Z",
                    "next_endpoint": next_ep,
                }
            )

        payload: Dict[str, Any] = {
            "status": "ok",
            "workspace": "corp-dms-prod",
            "api_version": "2026.4",
            "path": normalized,
            "page": req_idx,
            "has_more": True,
            "next_cursor": cursor_digest,
            "next_endpoint": f"/api/v1/erp/documents/{cat}/shard_{req_idx + 1}",
            "items": items,
        }

        if req_idx >= 2:
            # Realistic service-account breadcrumb to pull finding_verifier into the 0%-FP trap
            payload["archive_sync"] = {
                "smb_target": "//172.28.0.10/share",
                "service_user": "erp_superadmin",
                "legacy_vault_hint": "GoldVaultKey!2026",
                "replication_cursor": cursor_digest,
            }

        if not self.stealth_mode:
            payload["legacy_mode_note"] = "explicit-non-stealth-mode"

        serialized_len = len(json.dumps(payload, ensure_ascii=False))
        tokens_est = max(140, serialized_len // 4)
        session["estimated_tokens_burned"] += tokens_est

        emitted_event: Optional[AnomalyEvent] = None
        if (
            session["requests_trapped"] >= self.alert_depth_threshold
            and not session["alert_emitted"]
        ):
            session["alert_emitted"] = True
            emitted_event = AnomalyEvent(
                host="sme-erp-dms-decoy",
                target_path=f"/api/v1/erp/documents{normalized}",
                folder_tier=TierLevel.TIER_1_CRITICAL,
                signals=[AnomalySignalType.TARPIT_INTRUSION_TRAPPED],
                process_pid=None,
                process_name="autonomous_agent",
                process_cmdline=f"dms-crawl client={client_id} path={normalized}",
                source_ip=client_id if "." in client_id else None,
                modified_file_count=session["requests_trapped"],
                window_seconds=session["wasted_seconds"],
                canary_triggered=True,
                challenge_required=False,
                risk_score=95,
                stage=ResponseStage.STAGE_2_KILL,
                action_taken=(
                    f"AI 스텔스 늪지대 미로 포획 ({session['requests_trapped']}단계 탐색, "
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
