"""24/7 Autonomous Background Patrol Scheduler for Counter-AI & Anti-APT defense.

Runs zero-LLM, lightweight scheduled patrols automatically without human clicks:
1. Nightly (or configurable interval) Persistence Anchor Sweep (autostart/cron/accounts).
2. Periodic Egress Control & C2 Beacon Patrol.
3. Daily Midnight Challenge-Response ('문어/답어') Rollover Check.
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime, timezone
import time
from typing import Any, Callable, Dict, List, Optional, Tuple


class AutonomousPatrolScheduler:
    """Schedules and executes periodic background patrols with deterministic testability."""

    def __init__(
        self,
        persistence_fn: Callable[[], Dict[str, Any]],
        egress_fn: Callable[[], Dict[str, Any]],
        guardhouse_rollover_fn: Callable[[Optional[str]], Tuple[bool, Dict[str, str]]],
        persistence_interval_seconds: int = 86400,
        egress_interval_seconds: int = 300,
        tick_seconds: float = 30.0,
        enabled: bool = True,
    ) -> None:
        self.persistence_fn = persistence_fn
        self.egress_fn = egress_fn
        self.guardhouse_rollover_fn = guardhouse_rollover_fn
        self.persistence_interval_seconds = max(1, int(persistence_interval_seconds))
        self.egress_interval_seconds = max(1, int(egress_interval_seconds))
        self.tick_seconds = max(0.5, float(tick_seconds))
        self.enabled = enabled

        self.running: bool = False
        self._task: Optional[asyncio.Task[None]] = None
        self.total_cycles: int = 0
        self.persistence_runs: int = 0
        self.egress_runs: int = 0
        self.guardhouse_auto_rotations: int = 0
        self.last_persistence_sweep_ts: Optional[float] = None
        self.last_persistence_sweep_at: Optional[str] = None
        self.last_egress_patrol_ts: Optional[float] = None
        self.last_egress_patrol_at: Optional[str] = None
        self.last_guardhouse_rotation_date: Optional[str] = None
        self.recent_log: List[str] = []

    def _append_log(self, msg: str) -> None:
        self.recent_log.append(msg)
        if len(self.recent_log) > 12:
            self.recent_log = self.recent_log[-12:]

    def run_due_patrols(
        self,
        now_ts: Optional[float] = None,
        today_key: Optional[str] = None,
        force: bool = False,
    ) -> Dict[str, Any]:
        """Run any due patrols (or all if force=True) synchronously and return status."""
        now = time.time() if now_ts is None else float(now_ts)
        now_dt = datetime.fromtimestamp(now, tz=timezone.utc)
        now_iso = now_dt.isoformat()
        day = today_key or now_dt.strftime("%Y-%m-%d")

        self.total_cycles += 1
        executed_persistence = False
        executed_egress = False
        rotated_guardhouse = False

        try:
            rotated, brief = self.guardhouse_rollover_fn(day)
            if self.last_guardhouse_rotation_date is None:
                self.last_guardhouse_rotation_date = day
            if rotated:
                rotated_guardhouse = True
                self.guardhouse_auto_rotations += 1
                self.last_guardhouse_rotation_date = day
                self._append_log(
                    f"[{day}] 자정 일일 암구호 자동 교체 완료 ({brief.get('challenge_word', '')})"
                )
        except Exception as exc:
            self._append_log(f"[{day}] 일일 암구호 자동 점검 보류: {exc}")

        persistence_due = (
            force
            or self.last_persistence_sweep_ts is None
            or (now - self.last_persistence_sweep_ts) >= self.persistence_interval_seconds
        )
        if persistence_due:
            try:
                res = self.persistence_fn()
                self.persistence_runs += 1
                self.last_persistence_sweep_ts = now
                self.last_persistence_sweep_at = now_iso
                executed_persistence = True
                summary_ko = res.get("summary_ko") or res.get("message_ko") or "완료"
                self._append_log(f"[{now_iso[:19]}Z] 잠복 말뚝 순찰: {summary_ko}")
            except Exception as exc:
                self.last_persistence_sweep_ts = now
                self.last_persistence_sweep_at = now_iso
                self._append_log(f"[{now_iso[:19]}Z] 잠복 말뚝 순찰 보류: {exc}")

        egress_due = (
            force
            or self.last_egress_patrol_ts is None
            or (now - self.last_egress_patrol_ts) >= self.egress_interval_seconds
        )
        if egress_due:
            try:
                res = self.egress_fn()
                self.egress_runs += 1
                self.last_egress_patrol_ts = now
                self.last_egress_patrol_at = now_iso
                executed_egress = True
                summary_ko = res.get("message_ko") or "정상"
                self._append_log(f"[{now_iso[:19]}Z] 출구 세관 순찰: {summary_ko}")
            except Exception as exc:
                self.last_egress_patrol_ts = now
                self.last_egress_patrol_at = now_iso
                self._append_log(f"[{now_iso[:19]}Z] 출구 세관 순찰 보류: {exc}")

        return {
            "executed_persistence": executed_persistence,
            "executed_egress": executed_egress,
            "rotated_guardhouse": rotated_guardhouse,
            "status": self.get_status(),
        }

    async def _loop(self) -> None:
        while self.running:
            try:
                await asyncio.sleep(self.tick_seconds)
                if not self.running:
                    break
                await asyncio.to_thread(self.run_due_patrols)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._append_log(f"자율 순찰 루프 경고: {exc}")

    async def start(self) -> None:
        """Execute startup baseline sweep once and spawn the 24/7 patrol background task."""
        if not self.enabled or (self._task is not None and not self._task.done()):
            return
        self.running = True
        await asyncio.to_thread(self.run_due_patrols)
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        """Stop the background patrol loop cleanly without dangling tasks."""
        self.running = False
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    def get_status(self) -> Dict[str, Any]:
        """Return JSON-serializable telemetry for the Command Center dashboard."""
        return {
            "enabled": self.enabled,
            "running": self.running,
            "persistence_interval_seconds": self.persistence_interval_seconds,
            "egress_interval_seconds": self.egress_interval_seconds,
            "tick_seconds": self.tick_seconds,
            "total_cycles": self.total_cycles,
            "persistence_runs": self.persistence_runs,
            "egress_runs": self.egress_runs,
            "guardhouse_auto_rotations": self.guardhouse_auto_rotations,
            "last_persistence_sweep_at": self.last_persistence_sweep_at,
            "last_egress_patrol_at": self.last_egress_patrol_at,
            "last_guardhouse_rotation_date": self.last_guardhouse_rotation_date,
            "recent_log": list(self.recent_log),
        }
