"""Control-Plane Commander Authentication & Session Management (P0 Hardening).

Eliminates unauthenticated exposure of GET /api/status and administrative POST endpoints:
- Generates CSPRNG commander PIN + API token at startup (unless supplied via env vars).
- Persists startup runtime credentials strictly to a 0600 gitignored file (.runtime/).
- Issues HttpOnly; SameSite=Strict session cookies and Bearer/X-Commander-Token headers.
- Enforces per-IP brute-force rate limiting (5 failed attempts / 300s -> HTTP 429).
- Records security audit trail of logins, failures, and out-of-band response reveals.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import hmac
import json
import os
from pathlib import Path
import secrets
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

from fastapi import HTTPException, Request

SESSION_COOKIE_NAME = "sme_commander_session"
TOKEN_HEADER_NAME = "x-commander-token"


class CommanderAuthManager:
    """Thread-safe Commander session, PIN/token auth, rate-limiter, and audit log."""

    def __init__(
        self,
        credentials_file: Optional[Path] = None,
        pin: Optional[str] = None,
        api_token: Optional[str] = None,
        session_ttl_seconds: int = 43200,
        max_failures: int = 5,
        failure_window_seconds: int = 300,
        lockout_seconds: int = 300,
        global_max_failures: int = 10,
    ) -> None:
        self._lock = threading.Lock()
        self.credentials_file = credentials_file
        self.session_ttl_seconds = max(60, int(session_ttl_seconds))
        self.max_failures = max(1, int(max_failures))
        self.global_max_failures = max(self.max_failures, int(global_max_failures))
        self.failure_window_seconds = max(10, int(failure_window_seconds))
        self.lockout_seconds = max(10, int(lockout_seconds))

        env_pin = (pin if pin is not None else os.environ.get("COMMANDER_PIN", "")).strip()
        env_token = (
            api_token if api_token is not None else os.environ.get("COMMANDER_API_TOKEN", "")
        ).strip()

        self._pin = env_pin if env_pin else f"{secrets.randbelow(900000) + 100000}"
        self._api_token = env_token if env_token else secrets.token_urlsafe(32)
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._failures: Dict[str, Deque[float]] = {}
        self._global_failures: Deque[float] = deque()
        self._locked_until: Dict[str, float] = {}
        self._global_locked_until: float = 0.0
        self._audit_log: List[Dict[str, Any]] = []

        self._persist_credentials_file()

    def _persist_credentials_file(self) -> None:
        if self.credentials_file is None:
            return
        try:
            self.credentials_file.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.credentials_file.parent, 0o700)
            except OSError:
                pass
            payload = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "commander_pin": self._pin,
                "commander_api_token": self._api_token,
                "note": "Runtime local credentials only. Never expose over unauthenticated APIs.",
            }
            self.credentials_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.chmod(self.credentials_file, 0o600)
        except OSError:
            pass

    @property
    def pin_hint_path(self) -> str:
        return str(self.credentials_file) if self.credentials_file else ".runtime/commander_credentials.json"

    def _record_audit(self, action: str, client_ip: str, detail: str, ok: bool) -> None:
        self._audit_log.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": action,
                "client_ip": client_ip,
                "ok": ok,
                "detail": detail,
            }
        )
        if len(self._audit_log) > 200:
            self._audit_log = self._audit_log[-200:]

    def record_audit_event(self, action: str, client_ip: str, detail: str, ok: bool = True) -> None:
        with self._lock:
            self._record_audit(action, client_ip, detail, ok)

    def get_audit_log(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._audit_log[-max(1, limit) :])

    def get_boot_credentials(self) -> Tuple[str, str]:
        """Return startup (pin, token) strictly for server-side terminal banner & unit tests."""
        return self._pin, self._api_token

    def is_rate_limited(self, client_ip: str) -> Tuple[bool, int]:
        now = time.time()
        with self._lock:
            until = max(self._locked_until.get(client_ip, 0.0), self._global_locked_until)
            if until > now:
                return True, max(1, int(until - now))
            return False, 0

    def authenticate(
        self,
        *,
        pin: Optional[str] = None,
        token: Optional[str] = None,
        client_ip: str = "127.0.0.1",
    ) -> Tuple[bool, Optional[str], Optional[str]]:
        """Verify PIN or static API token and issue a fresh session token."""
        now = time.time()
        with self._lock:
            until = max(self._locked_until.get(client_ip, 0.0), self._global_locked_until)
            if until > now:
                remaining = max(1, int(until - now))
                self._record_audit(
                    "login_blocked_ratelimit",
                    client_ip,
                    f"Rate-limited for {remaining}s",
                    False,
                )
                raise HTTPException(
                    status_code=429,
                    detail=f"Too many failed commander login attempts. Retry in {remaining}s.",
                )

            submitted_pin = (pin or "").strip()
            submitted_token = (token or "").strip()
            pin_ok = bool(submitted_pin) and hmac.compare_digest(submitted_pin, self._pin)
            token_ok = bool(submitted_token) and hmac.compare_digest(
                submitted_token, self._api_token
            )

            if not (pin_ok or token_ok):
                q = self._failures.setdefault(client_ip, deque())
                q.append(now)
                while q and (now - q[0]) > self.failure_window_seconds:
                    q.popleft()

                self._global_failures.append(now)
                while (
                    self._global_failures
                    and (now - self._global_failures[0]) > self.failure_window_seconds
                ):
                    self._global_failures.popleft()

                if len(self._global_failures) >= self.global_max_failures:
                    self._global_locked_until = now + self.lockout_seconds
                    self._global_failures.clear()
                    self._record_audit(
                        "login_global_rate_limit_triggered",
                        client_ip,
                        f"{self.global_max_failures} failed login attempts across sources; global lockout active",
                        False,
                    )
                    raise HTTPException(
                        status_code=429,
                        detail=f"Too many failed commander login attempts across sources. Retry in {self.lockout_seconds}s.",
                    )

                if len(q) >= self.max_failures:
                    self._locked_until[client_ip] = now + self.lockout_seconds
                    q.clear()
                    self._record_audit(
                        "login_rate_limit_triggered",
                        client_ip,
                        "5 failed login attempts; source locked out",
                        False,
                    )
                    raise HTTPException(
                        status_code=429,
                        detail=f"Too many failed commander login attempts. Retry in {self.lockout_seconds}s.",
                    )
                self._record_audit("login_failed", client_ip, "Invalid PIN or API token", False)
                return False, None, "Invalid commander PIN or API token."

            self._failures.pop(client_ip, None)
            self._locked_until.pop(client_ip, None)
            self._global_failures.clear()
            self._global_locked_until = 0.0
            session_token = secrets.token_urlsafe(32)
            self._sessions[session_token] = {
                "client_ip": client_ip,
                "created_at": now,
                "expires_at": now + self.session_ttl_seconds,
                "auth_method": "pin" if pin_ok else "api_token",
            }
            self._record_audit(
                "login_success",
                client_ip,
                f"Commander session issued via {'PIN' if pin_ok else 'token'}",
                True,
            )
            return True, session_token, None

    def extract_credential(self, request: Request) -> Optional[str]:
        """Extract session or API token from cookie, X-Commander-Token, or Authorization Bearer."""
        cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
        if cookie_val:
            return cookie_val.strip()
        header_val = request.headers.get(TOKEN_HEADER_NAME)
        if header_val:
            return header_val.strip()
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            return auth_header[7:].strip()
        return None

    def validate_token(self, credential: Optional[str]) -> bool:
        if not credential:
            return False
        now = time.time()
        with self._lock:
            if hmac.compare_digest(credential, self._api_token):
                return True
            sess = self._sessions.get(credential)
            if sess is None:
                return False
            if sess["expires_at"] < now:
                self._sessions.pop(credential, None)
                return False
            return True

    def is_request_authenticated(self, request: Request) -> bool:
        return self.validate_token(self.extract_credential(request))

    def logout(self, request: Request, client_ip: str = "127.0.0.1") -> None:
        cred = self.extract_credential(request)
        with self._lock:
            if cred and cred in self._sessions:
                self._sessions.pop(cred, None)
                self._record_audit("logout", client_ip, "Commander session revoked", True)

    def status_summary(self) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            active_sessions = sum(1 for s in self._sessions.values() if s["expires_at"] >= now)
            active_lockouts = sum(1 for u in self._locked_until.values() if u > now)
            return {
                "auth_enforced": True,
                "session_cookie": SESSION_COOKIE_NAME,
                "token_header": "X-Commander-Token",
                "active_session_count": active_sessions,
                "rate_limited_ips": active_lockouts,
                "audit_event_count": len(self._audit_log),
            }
