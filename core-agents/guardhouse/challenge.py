"""Military-Doctrine Guardhouse Challenge-Response ('위병소 수하 & 일일 암구호').

Design goals:
1. 100% deterministic & zero-LLM: prompt injection by rogue AI agents cannot bypass
   cryptographic challenge-response verification (salted SHA-256 + hmac.compare_digest).
2. Internal employees pass in 3 seconds using the daily company response word (답어).
3. External AI spies / rogue agents fail after 3 attempts, triggering automatic lockout
   and NAS-side SMB quarantine.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from shared.schemas import GuardhouseChallenge

MILITARY_CHALLENGE_POOL: List[Tuple[str, str]] = [
    ("화랑", "백두산"),
    ("충무", "한라산"),
    ("을지", "독도"),
    ("광개토", "압록강"),
    ("태극", "금강산"),
    ("필승", "동해"),
    ("단결", "태백산"),
]

MILITARY_CHALLENGE_POOL_EN: List[Tuple[str, str]] = [
    ("VANGUARD", "GRANITE"),
    ("SENTINEL", "SUMMIT"),
    ("BASTION", "HARBOR"),
    ("CITADEL", "RIVER"),
    ("ALPHA", "DIAMOND"),
    ("VICTORY", "HORIZON"),
    ("UNITY", "RIDGELINE"),
]


class GuardhouseManager:
    """Manages daily challenge-response (문어/답어) and pending checkpoints."""

    def __init__(self, initial_index: Optional[int] = None) -> None:
        if initial_index is None:
            day_idx = datetime.now(timezone.utc).timetuple().tm_yday
            self._pool_index = day_idx % len(MILITARY_CHALLENGE_POOL)
        else:
            self._pool_index = initial_index % len(MILITARY_CHALLENGE_POOL)

        challenge_word, response_word = MILITARY_CHALLENGE_POOL[self._pool_index]
        challenge_word_en, response_word_en = MILITARY_CHALLENGE_POOL_EN[self._pool_index]
        self._challenge_word: str = challenge_word
        self._response_word_hq_only: str = response_word
        self._challenge_word_en: str = challenge_word_en
        self._response_word_en_hq_only: str = response_word_en
        self._salt: str = secrets.token_hex(8)
        self._response_hash: str = self._hash_response(response_word, self._salt)
        self._response_hash_en: str = self._hash_response(response_word_en, self._salt)
        self._date_key: str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self._challenges: Dict[str, GuardhouseChallenge] = {}
        self._challenge_order: List[str] = []

    @staticmethod
    def _hash_response(answer: str, salt: str) -> str:
        normalized = answer.strip().lower()
        return hashlib.sha256(f"{salt}:{normalized}".encode("utf-8")).hexdigest()

    def get_commander_brief(self, lang: str = "ko") -> Dict[str, str]:
        """Return today's challenge/response pair strictly for the HQ commander UI."""
        if str(lang).lower().startswith("en"):
            return {
                "date_key": self._date_key,
                "challenge_word": self._challenge_word_en,
                "response_word": self._response_word_en_hq_only,
                "rule_ko": (
                    "When challenged at the Guardhouse, entering today's response word resumes work "
                    "in 3 seconds; 3 wrong guesses lock out the intruder and cut NAS SMB immediately."
                ),
            }
        return {
            "date_key": self._date_key,
            "challenge_word": self._challenge_word,
            "response_word": self._response_word_hq_only,
            "rule_ko": (
                "수하 발동 시 문어에 맞는 오늘의 답어를 입력하면 3초 만에 작업이 재개되며, "
                "3회 오답 시 AI 침입자로 확정해 NAS 공유 연결을 즉시 차단합니다."
            ),
        }

    def rotate_challenge(
        self,
        custom_challenge: Optional[str] = None,
        custom_response: Optional[str] = None,
    ) -> Dict[str, str]:
        """Rotate to the next daily military challenge pair or set a custom pair."""
        if custom_challenge and custom_response:
            self._challenge_word = custom_challenge.strip()
            self._response_word_hq_only = custom_response.strip()
            self._challenge_word_en = self._challenge_word
            self._response_word_en_hq_only = self._response_word_hq_only
        else:
            self._pool_index = (self._pool_index + 1) % len(MILITARY_CHALLENGE_POOL)
            c_word, r_word = MILITARY_CHALLENGE_POOL[self._pool_index]
            c_word_en, r_word_en = MILITARY_CHALLENGE_POOL_EN[self._pool_index]
            self._challenge_word = c_word
            self._response_word_hq_only = r_word
            self._challenge_word_en = c_word_en
            self._response_word_en_hq_only = r_word_en

        self._salt = secrets.token_hex(8)
        self._response_hash = self._hash_response(self._response_word_hq_only, self._salt)
        self._response_hash_en = self._hash_response(
            self._response_word_en_hq_only, self._salt
        )
        self._date_key = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return self.get_commander_brief()

    def ensure_daily_rotation(
        self, today_key: Optional[str] = None
    ) -> Tuple[bool, Dict[str, str]]:
        """Auto-rotate the daily challenge-response pair when the UTC date changes."""
        today = today_key or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if today != self._date_key:
            self.rotate_challenge()
            self._date_key = today
            return True, self.get_commander_brief()
        return False, self.get_commander_brief()

    def issue_challenge(
        self,
        *,
        event_id: str,
        host: str,
        target_path: str,
        reason_ko: str,
        process_pid: Optional[int] = None,
        max_attempts: int = 3,
    ) -> GuardhouseChallenge:
        """Issue a new pending Guardhouse checkpoint challenge (no plaintext answer stored)."""
        challenge = GuardhouseChallenge(
            event_id=event_id,
            host=host,
            process_pid=process_pid,
            target_path=target_path,
            reason_ko=reason_ko,
            challenge_word=self._challenge_word,
            status="pending",
            attempts=0,
            max_attempts=max_attempts,
        )
        self._challenges[challenge.challenge_id] = challenge
        self._challenge_order.append(challenge.challenge_id)
        return challenge

    def verify_answer(
        self,
        challenge_id: str,
        answer: str,
    ) -> Tuple[GuardhouseChallenge, bool, bool]:
        """Verify submitted response word against salted SHA-256 digest.

        Returns (updated_challenge, passed, newly_locked_out).
        """
        existing = self._challenges.get(challenge_id)
        if existing is None:
            raise KeyError(f"Unknown challenge_id: {challenge_id}")

        if existing.status == "passed":
            return existing, True, False
        if existing.status == "locked_out":
            return existing, False, False

        candidate_hash = self._hash_response(answer, self._salt)
        matched_ko = hmac.compare_digest(candidate_hash, self._response_hash)
        matched_en = hmac.compare_digest(candidate_hash, self._response_hash_en)
        if matched_ko or matched_en:
            updated = existing.model_copy(update={"status": "passed"})
            self._challenges[challenge_id] = updated
            return updated, True, False

        next_attempts = existing.attempts + 1
        if next_attempts >= existing.max_attempts:
            updated = existing.model_copy(
                update={"attempts": next_attempts, "status": "locked_out"}
            )
            self._challenges[challenge_id] = updated
            return updated, False, True

        updated = existing.model_copy(
            update={"attempts": next_attempts, "status": "pending"}
        )
        self._challenges[challenge_id] = updated
        return updated, False, False

    def list_challenges(self) -> List[GuardhouseChallenge]:
        """Return issued Guardhouse challenges in chronological order."""
        return [
            self._challenges[cid]
            for cid in self._challenge_order
            if cid in self._challenges
        ]

    def get_challenge(self, challenge_id: str) -> Optional[GuardhouseChallenge]:
        """Fetch a single challenge by ID."""
        return self._challenges.get(challenge_id)
