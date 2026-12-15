"""Military-Doctrine Guardhouse Challenge-Response ('위병소 수하 & 일일 암구호').

Design goals (v2 Hardened against Autonomous AI Red-Team Agents):
1. CSPRNG Passphrase Generation: 64x64 word pairs per language + cryptographic 2-digit
   nonce (368,640+ possibilities) selected via secrets.choice; eliminates tm_yday % 7
   prediction from open-source inspection.
2. Zero-Leak Public Brief: get_public_brief() NEVER includes plaintext response_word.
   response_word is exposed ONLY via get_commander_secret_brief() behind authenticated
   commander session endpoints.
3. Global Per-Source Brute-Force Rate Limiting + 3-strike immediate lockout & SMB cutoff.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import hashlib
import hmac
import math
import secrets
import time
from typing import Deque, Dict, List, Optional, Tuple

from shared.schemas import GuardhouseChallenge

# Legacy fixed pairs retained ONLY when explicit initial_index is provided in unit tests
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

# Expanded CSPRNG Guardhouse Wordlists (64 challenge x 64 response = 4,096 base pairs x 90 nonce)
KO_CHALLENGE_WORDS: List[str] = [
    "화랑", "충무", "을지", "광개토", "태극", "필승", "단결", "백호",
    "청룡", "맹호", "독수리", "진격", "수호", "방패", "성곽", "망루",
    "초병", "북극성", "칠성", "무궁화", "솔방울", "청송", "바위", "번개",
    "천둥", "돌풍", "파도", "철벽", "금강", "산맥", "새벽", "여명",
    "횃불", "신호탄", "나침반", "별빛", "은하수", "봉수대", "관문", "성문",
    "용맹", "결의", "신뢰", "충성", "명예", "투혼", "필사", "수색",
    "정찰", "경계", "안보", "철통", "반석", "대들보", "주춧돌", "깃발",
    "장검", "화살", "활시위", "성화", "태양", "은빛", "옥새", "청명",
]

KO_RESPONSE_WORDS: List[str] = [
    "백두산", "한라산", "독도", "압록강", "금강산", "동해", "태백산", "설악산",
    "지리산", "소백산", "두만강", "낙동강", "한강", "섬진강", "마라도", "울릉도",
    "남산", "북한산", "계룡산", "속리산", "내장산", "덕유산", "오대산", "치악산",
    "월악산", "가야산", "주왕산", "변산", "무등산", "다도해", "서해", "남해",
    "강화도", "거제도", "통영", "안동", "경주", "부여", "공주", "평창",
    "춘천", "속초", "여수", "포항", "울산", "창원", "진해", "수원화성",
    "첨성대", "불국사", "해인사", "팔만대장경", "청자", "백자", "훈민정음", "측우기",
    "거북선", "비격진천뢰", "세종", "이순신", "강감찬", "김유신", "안중근", "윤봉길",
]

EN_CHALLENGE_WORDS: List[str] = [
    "VANGUARD", "SENTINEL", "BASTION", "CITADEL", "ALPHA", "VICTORY", "UNITY", "AEGIS",
    "FALCON", "GRIFFIN", "KESTREL", "RANGER", "WARDEN", "OUTPOST", "PARAPET", "WATCHTOWER",
    "BULWARK", "RAMPART", "IRONCLAD", "KEYSTONE", "BEACON", "COMPASS", "NORTHSTAR", "ORION",
    "SOLSTICE", "EQUINOX", "TORCH", "IGNITION", "THUNDER", "TEMPEST", "GALE", "ANVIL",
    "FORGE", "SHIELD", "TRIDENT", "JAVELIN", "ARROW", "BOWSTRING", "LONGBOW", "SPARTAN",
    "TITAN", "ATLAS", "VALKYRIE", "PHOENIX", "COBRA", "PANTHER", "WOLFHOUND", "MAVERICK",
    "GUARDIAN", "OVERWATCH", "REDLINE", "CHECKPOINT", "GARRISON", "PALISADE", "MONOLITH", "PINNACLE",
    "VALOR", "RESOLVE", "LOYALTY", "HONOR", "STEADFAST", "VIGILANT", "ZENITH", "DAWNBREAK",
]

EN_RESPONSE_WORDS: List[str] = [
    "GRANITE", "SUMMIT", "HARBOR", "RIVER", "DIAMOND", "HORIZON", "RIDGELINE", "GLACIER",
    "SEQUOIA", "CANYON", "FJORD", "VALLEY", "PLATEAU", "VOLCANO", "CASCADE", "ESTUARY",
    "REDWOOD", "BASALT", "OBSIDIAN", "QUARTZ", "SAPPHIRE", "EMERALD", "COBALT", "PLATINUM",
    "TITANIUM", "TUNGSTEN", "SILVER", "COPPER", "AMBER", "CEDAR", "CYPRESS", "MAPLE",
    "EVERGREEN", "ALPINE", "TUNDRA", "PRAIRIE", "SAVANNA", "PENINSULA", "ARCHIPELAGO", "STRAIT",
    "ATOLL", "LAGOON", "REEF", "LIGHTHOUSE", "BREAKWATER", "PIER", "ANCHOR", "HARBORMASTER",
    "CALDERA", "CREST", "TIMBERLINE", "WATERSHED", "GLADE", "MEADOW", "FOOTHILL", "BLUFF",
    "HEADLAND", "CAPE", "BAYOU", "DELTA", "GEYSER", "CRAG", "MESA", "MONUMENT",
]


class GuardhouseRateLimitError(ValueError):
    """Raised when a client IP exceeds allowed cumulative failed Guardhouse attempts."""


class GuardhouseManager:
    """Manages CSPRNG daily challenge-response (문어/답어) and pending checkpoints."""

    def __init__(
        self,
        initial_index: Optional[int] = None,
        max_global_failures: int = 5,
        rate_limit_window_seconds: int = 300,
    ) -> None:
        self._csprng_mode = initial_index is None
        self.max_global_failures = max(1, int(max_global_failures))
        self.rate_limit_window_seconds = max(10, int(rate_limit_window_seconds))
        self._source_failures: Dict[str, Deque[float]] = {}

        if initial_index is None:
            self._pool_index = 0
            c_ko, r_ko, c_en, r_en = self._pick_csprng_pair()
        else:
            self._pool_index = initial_index % len(MILITARY_CHALLENGE_POOL)
            c_ko, r_ko = MILITARY_CHALLENGE_POOL[self._pool_index]
            c_en, r_en = MILITARY_CHALLENGE_POOL_EN[self._pool_index]

        self._challenge_word: str = c_ko
        self._response_word_hq_only: str = r_ko
        self._challenge_word_en: str = c_en
        self._response_word_en_hq_only: str = r_en
        self._salt: str = secrets.token_hex(16)
        self._response_hash: str = self._hash_response(r_ko, self._salt)
        self._response_hash_en: str = self._hash_response(r_en, self._salt)
        self._date_key: str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self._challenges: Dict[str, GuardhouseChallenge] = {}
        self._challenge_order: List[str] = []

    @staticmethod
    def _pick_csprng_pair() -> Tuple[str, str, str, str]:
        nonce = f"{secrets.randbelow(90) + 10}"
        c_ko = secrets.choice(KO_CHALLENGE_WORDS)
        r_ko = f"{secrets.choice(KO_RESPONSE_WORDS)}-{nonce}"
        c_en = secrets.choice(EN_CHALLENGE_WORDS)
        r_en = f"{secrets.choice(EN_RESPONSE_WORDS)}-{nonce}"
        return c_ko, r_ko, c_en, r_en

    @property
    def pool_size(self) -> int:
        """Total effective response space per language."""
        if self._csprng_mode:
            return len(EN_CHALLENGE_WORDS) * len(EN_RESPONSE_WORDS) * 90
        return len(MILITARY_CHALLENGE_POOL)

    @property
    def entropy_bits(self) -> float:
        return round(math.log2(max(2, self.pool_size)), 2)

    @staticmethod
    def _hash_response(answer: str, salt: str) -> str:
        normalized = answer.strip().lower()
        return hashlib.sha256(f"{salt}:{normalized}".encode("utf-8")).hexdigest()

    def get_public_brief(self, lang: str = "ko") -> Dict[str, object]:
        """Return safe Guardhouse metadata WITHOUT plaintext response_word."""
        is_en = str(lang).lower().startswith("en")
        return {
            "date_key": self._date_key,
            "challenge_word": self._challenge_word_en if is_en else self._challenge_word,
            "response_redacted": True,
            "csprng_enabled": self._csprng_mode,
            "pool_size": self.pool_size,
            "entropy_bits": self.entropy_bits,
            "rule_ko": (
                "When challenged at the Guardhouse, enter today's off-host response word to resume work in 3s; "
                "3 wrong guesses lock out the intruder and cut NAS SMB immediately."
                if is_en
                else "수하 발동 시 오늘의 답어를 입력하면 3초 만에 작업이 재개되며, "
                "3회 오답 시 AI 침입자로 확정해 NAS 공유 연결을 즉시 차단합니다."
            ),
        }

    def get_commander_secret_brief(self, lang: str = "ko") -> Dict[str, object]:
        """Return full brief INCLUDING plaintext response_word (for authenticated HQ endpoints ONLY)."""
        base = self.get_public_brief(lang=lang)
        is_en = str(lang).lower().startswith("en")
        return {
            **base,
            "response_redacted": False,
            "response_word": self._response_word_en_hq_only if is_en else self._response_word_hq_only,
        }

    def get_commander_brief(
        self, lang: str = "ko", include_secret: bool = False
    ) -> Dict[str, object]:
        """Safe default returns public brief (zero response_word leak unless include_secret=True)."""
        if include_secret:
            return self.get_commander_secret_brief(lang=lang)
        return self.get_public_brief(lang=lang)

    def rotate_challenge(
        self,
        custom_challenge: Optional[str] = None,
        custom_response: Optional[str] = None,
    ) -> Dict[str, object]:
        """Rotate to a fresh CSPRNG daily military challenge pair or set a custom pair."""
        if custom_challenge and custom_response:
            self._challenge_word = custom_challenge.strip()
            self._response_word_hq_only = custom_response.strip()
            self._challenge_word_en = self._challenge_word
            self._response_word_en_hq_only = self._response_word_hq_only
        elif self._csprng_mode:
            for _ in range(8):
                c_ko, r_ko, c_en, r_en = self._pick_csprng_pair()
                if (
                    c_ko != self._challenge_word
                    and r_ko != self._response_word_hq_only
                    and c_en != self._challenge_word_en
                    and r_en != self._response_word_en_hq_only
                ):
                    break
            self._challenge_word = c_ko
            self._response_word_hq_only = r_ko
            self._challenge_word_en = c_en
            self._response_word_en_hq_only = r_en
        else:
            self._pool_index = (self._pool_index + 1) % len(MILITARY_CHALLENGE_POOL)
            c_word, r_word = MILITARY_CHALLENGE_POOL[self._pool_index]
            c_word_en, r_word_en = MILITARY_CHALLENGE_POOL_EN[self._pool_index]
            self._challenge_word = c_word
            self._response_word_hq_only = r_word
            self._challenge_word_en = c_word_en
            self._response_word_en_hq_only = r_word_en

        self._salt = secrets.token_hex(16)
        self._response_hash = self._hash_response(self._response_word_hq_only, self._salt)
        self._response_hash_en = self._hash_response(
            self._response_word_en_hq_only, self._salt
        )
        self._date_key = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return self.get_public_brief()

    def ensure_daily_rotation(
        self, today_key: Optional[str] = None
    ) -> Tuple[bool, Dict[str, object]]:
        """Auto-rotate the daily challenge-response pair when the UTC date changes."""
        today = today_key or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if today != self._date_key:
            self.rotate_challenge()
            self._date_key = today
            return True, self.get_public_brief()
        return False, self.get_public_brief()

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

    def check_source_rate_limit(self, source_ip: Optional[str]) -> None:
        if not source_ip:
            return
        now = time.time()
        q = self._source_failures.get(source_ip)
        if not q:
            return
        while q and (now - q[0]) > self.rate_limit_window_seconds:
            q.popleft()
        if len(q) >= self.max_global_failures:
            raise GuardhouseRateLimitError(
                f"Guardhouse brute-force rate limit exceeded for {source_ip}"
            )

    def verify_answer(
        self,
        challenge_id: str,
        answer: str,
        source_ip: Optional[str] = None,
    ) -> Tuple[GuardhouseChallenge, bool, bool]:
        """Verify submitted response word against salted SHA-256 digest.

        Returns (updated_challenge, passed, newly_locked_out).
        Raises GuardhouseRateLimitError if source_ip exceeds global failure limit.
        """
        self.check_source_rate_limit(source_ip)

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
            if source_ip:
                self._source_failures.pop(source_ip, None)
            updated = existing.model_copy(update={"status": "passed"})
            self._challenges[challenge_id] = updated
            return updated, True, False

        if source_ip:
            now = time.time()
            q = self._source_failures.setdefault(source_ip, deque())
            q.append(now)
            while q and (now - q[0]) > self.rate_limit_window_seconds:
                q.popleft()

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
