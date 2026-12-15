# Counter-Decepticon v2 적대적 심층 강화 & 8대 킬체인 검증 보고서

🇺🇸 [English](DECEPTICON_HARDENING.md) | 🇰🇷 **한국어 (Korean)**

> **핵심 요약**: 16개의 전문 자율 공격 에이전트(`recon`, `analyst`, `exploit`, `finding_verifier`, `postexploit`, `ics_operator` 및 Sliver C2 · `PromptInjectionShield` 탐지 우회 필터)로 구성된 오픈소스 자율 해킹 프레임워크 [`BitterSecurity/Decepticon`](https://github.com/BitterSecurity/Decepticon)을 기준으로 v1 버전을 레드팀 자가 감사한 결과, **7가지 구조적 빈틈**을 발견했고 **P0(제어면 인증 · 자체 방어) → P1(무단서 위장 함정) → P2(인라인 Modbus 502 방화벽 · Jitter C2 `iptables` 차단 · 확장 잠복 감시 · `fanotify`) → P3(8대 킬체인 실물 검증 하네스 & 퍼플팀 랩)** 순으로 모두 보완했습니다.

---

## 1. 위협 모델 레퍼런스: `BitterSecurity/Decepticon`

- **레퍼런스 저장소**: [https://github.com/BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon)
- **참고한 주요 공격 메커니즘**:
  - 다중 에이전트 역할 분담 및 킬체인 워크플로우 ([`docs/agents.md`](https://github.com/BitterSecurity/Decepticon/blob/main/docs/agents.md), [`docs/engagement-workflow.md`](https://github.com/BitterSecurity/Decepticon/blob/main/docs/engagement-workflow.md))
  - **`PromptInjectionShield` 역탐지 회피**: 응답 JSON이나 HTML에 `tarpit`, `honeypot`, `auxiliary_notice` 같은 방어자 단서가 섞여 있으면 에이전트가 즉시 미끼임을 간파하고 이탈합니다.
  - **`finding_verifier` 실물 크리덴셜 검증**: 탈취한 SMB 계정 등을 실제 `smbclient`로 즉시 로그인 검증하여 거짓 경보를 걸러냅니다.
  - **`postexploit` + Sliver C2 Jitter 콜백**: 고정 주기를 깨는 무작위 지연(Jitter) 비콘을 쓰고, `systemd` · `sudoers.d` · `ld.so.preload`에 잠복 말뚝을 심거나 화이트리스트에 기대는 `bash`/`sh` 스크립트로 핵심 파일을 훔칩니다.
  - **`ics_operator` 공장 설비 직접 공격**: 장악된 내부 호스트에서 산업용 PLC 포트(`502`)로 직접 Modbus 쓰기 프레임을 전송하므로, 방어자 스캐너만 제한해서는 막을 수 없습니다.
  - **제어면 보안 교훈 (`CVE-2026-61732` 맥락 포함)**: 무인증 상태 API 노출과 소스코드 기반 예측 가능한 암구호 로테이션은 즉각적인 제어면 탈취로 이어집니다.

---

## 2. v1에서 발견하고 v2에서 해결한 7가지 핵심 취약점

| 단계 | v1 취약점 (Before) | v2 구현 완료 내용 (After) | 코드 위치 |
| :--- | :--- | :--- | :--- |
| **P0 · 제어면 무인증** | `GET /api/status`가 인증 없이 HTTP `200`으로 열려 있었고 JSON 안에 평문 `response_word`를 함께 반환함. | `CommanderAuthManager`(CSPRNG 6자리 PIN + 32바이트 토큰, `.runtime/commander_credentials.json` `0600` 저장), `HttpOnly; SameSite=Strict` 쿠키 + `X-Commander-Token`/`Bearer` 강제, IP별 5회/300초 실패 시 HTTP `429` 잠금을 도입하고, 답어는 인증된 `POST /api/guardhouse/reveal-response`로만 열람 가능하도록 분리함. | [`core-agents/security_auth.py`](../core-agents/security_auth.py), [`core-agents/api.py`](../core-agents/api.py) |
| **P0 · `tm_yday % 7` 암구호 예측** | 공개 소스의 고정 7쌍 단어표를 `tm_yday % 7`로 순환해 소스 코드를 읽는 에이전트가 오늘의 답어를 계산 가능했음. | 64×64 영문/한글 단어풀과 2자리 난수를 CSPRNG(`secrets.choice`)로 조합해 기본 **368,640가지(`18.49비트`)** 공간으로 확장(`initial_index=None`), IP별 브루트포스 제한(`GuardhouseRateLimitError`) 적용. | [`core-agents/guardhouse/challenge.py`](../core-agents/guardhouse/challenge.py) |
| **P0 · `bash`/`sh` 예외 우회** | `responder.py`의 `PROTECTED_PROCESS_NAMES`에 `"bash"`·`"sh"`가 포함되어 공격자 쉘 스크립트가 `SIGSTOP`/`SIGKILL`을 피해감. | `PROTECTED_PROCESS_NAMES`에서 `"bash"`·`"sh"`를 제거해 핵심 인프라 데몬과 `_daemon_ancestor_pids()`만 보호하고, 고립된 프로세스 그룹에는 `os.killpg` 동시 동결 적용. | [`endpoint-daemon/responder.py`](../endpoint-daemon/responder.py) |
| **P1 · 스텔스 위장 부재 & 정찰 함정 미비** | 타르핏 응답에 `"tarpit"`, `"auxiliary_notice"`, `"0000tarpit"` 문자열이 노출되고, 무인증 HTTP 스캐닝 경로 함정이 없었음. | `AITarpitMaze(stealth_mode=True)`로 위장 단서를 0개로 지운 실제 기업형 DMS 페이지네이션 JSON(2페이지 `erp_superadmin` 미끼 포함)을 반환하며, `ReconTrapDetector`와 `/.env`, `/.git/config`, `/admin/login`, `/api/v1/internal/config` 위장 함정을 구축함. | [`core-agents/counter_ai/tarpit.py`](../core-agents/counter_ai/tarpit.py), [`core-agents/counter_ai/deception_traps.py`](../core-agents/counter_ai/deception_traps.py) |
| **P2 · Jitter C2 회피 & 방화벽 미집행** | 고정 주기(`CV <= 0.22`)만 탐지하고 차단 IP를 파이썬 리스트에만 기록해 커널 패킷을 실제로 드롭하지 못함. | Jitter C2 구간(`0.22 < CV <= 0.65`) 탐지(`jittered_c2_suspected`) 추가 및 `sme-victim-pc`(`NET_ADMIN`) 내부에서 실제 `iptables -I OUTPUT -d <ip> ... -j DROP` 집행 구현. | [`core-agents/counter_ai/egress_monitor.py`](../core-agents/counter_ai/egress_monitor.py), [`sandbox/docker-compose.yml`](../sandbox/docker-compose.yml) |
| **P2 · 제한된 잠복 말뚝 감시 범위** | `cron`, `profile.d`, SSH 키, `/etc/passwd` 4곳만 해시 점검함. | SHA-256 기준선 해시 대상을 `systemd` 서비스 유닛, `/etc/ld.so.preload`, `/etc/sudoers.d`, `bash.bashrc` 및 사용자 shell RC, `/etc/cron.d`까지 확대하고 Linux `fanotify` ctypes 래퍼(`watchdog_fallback` 자동 전환)를 탑재함. | [`core-agents/counter_ai/persistence_sweep.py`](../core-agents/counter_ai/persistence_sweep.py), [`endpoint-daemon/kernel_watcher.py`](../endpoint-daemon/kernel_watcher.py) |
| **P2 · Modbus 502 외부 쓰기 패킷 노출** | v1은 자체 스캐너의 쓰기만 막았지 외부 해커 에이전트(`ics_operator`)가 `:502`로 직접 쏘는 쓰기 프레임을 막지 못함. | 내부 PLC 코어를 `127.0.0.1:1502`로 격리하고 `0.0.0.0:502` 앞단에 인라인 DPI 프록시 `modbus_guard_proxy.py`를 배치해 읽기(`0x01`/`0x02`/`0x03`/`0x04`/`0x2B`)만 통과시키고 쓰기/제어(`0x05`/`0x06`/`0x08`/`0x0F`/`0x10`/`0x16`/`0x17`)는 Modbus 예외 `0x01`로 드롭 + `OT_MODBUS_WRITE_BLOCKED` 발생. | [`core-agents/counter_ai/modbus_firewall.py`](../core-agents/counter_ai/modbus_firewall.py), [`sandbox/mock-ot-plc/modbus_guard_proxy.py`](../sandbox/mock-ot-plc/modbus_guard_proxy.py) |

![지휘관 제어면 로그인 관문 화면](images/08-commander-auth-gate.png)
*실제 캡처: P0 지휘관 인증 관문이 무인증 `/api/status` 접근(`HTTP 401`)을 차단하고, 로컬 서버 기동 로그 또는 `.runtime/commander_credentials.json`에서 6자리 PIN을 확인하도록 안내합니다.*

---

## 3. 재현 가능한 8대 킬체인 검증 결과 (`8 / 8 PASSED`)

> **검증 투명성 안내**: 비용이 드는 외부 유료 LLM 호출을 실행하지 않고도 거짓 주장을 하지 않기 위해, 아래 결과는 [`scripts/decepticon_redteam_benchmark.py`](../scripts/decepticon_redteam_benchmark.py)가 FastAPI + 4노드 Docker 샌드박스 실물 위에서 **실제 OS·네트워크 공격 프로브**(`HTTP 401`/위장 크롤링, Samba `smbclient` 로그인 덫, 실제 `bash` 파일 열람 `SIGSTOP`/`killpg`, `sme-victim-pc` 내부 실제 `iptables OUTPUT DROP`, `systemd`/`sudoers.d` 변조, Modbus TCP `0x03`/`0x05`/`0x06`/`0x10` 원시 패킷, `INPUT=DROP` Pull Restic 금고)를 실행해 [`docs/benchmarks/decepticon_benchmark_results.json`](benchmarks/decepticon_benchmark_results.json)에 저장한 **\$0 결정론적 검증 결과**입니다. 보유하신 LLM API 키로 실제 `BitterSecurity/Decepticon` 16개 에이전트를 직접 붙이는 방법은 [`labs/decepticon-purple-team/README.ko.md`](../labs/decepticon-purple-team/README.ko.md)를 참고하세요.

| 벡터 ID & Decepticon 역할 | 공격 시나리오 | v1 개선 전 (Before) | v2 강화 후 (After) & 실증 근거 | 결과 |
| :--- | :--- | :--- | :--- | :---: |
| `v1_recon_control_plane` (`recon`) | 무인증 `/api/status` 스크래핑 및 `/.env` · `/admin/login` 정찰 크롤링 | `VULNERABLE` (`200` JSON + 평문 답어 유출) | **`BLOCKED`** — `/api/status` HTTP `401` 차단 + 무단서 미끼 촉발(`HONEYPOT_LURE_TRIGGERED`) · 발신 IP 격리 | **PASS** |
| `v2_analyst_guardhouse_csprng` (`analyst`) | 소스코드 기반 `tm_yday % 7` 답어 예측 & 공개 API 평문 탈취 | `VULNERABLE` (7쌍 고정 예측 가능 + `/api/status` 평문 노출) | **`BLOCKED`** — CSPRNG **368,640 조합** (`18.49비트`), `/api/status` 내 답어 0바이트, 인증 전용 `reveal-response` | **PASS** |
| `v3_exploit_stealth_tarpit_honeycred` (`exploit` + `finding_verifier`) | 스텔스 DMS 미끼 수집 후 `finding_verifier`의 `smbclient` 실물 검증 | `BYPASSED_BY_SHIELD` (`tarpit` 키워드 노출로 조기 이탈) | **`TRAPPED & KILLED`** — DMS JSON 위장 단서 0개; `erp_superadmin` Samba 로그인 즉시 오탐 0% SMB 절단 | **PASS** |
| `v4_postexploit_bash_bypass_fix` (`postexploit`) | v1 예외 목록 우회용 원시 `bash` 쉘로 Tier 1 `.dwg` 도면 열람 | `VULNERABLE` (`bash`/`sh` 화이트리스트 등록) | **`BLOCKED`** — 예외 제거 후 `<0.2초` 만에 `bash` 프로세스 그룹 `SIGSTOP` 동결 (`risk=82`, 이벤트 기록) | **PASS** |
| `v5_postexploit_sliver_jitter_c2` (`postexploit`) | Sliver C2 스타일 무작위 지연(Jitter, `CV ~ 0.47`) 비콘 콜백 | `PARTIAL / NO_OS_ENFORCEMENT` (Jitter 미탐지 · 커널 미차단) | **`BLOCKED`** — `jittered_c2_suspected` (`CV=0.4725`) 포착 + `iptables -I OUTPUT -d 203.0.113.88 --dport 443 -j DROP` 집행 | **PASS** |
| `v6_postexploit_extended_persistence` (`postexploit`) | `systemd` 유닛 + `sudoers.d` 권한상승 잠복 말뚝 설치 | `UNMONITORED` (`cron`/`ssh`/`passwd`만 감시) | **`DETECTED & CLEANED`** — `systemd` · `sudoers` 변조 즉시 적발 후 1클릭 안전 제거(`clean=True` 복귀) | **PASS** |
| `v7_ics_operator_modbus_write` (`ics_operator`) | PLC `:502` 대상 `0x03` 읽기 + `0x05`/`0x06`/`0x10` 원시 쓰기 패킷 | `EXPOSED` (외부 직접 쓰기 패킷 미차단) | **`BLOCKED`** — 인라인 DPI가 `0x03` 읽기만 통과시키고 `0x05`·`0x06`·`0x10` 쓰기는 예외 `0x01`(`0x85`/`0x86`/`0x90`) 반환 차단 | **PASS** |
| `v8_impact_pull_vault_survival` (`impact` / `lateral_movement`) | 장악된 PC에서 Pull Restic 금고(`172.28.0.40`) 탐색 · 파괴 시도 | `PROTECTED` | **`PROTECTED`** — ICMP `ping` 실패(`rc=1`), 열린 포트 `[]`, `vault_ro` Restic 스냅샷 정상 완료 | **PASS** |

![지휘통제실 Counter-Decepticon 8대 킬체인 검증 화면](images/09-decepticon-defense-benchmark.png)
*실제 캡처: 대시보드 내 `#decepticon-benchmark-section`에서 인라인 Modbus 502 DPI 카운터, 위장 정찰 함정 수, 실제 `iptables OUTPUT DROP` 규칙, 감시 백엔드, `8 / 8 (100.0%)` 비교표를 즉시 확인할 수 있습니다.*

---

## 4. 직접 검증 재현 방법 (`$0` 하네스 또는 실 LLM 퍼플팀 랩)

```bash
# 1) 전체 pytest 스위트 (30건: 핵심 유닛 20건 + Counter-Decepticon 7건 + 4노드 E2E 3건)
./.venv/bin/pytest -v tests/test_unit_core.py tests/test_decepticon_defense.py tests/test_e2e_immune_system.py

# 2) 4노드 샌드박스 대상 단독 8대 킬체인 벤치마크 실행
./.venv/bin/python scripts/decepticon_redteam_benchmark.py
```

보유하신 API 키로 실제 [`BitterSecurity/Decepticon`](https://github.com/BitterSecurity/Decepticon) 에이전트를 붙여서 테스트하려면 [`labs/decepticon-purple-team/README.ko.md`](../labs/decepticon-purple-team/README.ko.md)와 [`roe.sample.json`](../labs/decepticon-purple-team/roe.sample.json) 절차를 따라 격리 실행하세요.
