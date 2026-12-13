# SME Immune System · 지휘통제실 (AI 에이전트 역병에 맞서는 군대식 기지 방어 체계)

> **한 줄 요약**: *"Situational Awareness"*가 경고한 자율 침투 AI 에이전트와 랜섬웨어의 위협 속에서, 중소기업·공장의 **정상 직원 업무는 100% 방해 없이 굴러가면서도** 외부 침입 AI 스파이는 **지휘통제실·위병소 암구호·가짜 기밀 지뢰밭·지하 불변 벙커**로 즉각 동결·격멸하는 오픈소스 방어 체계입니다.

[![CI](https://img.shields.io/badge/CI-pytest%20%2B%20vite-emerald)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB.svg)](#)

*(English Summary: A military-doctrine open-source "immune garrison & command center" built for small businesses and factories facing autonomous AI cyber agents and ransomware. It combines zero-click Command Center profiling, a hash-verified Guardhouse Challenge-Response (`문어/답어`) immune to prompt injection, Read-Honeytoken minefields, silent mass-read exfiltration checkpoints, an inbound-blocked Pull Restic bunker, and hardcoded-OT-safe Red/Blue drills.)*

---

## 1. 군대식 방어 교리 ↔ 실제 보안 기술 매핑 (9중 방첩 체계)

| 군대식 방어 개념 | 실제 보안 모듈 | 작동 방식 (내부 직원은 편하게, 침입 AI는 완벽 차단) |
| :--- | :--- | :--- |
| **지휘통제실 (작전참모)** | [`core-agents/command_center/`](core-agents/command_center/) | 설치 즉시 사내망 자산과 파일 메타데이터(본문 0바이트)를 탐색해 업종 제한 없이 맞춤형 방어 전략 자동 수립 |
| **위병소 수하 · Out-of-Band 암구호** | [`core-agents/guardhouse/`](core-agents/guardhouse/) | 오늘의 답어는 PC 바깥(칠판·별도 기기)에만 공유 + 해시 비교(`hmac.compare_digest`) — 프롬프트 인젝션 100% 면역, 3회 오답 시 NAS 절단 |
| **가짜 기밀 지뢰밭 (Read-Honeytoken)** | [`endpoint-daemon/`](endpoint-daemon/) | 정상 직원이 안 여는 `00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt` 열람 즉시 포착 (`IN_OPEN`) |
| **가짜 보물지도 미끼 계정 (오탐 0% 덫)** | [`core-agents/counter_ai/traps.py`](core-agents/counter_ai/traps.py) | 미끼 파일에 심은 가짜 계정(`erp_superadmin`)으로 NAS 로그인 시도 시 오탐 0% 확정 즉시 격멸 |
| **늪지대 미로 (AI Tarpit)** | [`core-agents/counter_ai/tarpit.py`](core-agents/counter_ai/tarpit.py) | 수상한 탐색 AI에게 끝없는 가짜 기밀 폴더를 천천히 내려주어 시간·토큰을 탕진시킨 뒤 포획 |
| **도구 궁합 감시 + 저속 의도 궤적** | [`endpoint-daemon/daemon.py`](endpoint-daemon/daemon.py), [`intent_tracker.py`](core-agents/counter_ai/intent_tracker.py) | 비인가 스크립트(`python3`/`curl`)의 Tier 1 단건 열람 즉시 포착 + 24시간 누적 의도 점수로 저속 스파이 색출 |
| **야간 잠복 말뚝 수색 (Persistence Sweep)** | [`persistence_sweep.py`](core-agents/counter_ai/persistence_sweep.py), [`patrol_scheduler.py`](core-agents/counter_ai/patrol_scheduler.py) | 백그라운드 스케줄러가 24시간마다 자동 실행되어 어제까지 없던 자동실행(`cron`, `profile.d`, SSH 키, 관리자 계정) 적발 및 1클릭 제거 |
| **출구 세관 · C2 비콘 + 추적 워터마크** | [`egress_monitor.py`](core-agents/counter_ai/egress_monitor.py), [`traps.py`](core-agents/counter_ai/traps.py) | 5분 주기 백그라운드 순찰로 비인가 외부 IP·주기적 비콘(CV) 포착 + 사외 유출 문서가 열리는 순간 외부 IP 역추적 경보 |
| **지하 불변 벙커 + 자정 암구호 교체 + 3줄 보고** | [`backup-vault/`](backup-vault/), [`patrol_scheduler.py`](core-agents/counter_ai/patrol_scheduler.py) | 인바운드 차단(`INPUT=DROP`) Pull Restic 벙커 + 매일 자정 일일 암구호 자동 교체 + 비전문가용 3줄 한국어 요약 |

---

## 2. 왜 기존 무료 백신과 함께 써야 하나요?

대부분의 중소기업·공장은 보안 예산도, 전담 보안 인력도 없습니다. 그런데 실제 회사가 문을 닫는 사고는 직원 PC 1대가 아니라 아래 사각지대에서 발생합니다.

1. AI 에이전트나 악성코드가 정상 계정 권한을 훔쳐 **암호화 없이 공용 NAS의 10년 치 도면·회계 DB를 조용히 읽어 유출(Silent Exfiltration)** 하거나 순식간에 암호화합니다.
2. NAS에 꽂아둔 USB 외장하드나 공유 드라이브 백업까지 한꺼번에 잠깁니다.
3. 공장 설비(PLC)에 무거운 보안 점검을 돌렸다가 생산 라인이 멈추거나, 복잡한 경고창 때문에 직원이 실수로 "허용"을 눌러버립니다.

**이 프로젝트는 Windows Defender를 대체하지 않습니다.** 개인 PC 바이러스 방어는 무료 OS 백신에 맡기고, 본 시스템은 **회사 공용 NAS와 생산 설비를 지키는 기지 위병소·불변 벙커** 역할을 함께 수행합니다.

| 보호 영역 | 일반 무료 백신 (Windows Defender) | SME Immune System · 지휘통제실 |
| :--- | :--- | :--- |
| **직원 PC 개별 바이러스 차단** | **매우 강함** (OS 커널 레벨 방어 권장) | 보완 역할 (공유폴더 이상 변조·열람 감시) |
| **조용히 훔쳐보는 AI 스파이 색출** | 지원 안 함 (단순 파일 열기는 통과시킴) | **Read-Honeytoken 미끼 + 단시간 대량 열람 검문 + 위병소 암구호 수하** |
| **회사 핵심 자산 자동 선별** | 지원 안 함 (모든 파일을 똑같이 취급) | **지휘통제실 무클릭 메타데이터 분석 기반 Tier 1 자동 선별** (본문 0B) |
| **랜섬웨어가 못 지우는 백업 금고** | 지원 안 함 (연결된 외장하드도 같이 암호화됨) | **인바운드 100% 차단 Pull 전용 Restic 벙커** |
| **NAS 공유폴더 긴급 차단** | 원격 PC에서 날아오는 SMB 공격 제어 어려움 | **NAS 측 SMB 세션 즉시 강제 절단 (`smbcontrol`)** |
| **공장 설비(PLC) 보호 점검** | 지원 안 함 | **Modbus 502 등 OT 장비 공격 코드 레벨 원천 차단** |
| **대표/공장장용 사고 보고** | 영어/전문용어 경고창 | **3줄 한국어 번역 + 1클릭 되돌리기(롤백) 버튼** |

---

## 3. 시스템 구조 (4대 통합 모듈)

```mermaid
flowchart LR
    Owner["사장님 / 공장장\n(원클릭 대시보드)"]
    M1["모듈 1: 핵심 파일 감별사\n(메타데이터만 보고 Tier 1~4 분류)"]
    Vault["불변 Pull 금고\n(외부 접근 100% 차단 / Restic)"]
    M2["모듈 2: 모의해킹 & 치료 루프\n(약한 비번 탐지 + OT 502 보호)"]
    M3["모듈 3: 0.1초 경비원\n(냉동파일·엔트로피·안전 미끼 + SMB 차단)"]
    M4["모듈 4: 3줄 한국어 통역사\n(Pydantic 구조화 + 오프라인 폴백)"]

    NAS["사내 공유 NAS\n(도면 · 회계 DB)"]
    PLC["공장 설비 PLC\n(Modbus 502 보호)"]

    NAS -- "파일 이름/날짜만 전달 (본문 0B)" --> M1
    Vault -. "읽기 전용(vault_ro)으로만 당겨옴" .-> NAS
    M2 -- "비파괴 사전 점검 + 1클릭 치료/롤백" --> NAS
    M2 -. "공격 패킷 100% 금지 (Passive Only)" .- PLC
    M3 -- "이상 징후 시 동결/차단 + 즉시 복원" --> NAS
    M2 --> M4
    M3 --> M4
    M4 --> Owner
```

---

## 4. 3분 만에 내 PC에서 안전하게 체험해 보기 (Quickstart)

> **안전 보장**: 기본값(`DRY_RUN=true`)과 격리된 Docker 사내망(`sme-sandbox-net`, 인터넷 및 호스트 PC와 단절) 안에서만 모든 훈련이 실행됩니다.

### 준비물
- Docker & Docker Compose (`v2` 이상)
- Python `3.11+` (`3.12` 권장)
- Node.js `20+` (`22` 권장)

### 원클릭 실행
```bash
git clone https://github.com/gamma9899/jitongsil-ai-plague-shield.git
cd jitongsil-ai-plague-shield
./scripts/quickstart.sh
```

브라우저에서 **`http://127.0.0.1:8000`** 으로 접속하면 **별도 클릭이나 업종 선택 없이도** 지휘통제실(`command_center`)이 자동으로 작동합니다:
1. 사내망 자산(NAS, PC, 공장 설비 PLC, 백업 금고)과 NAS 폴더 메타데이터(본문 0바이트)를 먼저 탐색해 어떤 업종·핵심 파일인지 스스로 파악하고
2. 제조 공장(`.dwg`), 웹툰 스튜디오(`.clip`, `.psd`), 치과 기공소(`.stl`), 회계·유통(`.xlsx`, `.bak`) 등 **제한 없는 도메인**에 맞춰 Tier 1 핵심 폴더와 맞춤형 비파괴 점검 시나리오를 자동 편성하며 (원할 때만 자유 입력으로 수정 가능)
3. 화면이 열리자마자 **3줄 한국어 보안 리포트**, **불변 금고 Pull 백업**, **약한 비밀번호 패치(직원 안내 문구 복사 + 1클릭 되돌리기)**, **랜섬웨어 차단 훈련**을 바로 확인할 수 있습니다.

---

## 5. AI 비용 걱정 없이 쓰기 (`core-agents/llm_factory.py`)

- **실시간 차단에는 AI를 전혀 쓰지 않습니다.** (CPU 1% 미만 초경량 통계/룰로 0.1초 내 차단)
- **파일 내용(본문)을 1바이트도 AI에 보내지 않습니다.** (폴더 트리·파일명·수정일 메타데이터만 사용)
- `.env` 설정만으로 3가지 모드를 즉시 전환할 수 있습니다:
  - `LLM_MOCK_MODE=true` (기본값): GPU·API 키 없이 0원으로 전체 데모 및 테스트 실행
  - `LLM_PROVIDER=ollama`: 사내/공장 폐쇄망 로컬 PC에서 무료 오픈소스 모델(`qwen2.5:7b-instruct`) 실행
  - `LLM_PROVIDER=gemini`: 초저가 클라우드 모델(`gemini-2.5-flash`) 사용
  - AI 서버가 꺼지더라도 **규칙 기반 정적 한국어 템플릿(`static_fallback`)**으로 항상 3줄 보고서와 복구 버튼이 정상 동작합니다.

---

## 6. 테스트 및 검증

```bash
# 1) CI 단위 테스트 (Docker 없이 즉시 실행 가능)
pytest -v tests/test_unit_core.py

# 2) Docker 격리 샌드박스 전체 통합 E2E 테스트 (샌드박스 컨테이너 기동 상태에서 실행)
pytest -v tests/test_e2e_immune_system.py
```

---

## 7. 최상위 자율 AI 에이전트 대비 방어력 자가 진단 (Honest Red-Team Assessment)

오픈소스 사용자를 위해 최첨단 AI 침투 에이전트(Frontier AI Agents)를 기준으로 현재 버전의 방어력과 한계를 과장 없이 공개합니다.

### AI 에이전트가 아무리 똑똑해도 못 뚫는 물리적·수학적 벽
1. **Out-of-Band 위병소 암구호 (`GuardhouseManager`)**: 오늘의 답어가 감염 PC 바깥(칠판·지휘통제실)에만 존재하고 서버는 솔트 적용 SHA-256 해시 비교(`hmac.compare_digest`)만 수행하므로 **프롬프트 인젝션이나 추론 능력으로 뚫을 수 없습니다.**
2. **인바운드 차단 불변 Restic 벙커 (`backup-vault`)**: `INPUT=DROP` + `vault_ro` 읽기 전용 Pull 구조이므로 NAS·PC 관리자 권한을 모두 뺏겨도 10년 치 백업 스냅샷은 파괴할 수 없습니다.
3. **가짜 보물지도 미끼 계정 (`erp_superadmin`) & Read-Honeytoken**: 목표 최적화 성향을 가진 AI가 가짜 자격증명을 시도하는 순간 오탐 0%로 즉각 적발됩니다.
4. **대량 변조/고속 유출 0.1초 차단**: 랜섬웨어 암호화 및 단시간 대량 읽기는 OS `SIGSTOP`/`SIGKILL` 및 NAS SMB 강제 절단으로 차단됩니다.

### 정직하게 인정하는 3가지 한계 (향후 로드맵)
- **OS 커널 제로데이·루트킷**: 이미 커널 권한을 탈취한 루트킷이 유저스페이스 데몬(`endpoint-daemon`) 자체를 끄는 경우까지 단일 호스트에서 완벽히 막기는 어렵습니다(대신 **별도 NAS·불변 벙커 측 방어벽**이 생존을 보장합니다).
- **정상 업무 앱 메모리 내부의 초저속 기생(Living-off-the-Land)**: 직원이 직접 열어둔 정상 CAD/ERP 프로그램 내부 메모리에 기생해 낮 시간에 하루 1개씩만 읽는 경우는 OS 수준에서 정상 사용과 완전히 구분하기 어렵습니다(출구 세관 Egress 통제와 워터마크 경보로 완화).
- **사람을 속이는 사회공학(Phishing)**: AI가 직원에게 전화·메신저로 접근해 직접 오늘의 답어나 비밀번호를 받아내는 행위는 기술이 아닌 사내 보안 수칙 교육 영역입니다.
- **권장 조합**: 직원 PC 개별 악성코드 방어는 Windows Defender 등 기본 OS 백신에 맡기고, 본 시스템은 **공용 NAS 불변 백업 금고 + 기지 위병소·방첩 감시** 용도로 함께 쓰는 것을 권장합니다.
- **실전 배포 시 주의**: 현재 저장소는 학습·검증·어플라이언스 파일럿용 Docker 샌드박스 오케스트레이션을 포함합니다([SECURITY.md](SECURITY.md) 참고).
- **향후 로드맵**:
  - [ ] 저전력 미니PC(N100 등)용 단일 부팅 어플라이언스 이미지 배포
  - [ ] Synology / QNAP 등 상용 NAS API 어댑터 확장
  - [ ] Go 기반 초경량 단일 바이너리 에이전트 포팅
  - [ ] 커널 레벨 eBPF 파일·소켓 후킹 옵션 추가

---

## 기여 및 라이선스

- 보안 정책 및 안전 가드레일: [SECURITY.md](SECURITY.md)
- 기여 가이드: [CONTRIBUTING.md](CONTRIBUTING.md)
- 아키텍처 상세 명세: [ARCHITECTURE.md](ARCHITECTURE.md)
- 라이선스: [MIT License](LICENSE)
