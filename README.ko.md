# SME Immune System · 지휘통제실 (AI 에이전트 역병에 맞서는 군대식 기지 방어 체계)

🇺🇸 [English (Default)](README.md) | 🇰🇷 **한국어**

> **한 줄 요약**: *"Situational Awareness"*가 경고한 자율 침투 AI 에이전트와 랜섬웨어의 위협 속에서, 중소기업·공장의 **정상 직원 업무는 100% 방해 없이 굴러가면서도** 외부 침입 AI 스파이는 **지휘통제실·위병소 암구호·가짜 기밀 지뢰밭·지하 불변 벙커**로 즉각 동결·격멸하는 오픈소스 방어 체계입니다.

[![CI](https://img.shields.io/badge/CI-pytest%20%2B%20vite-emerald)](#7-테스트-및-검증)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB.svg)](#)

*(English Summary: A military-doctrine open-source "immune garrison & command center" built for small businesses and factories facing autonomous AI cyber agents and ransomware. It features zero-click Command Center profiling, a hash-verified Guardhouse Challenge-Response (`문어/답어`) immune to prompt injection, Read-Honeytokens, a 10-item per-item Health & Control Center UI, an inbound-blocked Pull Restic bunker plus a zero-cost NAS-less Local Safe-Zone (`0700` + `0444/0555` + SHA-256) with hardware purchase guidance, and hardcoded OT-safe Red/Blue drills.)*

---

## 목차 (빠른 이동)
1. [이 프로그램은 무엇인가요? (비전문가용 쉬운 소개)](#1-이-프로그램은-무엇인가요)
2. [사전 준비물 (OS별 체크리스트)](#2-사전-준비물-os별-체크리스트)
3. [딱 3단계 초간단 설치 및 실행 방법](#3-딱-3단계-초간단-설치-및-실행-방법)
4. [설치 직후 처음 5분 따라하기 (운용 체크리스트)](#4-설치-직후-처음-5분-따라하기)
5. [설치·운영 상태 점검 & 항목별 제어 대시보드](#5-설치운영-상태-점검--항목별-제어-대시보드)
6. [NAS 없는 사무실 대안 (로컬 불변 보안구역) & 저장소 구매·설치 가이드](#6-nas-없는-사무실-대안-로컬-불변-보안구역--저장소-구매설치-가이드)
7. [군대식 9중 방첩 체계 & 4대 통합 모듈](#7-군대식-9중-방첩-체계--4대-통합-모듈)
8. [AI 비용 0원/최소화 운영 규칙 (`llm_factory.py`)](#8-ai-비용-걱정-없이-쓰기-core-agentsllm_factorypy)
9. [테스트 및 검증](#9-테스트-및-검증)
10. [최상위 자율 AI 에이전트 대비 솔직한 자가 진단 (Honest Red-Team Assessment)](#10-최상위-자율-ai-에이전트-대비-솔직한-자가-진단-honest-red-team-assessment)

---

## 1. 이 프로그램은 무엇인가요?

대부분의 중소기업·공장은 전담 보안 인력도, 수천만 원짜리 보안 관제 장비도 없습니다. 일반 백신(Windows Defender 등)이 **직원 PC 1대의 바이러스**는 잘 막아주지만, 아래 사각지대에서 회사가 하루아침에 마비되는 사고가 반복됩니다.

1. 해킹 AI·랜섬웨어가 정상 계정 권한을 훔쳐 **암호화 없이 공용 NAS의 10년 치 도면·회계 DB를 조용히 읽어 유출**하거나 순식간에 암호화합니다.
2. 공유 드라이브로 연결해 둔 외장하드 백업까지 한꺼번에 잠깁니다.
3. 공장 생산설비(PLC)에 무거운 보안 스캔을 돌렸다가 라인이 멈추거나, 영어 경고창을 직원이 실수로 "허용"해 버립니다.

**이 프로그램은 기존 무료 PC 백신을 버리지 않습니다.** PC 기본 백신과 함께 쓰면서 **사내 공유 폴더·생산 설비·불변 백업 금고를 지키는 '무인 지휘통제실 + 위병소 + 지하 벙커'** 역할을 24시간 수행합니다.

> **절대 안전 설계 3대 원칙**:
> - 모든 모의해킹·차단 훈련은 내 PC를 건드리지 않는 **Docker 격리 가상망(`sme-sandbox-net`)** 과 `DRY_RUN=true` 기본값 안에서만 실행됩니다.
> - 실시간 0.1초 차단 경로에는 AI를 전혀 쓰지 않고 **100% 초경량 규칙/통계 로직**만 사용합니다.
> - AI는 **파일 내용(본문)을 단 1바이트도 읽지 않고** 폴더 이름·확장자·날짜 등 메타데이터만 봅니다.

---

## 2. 사전 준비물 (OS별 체크리스트)

설치 전에 아래 3가지 기본 도구만 컴퓨터에 설치되어 있으면 됩니다. (전부 무료)

| 운영체제 (OS) | Docker 준비 | Python / Node.js 준비 | 권장 사양 |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** | [Docker Desktop](https://www.docker.com/products/docker-desktop/) 설치 후 **WSL 2 백엔드** 켜기 (Docker Desktop 앱 실행 상태 유지) | WSL2(Ubuntu) 터미널 안에 `python3` (`3.11+`), `nodejs` (`20+`), `git` 설치 | RAM 8GB 이상 / 디스크 여유 10GB+ |
| **macOS (Apple Silicon / Intel)** | Docker Desktop for Mac 설치 및 실행 | `brew install python@3.12 node git` | RAM 8GB 이상 / 디스크 여유 10GB+ |
| **Ubuntu / Linux (22.04 / 24.04)** | `docker` + `docker compose` v2 설치 (`sudo usermod -aG docker $USER`) | `sudo apt install python3 python3-venv nodejs npm git` | RAM 4GB 이상 / 디스크 여유 10GB+ |

---

## 3. 설치 및 실행: AI 에이전트에 맡기기 또는 터미널 3줄 설치

### 방법 A — AI 코딩 에이전트에게 설치 맡기기 (프롬프트 1줄 복붙)
**Claude Code, Cursor, Codex, Antigravity, Gemini CLI, Windsurf** 등을 사용 중이라면 아래 문장 1줄만 에이전트에게 붙여넣으세요:

```text
https://github.com/gamma9899/jitongsil-ai-plague-shield.git 저장소를 클론하고 AGENTS.md 안전 절차에 따라 bash scripts/quickstart.sh --check 및 --setup-only로 Docker 격리 샌드박스(DRY_RUN=true, API 비용 0원)를 설치·pytest 검증한 뒤 대시보드를 http://127.0.0.1:8000/?lang=ko 에서 띄워줘.
```

> **검증 가능한 투명한 설치**: 출처 모를 `curl | bash` 스크립트 대신, 에이전트가 공개된 안전 런북([`AGENTS.md`](AGENTS.md))을 읽고 `DRY_RUN=true` · 격리망(`sme-sandbox-net`) 원칙대로 설치·검증합니다.

### 방법 B — 직접 터미널 3줄 설치
터미널(Windows는 **Ubuntu WSL2 터미널**, Mac은 **터미널**)을 열고 아래 3줄만 순서대로 입력하면 설치·빌드·샌드박스 기동·대시보드 실행까지 **원클릭 스크립트**가 한 번에 처리합니다.

```bash
# 1단계: GitHub에서 프로그램 내려받기
git clone https://github.com/gamma9899/jitongsil-ai-plague-shield.git

# 2단계: 프로젝트 폴더로 들어가기
cd jitongsil-ai-plague-shield

# 3단계: 원클릭 자동 점검 · Docker 사내망 구축 · 백신형 대시보드 실행
bash scripts/quickstart.sh
```

> **스크립트가 자동으로 해주는 일**: Python 가상환경(`.venv`) 및 필수 패키지 설치 → 프론트엔드(`dashboard`) 자동 빌드 → Docker 가상 사내망(`victim-nas`, `victim-pc`, `mock-ot-plc`, `backup-vault`) 4대 기동 → 웹 대시보드 API 서버(`http://127.0.0.1:8000`) 실행.  
> *(사전 점검은 `--check`, 서버 실행 없이 설치·빌드만 끝내려면 `--setup-only` 옵션을 사용할 수 있습니다.)*

---

## 4. 설치 직후 처음 5분 따라하기

브라우저 주소창에 **`http://127.0.0.1:8000`** 을 입력해 접속합니다.

1. **자동 파악 기다리기 (약 5초)**: 별도 클릭이나 업종 선택을 하지 않아도 지휘통제실이 자동으로 사내망 장비와 폴더 이름·수정일(본문 0바이트)을 분석해 **핵심 보호 폴더(Tier 1)** 와 맞춤형 방어 전략을 편성합니다.
2. **`🩺 설치·운영 상태 점검 & 항목별 제어` 탭으로 이동**: 상단 메뉴 오른쪽 탭을 눌러 10가지 핵심 방어 항목의 상태를 확인합니다.
3. **`[안전 항목 일괄 자동 조치]` 버튼 클릭**: 아직 초기 실행 전인 백업 금고 첫 스냅샷·잠복 말뚝 기준선·출구 세관 점검 등이 버튼 1번으로 자동 완료되어 **운영 점수 100/100점**을 맞출 수 있습니다.
4. **오늘의 암구호(문어/답어) 현장 공유**: `지휘통제실` 탭으로 돌아와 오늘의 암구호를 확인하고 **PC 안에 파일로 저장하지 말고** 현장 화이트보드·아침 조회 등 PC 바깥 수단으로만 공유합니다.
5. **체험 훈련해 보기 (선택)**: `지휘통제실` 탭 하단 제어바에서 **`랜섬웨어 차단 훈련`** 또는 **`AI 스파이 함정(Read-Honeytoken) 훈련`** 버튼을 눌러 0.1초 자동 차단과 3줄 한국어 요약 보고서를 직접 확인해 보세요.

![지휘통제실 메인 화면 및 무클릭 자율 프로파일링 실행 캡처](docs/images/01-command-center-hero.png)
*▲ 실제 실행 화면: 별도 업종 선택 없이도 NAS 폴더 메타데이터(본문 0B)와 공장 PLC(Modbus 502)를 자동 식별해 맞춤형 진단 전략을 편성한 모습*

![원클릭 면역 제어판 및 대표님용 3줄 한국어 보안 리포트 실행 캡처](docs/images/03-control-panel-and-reports.png)
*▲ 실제 실행 화면: 샌드박스 실전 훈련 제어판과 비전문가용 3줄 한국어 번역 리포트(구멍 자동 치료 버튼 포함)*

---

## 5. 설치·운영 상태 점검 & 항목별 제어 대시보드

설치 후 **“백업 금고가 진짜 막혀 있나?”, “공장 설비 보호는 켜졌나?”, “어제까지 없던 잠복 파일은 없나?”** 를 비전문가도 즉시 확인하고 고칠 수 있는 전용 운영 페이지가 내장되어 있습니다.

- **실시간 운영 점수 (0~100점)** 와 신호등 배지(`정상` / `확인 필요` / `긴급 조치 필요`) 제공
- 모든 항목마다 **“왜 중요한가요?”** 쉬운 한국어 설명 박스 제공
- 전체 자동 조치 버튼(**`[안전 항목 일괄 자동 조치]`**)뿐 아니라 **10대 항목마다 단독 실행되는 1클릭 제어 버튼** 탑재:
  1. 사내망 보호·격리 컨테이너(4개) 가동 점검
  2. 지휘통제실 자율 탐색 및 Tier 1 핵심 폴더 보호 재분석
  3. 불변 Pull 전용 백업 금고(`INPUT=DROP`) 즉시 Restic 스냅샷 실행
  4. 물리 분리 저장소 / NAS 없는 환경 로컬 불변 보안구역(`Safe-Zone`) 생성·SHA-256 검증
  5. 사내 NAS 약한 관리자 비밀번호 차단 (직원 안내 문구 복사 & 1클릭 롤백 지원)
  6. 공장 생산설비(`OT · Modbus 502`) 비파괴 가드레일 상태 재확인
  7. 위병소 일일 암구호 교체 & 대량 유출 검문소 대기 상태 확인
  8. 24시간 무관리 백그라운드 순찰 스케줄러 즉시 1회 순찰
  9. 재부팅 잠복 말뚝(`cron`, `profile.d`, SSH 키, 계정) 기준선 스캔 및 안전 제거
  10. 외부 통신 출구 세관 & C2 비콘 감시 점검

![설치·운영 상태 점검 및 항목별 1클릭 제어 대시보드 실행 캡처](docs/images/04-health-control-center.png)
*▲ 실제 실행 화면: 실시간 운영 점수 배너와 10대 핵심 방어선별 '왜 중요한가요?' 설명 및 1클릭 제어 버튼*

> 📖 **항목별 버튼 상세 설명, 롤백 방법, 문제 해결 FAQ**는 [**설치·운영 상세 가이드 (`docs/OPERATIONS_GUIDE.ko.md`)**](docs/OPERATIONS_GUIDE.ko.md) 에서 전체 카드 캡처와 함께 자세히 확인할 수 있습니다.

---

## 6. NAS 없는 사무실 대안 (로컬 불변 보안구역) & 저장소 구매·설치 가이드

> *"별도 NAS나 백업 서버가 없는 소규모 사무실(PC 1~2대)에서도 방어 수준을 유지할 수 있나요?"*

**네, 가능합니다.** [`core-agents/storage_advisor/`](core-agents/storage_advisor/) 모듈이 PC·서버 환경을 자동 진단해 2단계로 대처합니다.

1. **즉시 무료 대안 — 로컬 불변 보안구역 (`Local Safe-Zone Vault`)**:
   - 전용 NAS가 없어도 기존 PC/서버의 여유 디스크 공간을 활용해 **`0700` 권한 격리 + `0444/0555` 읽기 전용 쓰기 금지 봉인 + SHA-256 매니페스트 위변조 검증**이 적용된 불변 보안구역을 1클릭으로 생성합니다.
   - 일반 사용자 권한의 랜섬웨어나 악성 스크립트가 보안구역 파일을 덮어쓰거나 암호화하려 하면 OS 커널 수준에서 거부됩니다.
2. **맞춤형 저장소 진단 & 예산별 구매·설치 가이드**:
   - 시스템이 **전용 Pull 벙커 부재, 원본과 같은 물리 디스크(`st_dev`) 위험, 여유 공간 3배 미만, PC 3대 이상 분산 환경**을 감지하면 자동으로 **물리 분리 저장소 도입 권장 알림**을 띄워줍니다.
   - **[0원]** 로컬 불변 보안구역 → **[10만 원 이하]** USB 외장하드 2대 주간 교대(Air-Gap) → **[25~35만 원대]** 저전력 Intel N100 미니PC(또는 NAS) 전용 Pull 벙커까지 **구매 후 공유기 연결·고정 IP·방화벽 잠금·대시보드 연동 순서를 단계별로 안내**합니다.
   - 대시보드의 **`[NAS 없는 소규모 사무실 환경 미리보기]`** 토글(또는 `.env`의 `SIMULATE_NO_NAS=true`)을 켜면 NAS 없는 진단과 로컬 보안구역 생성·SHA-256 검증을 바로 확인할 수 있습니다.

![NAS 없는 소규모 사무실 로컬 불변 보안구역 및 물리 저장소 구매 권장 알림 실행 캡처](docs/images/06-nasless-safe-zone-advisor.png)
*▲ 실제 실행 화면: NAS 없는 환경 미리보기(ON) 상태에서 물리 저장소 구매 권장 알림과 로컬 불변 보안구역(0444/0555 봉인 + SHA-256 검증 통과)이 동작하는 모습*

> 📖 **물리 분리 비교표, 알림 발동 기준, 예산별 구매 후 설치 매뉴얼**은 [**저장소 대안 & 구매·설치 가이드 (`docs/STORAGE_GUIDE.ko.md`)**](docs/STORAGE_GUIDE.ko.md) 를 참고하세요.

---

## 7. 군대식 9중 방첩 체계 & 4대 통합 모듈

### 9중 군대식 방첩 교리 매핑

![위병소 일일 암구호 및 대 AI 스파이·장기 잠복 방첩 작전실 실행 캡처](docs/images/02-guardhouse-and-counter-ai.png)
*▲ 실제 실행 화면: Out-of-Band 위병소 암구호(`문어/답어`) 검문소와 6대 AI 방첩 방어망·24시간 자율 순찰(잠복 말뚝 기준선·출구 세관)*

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
| **지하 불변 벙커 + 자정 암구호 교체 + 3줄 보고** | [`backup-vault/`](backup-vault/), [`storage_advisor/`](core-agents/storage_advisor/) | 인바운드 차단(`INPUT=DROP`) Pull Restic 벙커 + NAS 없는 환경용 로컬 불변 보안구역 + 매일 자정 암구호 교체 + 비전문가 3줄 한국어 요약 |

### 4대 통합 모듈 구조

```mermaid
flowchart LR
    Owner["사장님 / 공장장\n(원클릭 대시보드 & 상태 점검 센터)"]
    M1["모듈 1: 핵심 파일 감별사\n(메타데이터만 보고 Tier 1~4 분류)"]
    Vault["불변 Pull 금고 / 로컬 보안구역\n(INPUT=DROP / 0444+SHA256)"]
    M2["모듈 2: 모의해킹 & 치료 루프\n(약한 비번 탐지 + OT 502 보호)"]
    M3["모듈 3: 0.1초 경비원\n(냉동파일·엔트로피·안전 미끼 + SMB 차단)"]
    M4["모듈 4: 3줄 한국어 통역사\n(Pydantic 구조화 + 오프라인 폴백)"]

    NAS["사내 공유 NAS / PC 폴더\n(도면 · 회계 DB)"]
    PLC["공장 설비 PLC\n(Modbus 502 보호)"]

    NAS -- "파일 이름/날짜만 전달 (본문 0B)" --> M1
    Vault -. "읽기 전용 Pull 또는 0444 봉인" .-> NAS
    M2 -- "비파괴 사전 점검 + 1클릭 치료/롤백" --> NAS
    M2 -. "공격 패킷 100% 금지 (Passive Only)" .- PLC
    M3 -- "이상 징후 시 동결/차단 + 즉시 복원" --> NAS
    M2 --> M4
    M3 --> M4
    M4 --> Owner
```

---

## 8. AI 비용 걱정 없이 쓰기 (`core-agents/llm_factory.py`)

- **실시간 차단에는 AI를 전혀 쓰지 않습니다.** (CPU 1% 미만 초경량 통계/룰로 0.1초 내 차단)
- **파일 내용(본문)을 1바이트도 AI에 보내지 않습니다.** (폴더 트리·파일명·수정일 메타데이터만 사용)
- `.env` 설정만으로 3가지 모드를 즉시 전환할 수 있습니다:
  - `LLM_MOCK_MODE=true` (기본값): GPU·API 키 없이 0원으로 전체 데모 및 테스트 실행
  - `LLM_PROVIDER=ollama`: 사내/공장 폐쇄망 로컬 PC에서 무료 오픈소스 모델(`qwen2.5:7b-instruct`) 실행
  - `LLM_PROVIDER=gemini`: 초저가 클라우드 모델(`gemini-2.5-flash`) 사용
  - AI 서버가 꺼지더라도 **규칙 기반 정적 한국어 템플릿(`static_fallback`)** 으로 항상 3줄 보고서와 복구 버튼이 정상 동작합니다.

---

## 9. 테스트 및 검증

```bash
# 1) CI 단위 테스트 (Docker 없이 즉시 실행 가능)
pytest -v tests/test_unit_core.py

# 2) Docker 격리 샌드박스 전체 통합 E2E 테스트 (샌드박스 컨테이너 기동 상태에서 실행)
pytest -v tests/test_e2e_immune_system.py
```

---

## 10. 최상위 자율 AI 에이전트 대비 솔직한 자가 진단 (Honest Red-Team Assessment)

오픈소스 사용자를 위해 최첨단 AI 침투 에이전트(Frontier AI Agents)를 기준으로 현재 버전의 방어력과 한계를 과장 없이 공개합니다.

### AI 에이전트가 아무리 똑똑해도 못 뚫는 물리적·수학적 벽
1. **Out-of-Band 위병소 암구호 (`GuardhouseManager`)**: 오늘의 답어가 감염 PC 바깥(칠판·지휘통제실)에만 존재하고 서버는 솔트 적용 SHA-256 해시 비교(`hmac.compare_digest`)만 수행하므로 **프롬프트 인젝션이나 추론 능력으로 뚫을 수 없습니다.**
2. **인바운드 차단 불변 Restic 벙커 (`backup-vault`) & 로컬 불변 보안구역 (`storage_advisor`)**: `INPUT=DROP` + `vault_ro` Pull 구조(또는 `0700`/`0444/0555` + SHA-256 봉인)로 백업 변조를 차단합니다.
3. **가짜 보물지도 미끼 계정 (`erp_superadmin`) & Read-Honeytoken**: 목표 최적화 성향을 가진 AI가 가짜 자격증명을 시도하는 순간 오탐 0%로 즉각 적발됩니다.
4. **대량 변조/고속 유출 0.1초 차단**: 랜섬웨어 암호화 및 단시간 대량 읽기는 OS `SIGSTOP`/`SIGKILL` 및 NAS SMB 강제 절단으로 차단됩니다.

### 정직하게 인정하는 3가지 한계 (향후 로드맵)
- **OS 커널 제로데이·루트킷**: 이미 커널(또는 물리 root) 권한을 탈취해 유저스페이스 데몬(`endpoint-daemon`)을 끄는 경우까지 단일 PC 안에서 완벽히 막기는 어렵습니다(그래서 **물리 분리 Pull 벙커 또는 주간 오프라인 USB 외장하드** 병행을 권장합니다).
- **정상 업무 앱 메모리 내부의 초저속 기생(Living-off-the-Land)**: 직원이 직접 열어둔 정상 CAD/ERP 프로그램 내부 메모리에 기생해 낮 시간에 하루 1개씩만 읽는 경우는 OS 수준에서 정상 사용과 완전히 구분하기 어렵습니다(출구 세관 Egress 통제와 워터마크 경보로 완화).
- **사람을 속이는 사회공학(Phishing)**: AI가 직원에게 전화·메신저로 접근해 직접 오늘의 답어나 비밀번호를 받아내는 행위는 기술이 아닌 사내 보안 수칙 교육 영역입니다.
- **권장 조합**: 직원 PC 개별 악성코드 방어는 Windows Defender 등 기본 OS 백신에 맡기고, 본 시스템은 **공용 NAS 불변 백업 금고(또는 로컬 보안구역) + 기지 위병소·방첩 감시** 용도로 함께 쓰는 것을 권장합니다.
- **실전 배포 시 주의**: 현재 저장소는 학습·검증·어플라이언스 파일럿용 Docker 샌드박스 오케스트레이션을 포함합니다([SECURITY.md](SECURITY.md) 참고).
- **향후 로드맵**:
  - [ ] 저전력 미니PC(N100 등)용 단일 부팅 어플라이언스 이미지 배포
  - [ ] Synology / QNAP 등 상용 NAS API 어댑터 확장
  - [ ] Go 기반 초경량 단일 바이너리 에이전트 포팅
  - [ ] 커널 레벨 eBPF 파일·소켓 후킹 옵션 추가

---

## 문서 및 라이선스

- 🤖 [**AI 코딩 에이전트 설치·안전 런북 (`AGENTS.md`)**](AGENTS.md)
- 🩺 [**설치·운영 상태 점검 & 항목별 제어 매뉴얼**](docs/OPERATIONS_GUIDE.ko.md)
- 💾 [**NAS 없는 환경 대안 보안구역 & 저장소 구매·설치 가이드**](docs/STORAGE_GUIDE.ko.md)
- 🔐 [보안 정책 및 안전 가드레일 (`SECURITY.md`)](SECURITY.md)
- 🛠️ [아키텍처 상세 명세 (`ARCHITECTURE.md`)](ARCHITECTURE.md)
- 🤝 [기여 가이드 (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- 📄 [라이선스 (`MIT License`)](LICENSE)
