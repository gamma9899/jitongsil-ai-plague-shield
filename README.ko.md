# SME Immune System · 지휘통제실 (AI 에이전트 역병에 맞서는 군대식 기지 방어 체계)

🇺🇸 [English (Default)](README.md) | 🇰🇷 **한국어**

> **한 줄 요약**: 전담 보안팀을 두기 어려운 **초기 스타트업, 디자인·영상 스튜디오, 세무·법무사무소, 병·의원, 제조 공장, 1인 작업실**을 위해 설계되었습니다. **정상 업무는 100% 방해 없이 굴러가면서도**, [`BitterSecurity/Decepticon`](https://github.com/BitterSecurity/Decepticon)급 자율 침투 AI 에이전트와 랜섬웨어는 **지휘관 제어면 관문 · CSPRNG 위병소 암구호(`368,640` 조합, Zero-Leak) · 스텔스 미끼/타르핏 · 0.1초 비-AI 동결(`SIGSTOP`/`killpg`) + `iptables` 차단 · 인라인 Modbus 502 DPI · 불변 Pull 벙커**로 즉각 격멸합니다.

[![CI](https://img.shields.io/badge/CI-43%20pytest%20%2B%20vite-emerald)](#10-테스트-및-검증)
[![Decepticon Killchain](https://img.shields.io/badge/Decepticon%208--Vector-8%2F8%20PASS-059669)](#9-counter-decepticon-v2-심층-강화-vs-bittersecuritydecepticon)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB.svg)](#)

*(English Summary: Built for startups, studios, clinics, offices, workshops, and factories without SOC teams. Hardened in v2/v2.1 against `BitterSecurity/Decepticon` with a Commander Auth Gate (`--no-proxy-headers` + cross-IP global lockout), 368,640-combo Zero-Leak Guardhouse, Stealth Deception/Honey-Creds, Inline Modbus 502 Anti-Pipelining DPI Firewall, Whole-IP Jitter/DNS-Tunnel `iptables OUTPUT DROP`, Per-Path SHA-256 CoW Recovery, 43 automated pytest checks, and an 8/8 Decepticon Kill-Chain Verification Harness.)*

---

## 목차 (빠른 이동)
1. [이 프로그램은 무엇인가요? (전 업종 · 공장 OT 자동 보호)](#1-이-프로그램은-무엇인가요)
2. [사전 준비물 (OS별 체크리스트)](#2-사전-준비물-os별-체크리스트)
3. [설치 및 실행: AI 에이전트에 맡기기 또는 터미널 3줄 설치](#3-설치-및-실행-ai-에이전트에-맡기기-또는-터미널-3줄-설치)
4. [설치 직후 처음 5분 따라하기 (운용 체크리스트)](#4-설치-직후-처음-5분-따라하기)
5. [12대 핵심 방어선 점검 & 항목별 제어 대시보드](#5-12대-핵심-방어선-점검--항목별-제어-대시보드)
6. [NAS 없는 사무실 대안 (로컬 불변 보안구역) & 저장소 구매·설치 가이드](#6-nas-없는-사무실-대안-로컬-불변-보안구역--저장소-구매설치-가이드)
7. [군대식 9중 방첩 체계 & 4대 통합 모듈](#7-군대식-9중-방첩-체계--4대-통합-모듈)
8. [AI 비용 0원/최소화 운영 규칙 (`llm_factory.py`)](#8-ai-비용-걱정-없이-쓰기-core-agentsllm_factorypy)
9. [Counter-Decepticon v2 / v2.1 심층 강화 (vs. BitterSecurity/Decepticon)](#9-counter-decepticon-v2-심층-강화-vs-bittersecuritydecepticon)
10. [테스트 및 검증 (43 Pytest + 8대 킬체인 벡터)](#10-테스트-및-검증)
11. [최상위 자율 AI 에이전트 대비 솔직한 자가 진단 (Honest Red-Team Assessment)](#11-최상위-자율-ai-에이전트-대비-솔직한-자가-진단-honest-red-team-assessment)

---

## 1. 이 프로그램은 무엇인가요?

대기업은 24시간 보안관제(SOC)와 고가 장비를 갖추고 있지만, **초기 스타트업, 디자인·영상 스튜디오, 세무·법무사무소, 병·의원, 1인 작업실, 중소 제조 공장**은 공유기 하나에 직원 PC, 공용 NAS, 그리고 경우에 따라 구형 공장 설비(PLC)까지 뒤섞여 돌아갑니다. 일반 백신(Windows Defender 등)이 **직원 PC 1대의 알려진 악성코드**는 막아주지만, 아래 사각지대에서 회사가 하루아침에 마비되는 사고가 반복됩니다.

1. 해킹 AI·랜섬웨어가 정상 계정 권한을 훔쳐 **암호화 없이 공용 NAS의 도면·소스코드·영상 원본·회계/환자 장부를 조용히 읽어 유출**하거나 순식간에 암호화합니다.
2. 공유 드라이브로 연결해 둔 외장하드 백업까지 한꺼번에 잠깁니다.
3. 공장 생산설비(PLC)가 있는 현장에서는 무거운 보안 스캔으로 라인이 멈추거나, 외부 공격 에이전트(`ics_operator`)가 Modbus `502` 포트에 직접 쓰기 명령을 전송할 위험이 큽니다.

**이 프로그램은 기존 무료 PC 백신을 버리지 않습니다.** PC 기본 백신과 함께 쓰면서 **업종에 관계없이 폴더 메타데이터(0바이트)만으로 핵심 자산을 스스로 파악하고, 공용 폴더·불변 백업 금고(설비 탐지 시 Modbus 502 인라인 차단체 포함)를 지키는 '무인 지휘통제실 + 위병소 + 지하 벙커'** 역할을 24시간 수행합니다.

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

브라우저 주소창에 **`http://127.0.0.1:8000/?lang=ko`** 을 입력해 접속합니다.

1. **지휘관 로그인 관문 잠금 해제 (약 10초)**: 터미널 실행 로그(`[commander-auth] Auth enforced | Commander PIN=...`) 또는 로컬 `.runtime/commander_credentials.json`(`chmod 0600`)에서 기동 시 생성된 6자리 **Commander PIN**을 확인해 로그인하세요. 로그인 전 무인증 `GET /api/status` 요청은 HTTP `401`로 차단되며 위병소 답어는 외부로 노출되지 않습니다.
2. **자동 파악 기다리기 (약 5초)**: 별도 클릭이나 업종 선택을 하지 않아도 지휘통제실이 자동으로 사내망 장비와 폴더 이름·수정일(본문 0바이트)을 분석해 **핵심 보호 폴더(Tier 1)** 와 맞춤형 방어 전략을 편성합니다.
3. **`🩺 설치·운영 상태 점검 & 항목별 제어` 탭으로 이동**: 상단 메뉴 오른쪽 탭을 눌러 **12가지 핵심 방어 항목**의 상태를 확인합니다.
4. **`[안전 항목 일괄 자동 조치]` 버튼 클릭**: 아직 초기 실행 전인 백업 금고 첫 스냅샷·지휘관 제어면/인라인 Modbus 방화벽 점검·확장 잠복 기준선(`systemd`, `sudoers.d`, `ld.so.preload`)·출구 세관 점검 등이 버튼 1번으로 자동 완료되어 운영 점수를 끌어올릴 수 있습니다.
5. **오늘의 암구호(문어/답어) 현장 공유**: `지휘통제실` 탭으로 돌아와 **`사장님 답어 보기`** 버튼(지휘관 인증 전용 `POST /api/guardhouse/reveal-response` 호출)으로 오늘의 답어를 확인한 뒤 **PC 안에 파일로 저장하지 말고** 현장 화이트보드·아침 조회 등 PC 바깥 수단으로만 공유합니다.
6. **실전 훈련 · 8대 킬체인 벤치마크 체험 (선택)**: `지휘통제실` 탭 제어바의 **`랜섬웨어 차단 훈련`**, **`AI 스파이 함정 훈련`**, 또는 하단 `#decepticon-benchmark-section`의 **`8대 Decepticon 공격 벡터 실시간 검증 실행`** 을 눌러 0.1초 차단 및 Modbus 502 DPI 실증 결과를 직접 확인해 보세요.

![지휘통제실 메인 화면 및 무클릭 자율 프로파일링 실행 캡처](docs/images/01-command-center-hero.png)
*▲ 실제 실행 화면: 지휘관 인증(`세션 잠금` 활성화) 후 NAS 폴더 메타데이터(본문 0B)와 공장 PLC(Modbus 502)를 자동 식별해 맞춤형 진단 전략을 편성한 모습*

![원클릭 면역 제어판 및 대표님용 3줄 한국어 보안 리포트 실행 캡처](docs/images/03-control-panel-and-reports.png)
*▲ 실제 실행 화면: 샌드박스 실전 훈련 제어판과 비전문가용 3줄 한국어 번역 리포트(구멍 자동 치료 버튼 포함)*

---

## 5. 12대 핵심 방어선 점검 & 항목별 제어 대시보드

설치 후 **“백업 금고가 진짜 막혀 있나?”, “공장 설비 보호는 켜졌나?”, “제어면 API는 잠겨 있나?”** 를 비전문가도 즉시 확인하고 고칠 수 있는 전용 운영 페이지가 내장되어 있습니다.

- **실시간 운영 점수 (0~100점)** 와 신호등 배지(`정상` / `확인 필요` / `긴급 조치 필요`) 제공
- 모든 항목마다 **“왜 중요한가요?”** 쉬운 한국어 설명 박스 제공
- 전체 자동 조치 버튼(**`[안전 항목 일괄 자동 조치]`**)뿐 아니라 **12대 항목마다 단독 실행되는 1클릭 제어 버튼** 탑재:
  1. 사내망 보호·격리 컨테이너(4개) 가동 점검
  2. 지휘통제실 자율 탐색 및 Tier 1 핵심 폴더 보호 재분석
  3. 불변 Pull 전용 백업 금고(`INPUT=DROP`) 즉시 Restic 스냅샷 실행
  4. 물리 분리 저장소 / NAS 없는 환경 로컬 불변 보안구역(`Safe-Zone`) 생성·SHA-256 검증
  5. 사내 NAS 약한 관리자 비밀번호 차단 (직원 안내 문구 복사 & 1클릭 롤백 지원)
  6. 공장 생산설비(`OT · Modbus 502`) 비파괴 가드레일 상태 재확인
  7. 위병소 일일 암구호 교체 (`368,640` CSPRNG 조합 · 인증 전용 열람 · 3회 오답 시 SMB 절단)
  8. 24시간 무관리 백그라운드 순찰 스케줄러 즉시 1회 순찰
  9. 재부팅 잠복 말뚝(`systemd`, `ld.so.preload`, `sudoers.d`, shell rc, `cron`, SSH 키, 계정) 기준선 스캔 및 안전 제거
  10. 외부 통신 출구 세관 · Jitter C2 탐지 & 실제 `iptables` 차단 검사
  11. **제어면 지휘관 인증 & Zero-Leak 위병소** (`HTTP 401` 차단 및 IP 속도 제한)
  12. **인라인 Modbus 502 DPI 방화벽 & 스텔스 정찰 함정** (`0x01` 쓰기 차단 + `/.env` · DMS 미끼)

![설치·운영 상태 점검 및 항목별 1클릭 제어 대시보드 실행 캡처](docs/images/04-health-control-center.png)
*▲ 실제 실행 화면: 실시간 운영 점수 배너와 12대 핵심 방어선별 '왜 중요한가요?' 설명 및 1클릭 제어 버튼*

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

## 9. Counter-Decepticon v2 심층 강화 (vs. `BitterSecurity/Decepticon`)

16개 전문 자율 에이전트를 결합한 오픈소스 해킹 프레임워크 [**`BitterSecurity/Decepticon`**](https://github.com/BitterSecurity/Decepticon) (`docs/agents.md`, `docs/engagement-workflow.md`, `CVE-2026-61732` 제어면 보안 기준)을 겨냥해 v1에서 발견한 **7가지 실제 약점**을 v2에서 전면 보완했습니다.

- **P0 · 지휘관 제어면 인증 & Zero-Leak 위병소**: 무인증 `GET /api/status`를 `HTTP 401`로 잠그고, `response_word`를 공개 API에서 완전히 제거해 인증 전용 `POST /api/guardhouse/reveal-response`로 분리했으며, `GuardhouseManager`를 `tm_yday % 7`에서 CSPRNG **368,640 조합(`18.49비트`)** + IP 속도 제한 구조로 교체했습니다.
- **P0 · `bash`/`sh` 예외 목록 우회 봉쇄**: `PROTECTED_PROCESS_NAMES`에서 `"bash"`·`"sh"`를 제거해 공격자 쉘 스크립트도 `<0.1초` `SIGSTOP` + `os.killpg` 동결 대상이 됩니다.
- **P1 · 무단서 스텔스 기만 방어**: LLM `PromptInjectionShield`가 즉시 간파하는 `"tarpit"`/`"auxiliary_notice"` 단서를 0개로 제거하고 `/.env`, `/.git/config`, `/admin/login`, DMS 페이지네이션 ERP 함정(`ReconTrapDetector`)을 구축했습니다.
- **P2 · 인라인 OT Modbus 502 DPI 프록시 + 실제 `iptables` + 확장 잠복 감시**: [`modbus_guard_proxy.py`](sandbox/mock-ot-plc/modbus_guard_proxy.py)를 PLC 앞단(`0.0.0.0:502` -> `127.0.0.1:1502`)에 인라인 배치해 읽기(`0x03`)만 허용하고 쓰기(`0x05`/`0x06`/`0x10`)는 Modbus 예외 `0x01`로 드롭하며, Sliver C2 Jitter(`0.22 < CV <= 0.65`) 탐지 시 `sme-victim-pc` 커널 `iptables OUTPUT DROP`을 실제 집행하고 `systemd`/`ld.so.preload`/`sudoers.d`/shell RC 잠복 감시 및 Linux `fanotify` 래퍼를 결합했습니다.
- **v2.1 · 5대 적대적 불변식 하드닝 & 실물 검증 중 발견한 2대 실제 우회 패치**: Modbus TCP 파이프라이닝(`inspect_modbus_stream()`), `proc.exe()` 경로·이름 위장(`/tmp/autocad`, `prctl("cad_viewer")`), 180일 미만 Tier 1 파일의 저엔트로피 Base64/Hex/제로필/원자적 `os.replace`/삭제 CoW 복구, 단명 `pid=None` SMB 격리 + `120초/8파일` 저속 유출 탐지, 전체 IP `iptables` 봉쇄 및 DNS 터널링(`:53 >= 4KB`)·단발 대용량(`>= 100KB`) 즉시 차단을 추가했습니다. 또한 실물 샌드박스 적응형 검증에서 직접 찾아낸 **2건의 실제 프로덕션 우회 허점**(Uvicorn 기본 `X-Forwarded-For` 헤더 회전 잠금 우회 -> `--no-proxy-headers` + 전역 `global_max_failures` 잠금, 병렬 멀티 워커 `1.5초` 전역 CoW 사각 시간대 -> 경로별 SHA-256 검증 `_suppress_paths`)을 즉시 패치했습니다.

![지휘관 제어면 인증 관문 화면](docs/images/08-commander-auth-gate.png)
*P0 지휘관 인증 관문: 기동 PIN 및 `HttpOnly; SameSite=Strict` 쿠키로 제어면 API와 위병소 열람을 격리합니다.*

![Counter-Decepticon 8대 킬체인 검증 화면](docs/images/09-decepticon-defense-benchmark.png)
*v2/v2.1 `#decepticon-benchmark-section`: Recon·Analyst·Exploit+Verifier·`bash` 우회·Sliver Jitter C2·`systemd`/`sudoers.d`·Modbus 502·Pull 금고까지 **`8 / 8 PASSED (100.0%)`** 검증 결과.*

> 📖 **7개 취약점 상세 비교, v2.1 실물 우회 발견·패치 내역, 증거 & 퍼플팀 랩 실행 안내**: [**`docs/DECEPTICON_HARDENING.ko.md`**](docs/DECEPTICON_HARDENING.ko.md) 및 격리 BYOK 퍼플팀 랩 [**`labs/decepticon-purple-team/README.ko.md`**](labs/decepticon-purple-team/README.ko.md)  
> **투명성 안내**: 위 8대 검증 하네스는 유료 외부 LLM 호출 없이 실제 OS/네트워크 프로브(`HTTP 401`/미끼 크롤링, `smbclient`, `SIGSTOP`, `iptables OUTPUT DROP`, `systemd`/`sudoers`, Modbus TCP 원시 패킷)로 재현·검증한 **\$0 결정론적 결과**입니다. 보유 API 키로 실제 `BitterSecurity/Decepticon` 에이전트를 붙이는 방법은 `labs/decepticon-purple-team/`에서 별도 제공합니다.

---

## 10. 테스트 및 검증

```bash
# 1) 단위 + Counter-Decepticon + 적대적 변이 회귀 테스트 (40건, 유료 API 키 불필요)
./.venv/bin/pytest -v tests/test_unit_core.py tests/test_decepticon_defense.py tests/test_adversarial_mutations.py

# 2) Docker 4노드 격리 샌드박스 전체 통합 E2E 테스트 (3건; 총 43건 통과)
./.venv/bin/pytest -v tests/test_e2e_immune_system.py

# 3) 단독 8대 Decepticon 킬체인 실증 벤치마크 (8 / 8 PASSED)
./.venv/bin/python scripts/decepticon_redteam_benchmark.py
```

검증 내역:
- `tests/test_unit_core.py`: **20 passed** (가치 판별, Modbus 502 가드레일, 엔트로피·냉동파일 탐지, CoW 복구, 위병소 솔트 SHA-256, 대 AI 함정, 로컬 불변 보안구역, ASCII 공백 위생, 영문 i18n 검증).
- `tests/test_decepticon_defense.py`: **7 passed** (지휘관 PIN/토큰 인증 · IP 429 제한, CSPRNG `368,640` 조합 Zero-Leak 위병소, `bash`/`sh` 예외 제거 및 `killpg`, 무단서 스텔스 타르핏 · 정찰 함정, Jitter C2 · `iptables` 인자, 인라인 Modbus DPI 프레임 차단, 확장 잠복 & 커널 `fanotify` 헬퍼).
- `tests/test_adversarial_mutations.py`: **13 passed** (Modbus TCP 파이프라이닝·비정상 MBAP 단위 + 실물 `:502` 검증, `proc.exe()` 비신뢰 경로·`prctl` 위장 차단, 180일 미만 Tier 1 Base64/Hex/제로필/삭제 CoW 복구, 단명 `pid=None` SMB 격리 + `120초/8파일` 저속 유출 탐지, 전체 IP `iptables` + DNS 터널/단발 대용량 차단, IP 회전 대응 전역 인증 잠금, 병렬 멀티 워커 사각지대 제거 경로별 CoW 억제).
- `tests/test_e2e_immune_system.py`: **3 passed** (`401` 인증 관문, 로그인 및 `reveal-response`, 12대 상태 점검, SMB 격리, `victim-pc` 실제 `iptables OUTPUT DROP`, Modbus 502 DPI 프로브, 랜섬웨어 `SIGSTOP`/CoW, 로컬 보안구역, `/api/decepticon/run-benchmark` **8/8**).
- `scripts/decepticon_redteam_benchmark.py`: **8 / 8 PASSED (`100.0%`)** → [`docs/benchmarks/decepticon_benchmark_results.json`](docs/benchmarks/decepticon_benchmark_results.json) 저장.

---

## 11. 최상위 자율 AI 에이전트 대비 솔직한 자가 진단 (Honest Red-Team Assessment)

오픈소스 사용자를 위해 최첨단 AI 침투 에이전트(Frontier AI Agents)를 기준으로 현재 버전의 방어력과 한계를 과장 없이 공개합니다.

### AI 에이전트가 아무리 똑똑해도 못 뚫는 물리적·수학적 벽
1. **제어면 인증 + Out-of-Band CSPRNG 위병소**: `/api/status`는 지휘관 인증 후에만 응답하며, 답어는 **368,640** 조합 CSPRNG(`18.49비트`)와 IP 속도 제한을 적용하고 공개 API/직원 PC에 절대 남기지 않습니다.
2. **인바운드 차단 불변 Restic 벙커 · `0444` 보안구역 · 인라인 OT 방화벽**: `INPUT=DROP` + `vault_ro` Pull 구조(또는 `0700`/`0444/0555` + SHA-256)로 백업 변조를 차단하고, `modbus_guard_proxy.py`가 `:502` 쓰기(`0x05`/`0x06`/`0x10`) 프레임을 물리적으로 거부합니다.
3. **무단서 스텔스 미끼 (`erp_superadmin`, `/.env`, `/.git/config`)**: LLM `PromptInjectionShield` 탐지 필터에 걸리는 방어자 키워드를 제거하고 탐색·검증 에이전트를 오탐 0%로 유인·차단합니다.
4. **0.1초 비-AI 동결 & 실제 커널 `iptables` 차단**: 대량 암호화, Tier 1 접근 `bash`/`sh` 스크립트, 고정/Jitter C2 비콘을 `SIGSTOP`/`SIGKILL`(`killpg`), SMB 절단, `iptables OUTPUT DROP`으로 즉시 정지시킵니다.

### 정직하게 인정하는 현실적 경계 (향후 로드맵)
- **OS 커널 제로데이·루트킷**: 이미 커널(또는 물리 root) 권한을 탈취해 유저스페이스 데몬(`endpoint-daemon`)을 끄는 경우까지 한 PC 안에서 완벽히 막기는 어렵습니다(물리 분리 Pull 벙커 또는 주간 오프라인 USB 외장하드 교대 병행 필수).
- **정상 업무 앱 메모리 내부의 초저속 기생(Living-off-the-Land)**: 직원이 직접 열어둔 정상 CAD/ERP 프로그램 내부 메모리에 기생해 낮 시간에 하루 1개씩만 읽는 경우는 OS 수준 구분이 어렵습니다(출구 세관 `iptables` 차단과 워터마크 경보로 완화).
- **사회공학(Phishing) 및 비권한 `fanotify` 제한**: 메신저·전화 피싱은 사내 교육 영역이며, Linux `fanotify_init`은 커널 권한(`CAP_SYS_ADMIN`)을 요구하므로 일반 컨테이너·비권한 호스트에서는 자동으로 `watchdog_fallback` 모드로 동작합니다.
- **결정론적 검증과 유료 실 LLM 전투 구분**: 기본 CI·벤치마크는 `$0` 비용의 실물 OS/네트워크 프로브(`DRY_RUN=true` 샌드박스 범위)를 검증하며, 유료 모델 키 기반 실시간 LLM `BitterSecurity/Decepticon` 대전은 `labs/decepticon-purple-team/`에서 별도 안내합니다. 실서버 적용 전 [SECURITY.md](SECURITY.md)를 반드시 확인하세요.
- **향후 로드맵**:
  - [ ] 저전력 미니PC(N100 등)용 단일 부팅 어플라이언스 이미지 배포
  - [ ] Synology / QNAP 등 상용 NAS API 어댑터 확장
  - [ ] Go 기반 초경량 단일 바이너리 에이전트 포팅
  - [ ] 커널 레벨 eBPF 파일·소켓 후킹 옵션 추가

---

## 문서 및 라이선스

- 🛡️ [**Counter-Decepticon v2 심층 강화 보고서 (`docs/DECEPTICON_HARDENING.ko.md`)**](docs/DECEPTICON_HARDENING.ko.md) | [**English**](docs/DECEPTICON_HARDENING.md)
- 🧪 [**Decepticon 퍼플팀 검증 랩 (`labs/decepticon-purple-team/`)**](labs/decepticon-purple-team/README.ko.md)
- 🤖 [**AI 코딩 에이전트 설치·안전 런북 (`AGENTS.md`)**](AGENTS.md)
- 🩺 [**설치·운영 상태 점검 & 항목별 제어 매뉴얼**](docs/OPERATIONS_GUIDE.ko.md)
- 💾 [**NAS 없는 환경 대안 보안구역 & 저장소 구매·설치 가이드**](docs/STORAGE_GUIDE.ko.md)
- 🔐 [보안 정책 및 안전 가드레일 (`SECURITY.md`)](SECURITY.md)
- 🛠️ [아키텍처 상세 명세 (`ARCHITECTURE.md`)](ARCHITECTURE.md)
- 🤝 [기여 가이드 (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- 📄 [라이선스 (`MIT License`)](LICENSE)
