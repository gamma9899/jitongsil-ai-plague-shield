# SME Immune System (중소기업·공장용 오픈소스 AI 면역 보안 체계)

> **한 줄 요약**: 일반 무료 백신(Windows Defender)이 막아주지 못하는 **회사 공용 NAS 도면·회계 DB의 랜섬웨어 전멸 사고**를 막기 위해, **불변 금고(Pull 백업) + 경비원(자동 차단) + 비전문가용 3줄 통역사**를 하나로 묶은 오픈소스 보안 체계입니다.

[![CI](https://img.shields.io/badge/CI-pytest%20%2B%20vite-emerald)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB.svg)](#)

*(English Summary: An open-source, low-cost "immune appliance" built for small businesses and factories without dedicated SOC teams. It pairs metadata-only business-value triage and an inbound-blocked Pull Restic backup vault with hardcoded-OT-safe Red/Blue verification, sub-second rule-based quarantine, and strict Pydantic Korean incident translation.)*

---

## 1. 30초 만에 이해하기: 왜 만들었나요?

대부분의 중소기업·공장은 보안 예산도, 전담 보안 인력도 없습니다. 그런데 실제 회사가 문을 닫는 랜섬웨어 사고는 PC 1대가 아니라 아래 사각지대에서 발생합니다.

1. 직원 PC 중 1대가 감염되어 **공용 NAS의 10년 치 납품 도면·회계 장부를 통째로 암호화**합니다.
2. NAS에 꽂아둔 USB 외장하드나 공유 드라이브 백업까지 한꺼번에 잠깁니다.
3. 공장 설비(PLC)에 강한 보안 점검을 돌렸다가 생산 라인이 멈추거나, 보안 경고를 이해 못 해 그냥 "허용"을 눌러버립니다.

**SME Immune System**은 대기업용 무거운 보안 관제(Wazuh, Suricata 등) 대신, **작은 회사가 바로 쓸 수 있는 현실적인 4가지 방어막**을 제공합니다.

---

## 2. 무료 백신(Windows Defender)과 무엇이 다른가요?

**이 프로젝트는 Windows Defender를 대체하지 않습니다.** 오히려 함께 사용할 때 가장 강력합니다.

| 보호 영역 | 일반 무료 백신 (Windows Defender) | SME Immune System (본 프로젝트) |
| :--- | :--- | :--- |
| **직원 PC 개별 바이러스 차단** | **매우 강함** (OS 커널 레벨 방어 권장) | 보완 역할 (공유폴더 이상 변조 감시) |
| **회사 핵심 자산 자동 선별** | 지원 안 함 (모든 파일을 똑같이 취급) | **업종·냉동기간 기반 Tier 1 자동 선별** (본문 0바이트 열람) |
| **랜섬웨어가 못 지우는 백업 금고** | 지원 안 함 (연결된 외장하드도 같이 암호화됨) | **인바운드 100% 차단 Pull 전용 Restic 금고** |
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
git clone https://github.com/<your-id>/sme-immune-system.git
cd sme-immune-system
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

## 7. 정직한 한계점 및 로드맵

오픈소스 사용자를 위해 현재 버전(`v0.1.0`)의 한계를 투명하게 공개합니다.
- **권장 조합**: 직원 PC의 개별 악성코드 방어는 Windows Defender 등 기본 OS 백신에 맡기고, 본 시스템은 **공용 NAS 불변 백업 금고 + 공유폴더 감시 + 사전 취약점 점검** 용도로 함께 쓰는 것을 권장합니다.
- **실전 배포 시 주의**: 현재 저장소는 학습·검증·어플라이언스 파일럿용 Docker 샌드박스 오케스트레이션을 포함합니다([SECURITY.md](SECURITY.md) 참고).
- **향후 로드맵**:
  - [ ] 저전력 미니PC(N100 등)용 단일 부팅 어플라이언스 이미지 배포
  - [ ] Synology / QNAP 등 상용 NAS API 어댑터 확장
  - [ ] Go 기반 초경량 단일 바이너리 에이전트 포팅

---

## 기여 및 라이선스

- 보안 정책 및 안전 가드레일: [SECURITY.md](SECURITY.md)
- 기여 가이드: [CONTRIBUTING.md](CONTRIBUTING.md)
- 아키텍처 상세 명세: [ARCHITECTURE.md](ARCHITECTURE.md)
- 라이선스: [MIT License](LICENSE)
