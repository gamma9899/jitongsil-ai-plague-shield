# SME Immune System Architecture

중소기업·공장용 오픈소스 AI 면역 보안 체계(**SME Immune System**)의 핵심 철학, 안전 가드레일, 4대 통합 모듈 및 데이터 흐름 명세서입니다.

---

## 1. 배경 및 핵심 철학 (Non-Negotiable Principles)

중소기업·공장은 보안 예산과 전담 보안 인력이 없으며, 단일 공유기 아래 사무실 PC, NAS, 구형 생산 설비(OT/PLC)가 혼재되어 있습니다. 본 시스템은 **원클릭 설치 후 24시간 무관리로 동작하는 '백신형' 능동 면역 보안 체계**를 지향합니다.

### 의도적으로 배제한 안티패턴 (Anti-Patterns)
1. **무거운 대기업용 SOC 스택 배제**: Wazuh, Suricata, 관리형 스위치 SPAN 미러링, 수동 자산 지도(JSON) 관리 등 엔지니어 상주형 구조를 채택하지 않습니다.
2. **선(先) 승인 요청 금지**: 랜섬웨어는 10초 내 수천 개 파일을 암호화합니다. 무조건 **선(先) 자동 Pause/Kill 차단 -> 후(後) 보고** 원칙을 따릅니다.
3. **실시간 방어 경로에 LLM 투입 금지**: 0.1초 단위 탐지·차단은 100% 규칙 기반·초경량 통계 로직(CPU 1% 미만)으로 수행합니다. LLM은 (1) 공격 경로 추론, (2) 메타데이터 기반 가치 판단, (3) 사후 비전문가용 3줄 번역에만 투입합니다.
4. **파일 본문 AI 전송 절대 금지**: 기밀 유출 및 토큰 비용 폭증을 방지하기 위해 LLM은 파일 본문을 단 1바이트도 읽지 않으며, 오직 폴더 트리·파일명·확장자·크기·수정일 등의 메타데이터만 전달받습니다.
5. **수동적 땜질 방어 탈피**: 예방접종(Red/Blue 자율 모의해킹·자동 치료)과 백혈구(실시간 동결·차단·2중 복구)를 단일 면역 체계로 통합합니다.

---

## 2. 안전 가드레일 (Hard Safety Guardrails)

| 가드레일 영역 | 강제 메커니즘 |
| :--- | :--- |
| **호스트 PC 절대 보호** | 모든 네트워크 스캔, 모의공격, `SIGSTOP`/`SIGKILL`, 네트워크 격리 테스트는 Docker 내부 격리망(`sme-sandbox-net`, `internal: true`) 안에서만 수행합니다. 샌드박스 컨테이너는 호스트 포트를 바인딩하지 않습니다. |
| **DRY_RUN 기본 잠금** | 호스트/OS의 파일·프로세스·네트워크를 변경하는 모든 코드 및 시뮬레이터(`mock_ransomware.py`)는 기본값 `DRY_RUN=true`로 잠겨 있습니다. |
| **OT(공장 설비) 보호** | 산업용 프로토콜(Modbus TCP `502` 포트 등) 또는 구형 설비로 식별된 자산은 스키마(`AssetNode`) 및 오케스트레이터 코드 레벨에서 하드코딩으로 공격 패킷·강한 스캔을 차단하고 **Passive Check**만 허용합니다. |
| **Pull 전용 불변 백업 금고** | `backup-vault`는 `iptables`로 인바운드 트래픽을 100% `DROP`하여 사내 PC/NAS에서 존재조차 탐색할 수 없게 숨깁니다. 금고 측에서 읽기 전용(`vault_ro`) 계정으로만 데이터를 끌어와(Pull) Restic 스냅샷을 생성합니다. |
| **할루시네이션 차단 및 폴백** | 모든 LLM 출력은 Pydantic v2 Structured Output으로 엄격히 제한되며, LLM 장애·오프라인 시에도 규칙 기반 정적 한국어 템플릿으로 알림과 복구 버튼이 정상 동작합니다. |

---

## 3. 4대 통합 모듈 및 데이터 흐름

```mermaid
flowchart TD
    subgraph Sandbox["격리된 사내망 (sme-sandbox-net)"]
        NAS["victim-nas (Samba 공유 폴더)"]
        PC["victim-pc (업무 PC + endpoint-daemon)"]
        OT["mock-ot-plc (Modbus 502 / 공격 금지)"]
        VAULT["backup-vault (인바운드 100% 차단 / Restic Pull)"]
    end

    subgraph Core["core-agents (FastAPI + LangGraph + llm_factory)"]
        M1["모듈 1: value_triage\n(메타데이터 5대 기준 Tier 1~4 분류)"]
        M2["모듈 2: red_blue_loop\n(자산 자동탐지 + 비파괴 모의해킹 + OT 가드레일 + 자동치료)"]
        M4["모듈 4: translator\n(사후 3줄 한국어 번역 + 안전 플레이북 매핑)"]
    end

    UI["dashboard (백신형 원클릭 UI)"]

    NAS -- "1. 폴더 메타데이터 트리 (본문 0바이트)" --> M1
    M1 -- "2. FolderTier (Tier 1~4 + 용량 배분)" --> VAULT
    M1 -- "3. Tier 1 최고 감시 감도 연동" --> PC
    VAULT -. "4. Read-Only Pull (Restic 스냅샷)" .-> NAS

    M2 -- "5. 비파괴 점검 (OT는 Passive만)" --> NAS
    M2 -. "OT 가드레일: 공격 패킷 차단" .- OT
    M2 -- "6. 자동 치료 + 자가진단" --> NAS
    M2 -- "PentestFinding" --> M4

    PC -- "7. 0.1초 실시간 Pause/Kill + CoW 국소 복구" --> PC
    PC -- "AnomalyEvent (차단 완료 후)" --> M4

    M4 -- "TranslatedReport (3줄 요약 + 안전 버튼)" --> UI
    UI -- "원클릭 승인 (재개 / 복구 / 자동 치료)" --> Core
```

### 모듈별 책임
- **지휘통제실 (`command_center`)**:
  - 사용자가 업종 선택지나 초기 버튼 클릭을 하지 않아도, 기동 즉시 사내망 자산과 폴더 메타데이터(본문 0바이트)를 선제 탐색해 업종·핵심 확장자를 적응형으로 추론(`CompanyAdaptiveProfile`)하고, OT 설비 보호가 강제된 맞춤형 비파괴 진단 시나리오(`AdaptiveScenario`)를 자동 편성합니다. 필요 시 자유 텍스트 오버라이드도 지원합니다.
- **모듈 1 (`value_triage` + `backup-vault`)**:
  - 5대 가치 기준(업종 핵심도, 재생성 불가능성, 상태·생명주기 신호, 용량 대비 가치 밀도, 참조·공유 중심성)으로 메타데이터만 분석해 `Tier 1`(생존 필수) ~ `Tier 4`(제외) 분류 및 배낭 문제 기반 용량 배분.
  - 최초 1회 대표 확인(1분 컷) 후 `backup-vault`에서 Read-Only 계정으로 주기적 Pull Restic 백업 수행.
- **모듈 2 (`red_blue_loop`)**:
  - Nmap/RustScan으로 공유기 내부 자산을 자동 탐지(`AssetNode`).
  - 검증된 오픈소스 비파괴 템플릿(Nmap, Nuclei, 약한 비밀번호 점검)만 조합해 외부/내부 노출 -> `Tier 1` 도달 가능 경로를 증명(`PentestFinding`).
  - Modbus 502 등 OT 설비는 하드코딩으로 공격 차단. 뚫린 구멍은 안전 스크립트(Blue)로 자동 치료 후 24시간 재검증 및 모듈 3 자가진단 수행.
- **모듈 3 (`endpoint-daemon`)**:
  - 4대 초경량 어노말리 시그널: (1) 냉동 파일(Cold File) 변조, (2) 프로세스-폴더 궁합 이탈, (3) 속도 + Shannon Entropy(7.5~8.0) 급등, (4) 미식별 SMB 쓰기 및 숨김 미끼 파일(Canary) 변조.
  - 3단계 자동 대응: 1단계 OS 동결(`SIGSTOP`) + SMB 임시 차단 -> 2단계 확정 시 0.1초 내 `SIGKILL` + 네트워크 격리 -> 3단계 2중 복구(직전 손상 파일 CoW 국소 복구 + 전면 감염 시 Pull 금고 복구).
- **모듈 4 (`translator`)**:
  - 차단/점검 완료 후 집계된 JSON 요약만 받아 3줄 한국어 요약(무슨 일인지 / 방치 시 사업 피해 / 현재 조치 상태)과 검증된 안전 플레이북 버튼(`[작업 재개]`, `[완전 삭제 및 복구]`, `[구멍 자동 치료]`)을 `TranslatedReport`로 출력.

---

## 4. LLM 프로바이더 추상화 및 비용 최소화 규칙

모든 AI 호출은 `core-agents/llm_factory.py`를 통해 단일 인터페이스로 제어합니다.

- **지원 프로바이더**: `ollama` (기본값, 폐쇄망/로컬 4B~8B 모델), `gemini` (`gemini-2.5-flash`), `openai_compatible`, 및 `LLM_MOCK_MODE=true` (API 키/GPU 없는 단위·통합 테스트용 결정론적 Mock).
- **이벤트 기반·배치 호출 원칙**:
  - `value_triage`: 초기 1회 + 폴더 구조 변경 시에만 디렉토리 트리 요약본(수 KB) 1회 호출.
  - `red_blue_loop`: 스캔 완료 후 1일 1회 또는 수동 실행 시에만 호출.
  - `translator`: Pause/Kill 확정 이벤트 또는 모의해킹 리포트 생성 시에만 호출.
- **입력 압축**: 원시 로그 전체 전달을 금지하며, 규칙 기반으로 집계·중복 제거된 JSON 요약만 전달합니다.

---

## 5. 단계별 개발 로드맵

- **Phase 1 (현재)**: `ARCHITECTURE.md`, `.env.example`, `shared/schemas.py`, `sandbox/`(가상 NAS, PC, OT PLC, Pull 금고) 구축 및 `docker compose up` 기동 검증.
- **Phase 2**: `core-agents/llm_factory.py` + 모듈 1(`value_triage` + `backup-vault` Pull Restic 백업) 구현 및 검증.
- **Phase 3**: 모듈 3(`endpoint-daemon` 4대 어노말리 + `SIGSTOP`/Kill + CoW 국소 복구) 구현 및 `mock_ransomware.py` 실전 차단·복구 테스트.
- **Phase 4**: 모듈 2(`red_blue_loop` 자율 모의해킹 + OT 가드레일 + 자동 치료) 및 모듈 4(`translator` + 정적 폴백) 구현·연동.
- **Phase 5**: `dashboard/` 백신형 원클릭 UI 통합 및 전체 E2E 시나리오 검증.
