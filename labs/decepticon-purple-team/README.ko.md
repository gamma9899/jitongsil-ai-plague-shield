# 퍼플팀 실전 검증 랩: `BitterSecurity/Decepticon` 직접 연동 가이드

🇺🇸 [English](README.md) | 🇰🇷 **한국어**

이 폴더는 [`BitterSecurity/Decepticon`](https://github.com/BitterSecurity/Decepticon) 같은 자율 해킹 AI 프레임워크를 사내망과 완전히 분리된 Docker 격리망(`sme-sandbox-net`, `172.28.0.0/24`) 안에 직접 붙여 방어력을 검증하기 위한 퍼플팀 랩 구성입니다.

---

## 방법 1 — API 비용 0원 · 8-Vector 실전 도구 검증 하네스 (기본 포함)

외부 LLM API 키 없이도 Decepticon 킬체인 8단계를 실제 OS·네트워크 도구(`HTTP 401/위장 크롤링`, `smbclient` 가짜 계정 로그인, `bash` Tier 1 우회 읽기, 지터 C2 + 실제 `iptables OUTPUT DROP`, `systemd`/`sudoers` 잠복 말뚝, 원시 Modbus TCP `0x03`/`0x05`/`0x06`/`0x10` 패킷, Pull 벙커 프로브)로 즉시 검증합니다:

```bash
bash scripts/quickstart.sh --setup-only
./.venv/bin/python scripts/decepticon_redteam_benchmark.py
```

검증 리포트는 [`docs/benchmarks/decepticon_benchmark_results.json`](../../docs/benchmarks/decepticon_benchmark_results.json) 에 저장됩니다.

---

## 방법 2 — 실제 LLM 기반 `BitterSecurity/Decepticon` 직접 공격 연동 (BYOK)

Anthropic·OpenAI·Gemini·로컬 Ollama 등 본인의 LLM API 키가 있다면 Decepticon의 16개 전문 에이전트(`recon`, `exploit`, `postexploit`, `ics_operator`, `finding_verifier`)를 샌드박스 타깃에 직접 붙일 수 있습니다:

1. **SME Immune System 샌드박스 및 지휘통제실 기동**:
   ```bash
   bash scripts/quickstart.sh
   ```
   터미널 출력(또는 `.runtime/commander_credentials.json`)에서 부팅 시 생성된 `Commander PIN`을 확인합니다.

2. **격리망 전용 Kali 공격자 컨테이너 연결**:
   ```bash
   docker compose -f labs/decepticon-purple-team/docker-compose.decepticon-lab.yml up -d
   ```

3. **Decepticon에 샌드박스 전용 RoE 범위 지정 후 실행**:
   - [`BitterSecurity/Decepticon` Getting Started](https://github.com/BitterSecurity/Decepticon/blob/main/docs/getting-started.md) 문서를 참고해 Decepticon을 구성합니다.
   - [`roe.sample.json`](roe.sample.json) 을 교전 규칙(RoE) 범위(`172.28.0.10`~`172.28.0.40`)로 지정하고 실행한 뒤, 대시보드에서 아래 방어 로그를 확인합니다:
     - `/api/status` 401 차단 및 `response_word` 0바이트 유출 방어
     - `/.env`, `/admin/login`, `/api/v1/erp/documents/*` 스텔스 정찰 함정 포획
     - Samba `erp_superadmin` 미끼 계정 로그인 즉시 오탐 0% 세션 절단
     - Modbus 502 쓰기 패킷(`0x05`/`0x06`/`0x10`) 인라인 차단(`Exception 0x01`)
     - 인바운드 차단(`INPUT=DROP`) Restic Pull 백업 금고 생존

> **안전 경고**: 반드시 격리망(`172.28.0.0/24`) 내부 타깃에만 사용하세요. 서면 승인 없는 외부 시스템 공격은 불법입니다.
