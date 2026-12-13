const COPY = {
  en: {
    pageTitle: "SME Immune System — AI Agent Plague Shield",
    brandName: "SME Immune System",
    navTour: "Live Product Tour",
    navGuardhouse: "Guardhouse Demo",
    navArchitecture: "9-Layer Doctrine",
    navStorage: "NAS-less Safe-Zone",
    navLimits: "Red-Team Limits",
    navGithub: "GitHub Repo",
    heroEyebrow: "OPEN-SOURCE · MIT LICENSE · EN / KO",
    heroTitle: "Military-Doctrine Defense for SMEs Against Cyber AI Agents.",
    heroSubtitle:
      "Zero SOC staff required. Staff work with zero daily friction while autonomous ransomware and stealth AI spies are halted by an Out-of-Band Guardhouse passphrase, 0.1s non-LLM OS containment, and an inbound-blocked Pull Restic bunker.",
    heroCtaGithub: "Explore on GitHub",
    heroCtaDemo: "Try Guardhouse Demo",
    metric1Label: "Non-LLM OS Freeze & SMB Cutoff",
    metric2Val: "0 Bytes",
    metric2Label: "File Body Sent to AI",
    metric3Label: "Unit + 4-Node E2E Tests",
    metric4Label: "Default Mock / Local Ollama",
    heroFrameCaption: "Live 4-Container Sandbox Command Center",
    zoomHint: "Click to expand",
    philEyebrow: "WHY WE BUILT THIS",
    philTitle: "Four Architectural Rules We Refused to Compromise On",
    philLead:
      "Enterprise SOC stacks fail small manufacturers and offices. We discarded bloated patterns and built hard deterministic boundaries where latency and confidentiality matter most.",
    ap1Title: "Zero LLMs in the 0.1s Containment Path",
    ap1Body:
      "Sub-second interception relies strictly on kernel-fast rules, cold-file age checks, process-folder affinity, and Shannon entropy (< 1% CPU). LLMs only profile zero-byte metadata and write plain-language post-incident briefs.",
    ap1Reject: "Rejected: Prompting AI agents inside real-time file hooks",
    ap2Title: "Zero File-Body Bytes Ever Leave or Reach AI",
    ap2Body:
      "Blueprints, customer contracts, and accounting databases never cross into model prompts. Value Triage and Command Center analyze folder trees, extensions, sizes, and mtime timestamps only.",
    ap2Reject: "Rejected: Uploading proprietary drawings or spreadsheets to LLM APIs",
    ap3Title: "Reversible SIGSTOP Pause Beats 3 AM Popups",
    ap3Body:
      "Ransomware encrypts thousands of drawings in 10 seconds. Suspicious tasks are frozen safely via SIGSTOP at once; legitimate staff unfreeze in 3 seconds with the daily passphrase while Copy-on-Write recovers touched files.",
    ap3Reject: 'Rejected: Asking owners "Allow SMB burst?" while files disappear',
    ap4Title: "Hardcoded Passive-Only Mode for Legacy PLCs",
    ap4Body:
      "OT/PLC gear running Modbus 502 is detected automatically and blocked at schema and runner level from receiving active exploit packets, preventing unplanned factory floor halts.",
    ap4Reject: "Rejected: Running aggressive vulnerability scanners across OT ports",
    tourEyebrow: "LIVE SANDBOX SCREENSHOTS",
    tourTitle: "Inspect Every Operational Screen Before You Install",
    tourLead:
      "Every screenshot below was captured live against our 4-container Docker sandbox. Toggle EN / 한국어 in the header to switch both captions and live UI screenshots.",
    zoomBtn: "Expand Screenshot",
    demoEyebrow: "INTERACTIVE SECURITY CONCEPT",
    demoTitle: "Why Prompt Injection Cannot Beat an Out-of-Band Passphrase",
    demoLead:
      "Even if a clever AI agent steals a workstation shell, today's response word lives strictly off-host (e.g., whiteboard or morning briefing) and the server validates only a salted SHA-256 hash. Test the checkpoint live right here.",
    demoChallengeWord: "ALPHA",
    demoAnswerWord: "DIAMOND",
    demoChallengeLabel: "Today's Challenge:",
    demoRevealBtn: "Simulate Whiteboard Peek",
    demoHideBtn: "Hide Whiteboard Peek",
    demoOffhostNote: "Off-host Whiteboard Response:",
    demoInputLabel: "Enter Today's Guardhouse Response Word",
    demoPlaceholder: "Type a guess or DIAMOND...",
    demoSubmitBtn: "Verify",
    demoResetBtn: "Reset Drill",
    demoHint: "Browser simulation matching core-agents/guardhouse/challenge.py",
    demoEventLog:
      "<strong>[0.1s INTERCEPT]</strong> Unrecognized script <code>python3 /tmp/exfil.py</code> opened Tier 1 CAD asset <code>engine_housing.dwg</code>.<br/><strong>[ACTION TAKEN]</strong> Process frozen immediately via <code>SIGSTOP</code> pending Guardhouse clearance.",
    demoBadgeFrozen: "STAGE 1 · SIGSTOP PAUSED",
    demoBadgeOk: "CLEARED · SIGCONT RESUMED",
    demoBadgeLocked: "STAGE 2 · SMB CUTOFF & SIGKILL",
    demoStrikesFmt: (n) => `Wrong Tries: ${n} / 3`,
    demoFeedbackInitial:
      "Try entering any wrong word 3 times (like a blind AI attacker) or reveal the whiteboard answer to resume work cleanly.",
    demoFeedbackWrong: (n) =>
      `Incorrect passphrase (Attempt ${n} of 3). Process remains frozen — ${3 - n} attempt(s) left before NAS SMB cutoff.`,
    demoFeedbackLocked:
      "3 failed Guardhouse checks! Simulated NAS SMB session terminated and rogue process killed (SIGKILL).",
    demoFeedbackOk:
      "Salted SHA-256 digest matched! Process unfrozen via SIGCONT and whitelisted for today's shift.",
    demoFeedbackEmpty: "Enter a passphrase word to test verification.",
    archEyebrow: "DEFENSE IN DEPTH",
    archTitle: "9-Layer Military-Doctrine Defense Mapping",
    archLead:
      "High-reliability base security: frictionless clearance for authorized staff, layered deception and deterministic containment for probing cyber agents.",
    tblCol1: "Military Concept",
    tblCol2: "Repository Module",
    tblCol3: "Runtime Behavior",
    storEyebrow: "ZERO-BUDGET TO HARDWARE BUNKER",
    storTitle: "Strong Defense Even Without a Dedicated NAS",
    storLead:
      "Small shops without a separate NAS immediately seal snapshots inside a 0700 + 0444/0555 + SHA-256 Local Safe-Zone, while Storage Advisor alerts only when physical separation genuinely improves survivability.",
    qsEyebrow: "AI AGENT OR 3-LINE TERMINAL",
    qsTitle: "Let Your Coding Agent Install It — Or Run 3 Lines Manually",
    qsTabAgent: "Ask Your AI Agent",
    qsTabManual: "Manual Terminal (3 Lines)",
    qsCopyPromptBtn: "Copy Prompt",
    qsCopyCmdBtn: "Copy Commands",
    qsCopiedBtn: "Copied!",
    qsAgentsLink: "Read AGENTS.md Runbook ->",
    qsAgentPrompt:
      "Clone https://github.com/gamma9899/jitongsil-ai-plague-shield.git, read AGENTS.md, run bash scripts/quickstart.sh --check and --setup-only inside the isolated Docker sandbox (DRY_RUN=true, $0 mock mode), verify pytest, and start the dashboard on http://127.0.0.1:8000/?lang=en.",
    qsManualCmd:
      "git clone https://github.com/gamma9899/jitongsil-ai-plague-shield.git\ncd jitongsil-ai-plague-shield\nbash scripts/quickstart.sh",
    qsAgentNote:
      "Works with Claude Code, Cursor, Codex, Antigravity, Gemini CLI & Windsurf. Follows auditable AGENTS.md rules instead of blind curl | bash scripts.",
    qsManualNote:
      "Requires Docker + Python 3.11+ + Node.js 20+. Runs safely inside the isolated sme-sandbox-net bridge with DRY_RUN=true and LLM_MOCK_MODE=true by default ($0 API cost).",
    honEyebrow: "NO SECURITY SNAKE OIL",
    honTitle: "Honest Red-Team Assessment",
    honLead:
      "Strong engineering names its exact boundaries clearly. Here is what holds mathematically today and where physical separation or human policy stays essential.",
    honPassTag: "HARD ARCHITECTURAL GUARANTEES",
    honPassTitle: "What Frontier AI Agents Cannot Brute-Force",
    honLimitTag: "REALISTIC BOUNDARIES & ROADMAP",
    honLimitTitle: "3 Honest Limits Clearly Disclosed",
    footerCopy: "SME Immune System · Built for small factories & offices without SOC teams.",
    lightboxClose: "Close (Esc)",
    screenshots: [
      {
        file: "01-command-center-hero.png",
        tab: "01 Command Center",
        step: "01 / 07 · COMMAND CENTER",
        title: "Zero-Click Auto-Profiling & Tier 1 Overview",
        desc: "Profiles business assets from 0-byte filenames/mtimes alone, highlights critical Tier 1 shares, and locks Modbus 502 factory PLCs to Passive-Only mode."
      },
      {
        file: "02-guardhouse-and-counter-ai.png",
        tab: "02 Guardhouse & Traps",
        step: "02 / 07 · COUNTER-AI WAR ROOM",
        title: "Out-of-Band Passphrase & 6 Counter-AI Traps",
        desc: "Displays today's off-host Challenge/Response checkpoint (ALPHA / DIAMOND) alongside AI tarpits, honey-cred traps, persistence sweeps, and egress customs."
      },
      {
        file: "03-control-panel-and-reports.png",
        tab: "03 Drills & Reports",
        step: "03 / 07 · MODULE 4 TRANSLATOR",
        title: "One-Click Sandbox Drills & 3-Line Executive Briefs",
        desc: "Safe sandbox drill triggers paired with Pydantic-structured non-expert reports summarizing What Happened, Business Impact, and Current Protection Status."
      },
      {
        file: "04-health-control-center.png",
        tab: "04 Health Score (1-4)",
        step: "04 / 07 · HEALTH CONTROL CENTER",
        title: "0-100 Operations Score & Top Per-Item Controls",
        desc: "Allows owners to audit every container, Tier 1 classifier, INPUT=DROP Pull Bunker, and storage health check individually in 1 click."
      },
      {
        file: "05-health-items-detail.png",
        tab: "05 Checklist (5-10)",
        step: "05 / 07 · PER-ITEM REMEDIATION",
        title: "Weak Password Hardening, OT Lock & Anti-APT Checks",
        desc: "Isolated 1-click fixes for weak SMB passwords (admin/1234 -> hardened with rollback), 24/7 patrol sweeps, persistence baseline diffs, and egress checks."
      },
      {
        file: "06-nasless-safe-zone-advisor.png",
        tab: "06 Local Safe-Zone",
        step: "06 / 07 · NAS-LESS RESILIENCE",
        title: "Local Immutable Safe-Zone (0700 + 0444/0555 + SHA-256)",
        desc: "Preview mode (SIMULATE_NO_NAS=true) showing automated single-disk hardware risk alert plus kernel-sealed read-only SHA-256 snapshots."
      },
      {
        file: "07-storage-hardware-guide.png",
        tab: "07 Hardware Guide",
        step: "07 / 07 · BUDGET STORAGE TIERS",
        title: "Transparent $0 -> Under $80 -> $200-$280 Setup Steps",
        desc: "Actionable post-purchase steps from free local Safe-Zone to rotating offline USB air-gapping and Intel N100 Pull Backup Bunkers."
      }
    ],
    doctrine: [
      {
        concept: "Command Center (Ops Intel)",
        module: "core-agents/command_center/",
        behavior: "Zero-click startup scan classifies business domain & Tier 1 folders from metadata only (0 file bytes)."
      },
      {
        concept: "Out-of-Band Guardhouse Gate",
        module: "core-agents/guardhouse/",
        behavior: "Answer stays off-host; salted SHA-256 validation (hmac.compare_digest) defeats prompt injection."
      },
      {
        concept: "Fake Secret Minefield",
        module: "endpoint-daemon/",
        behavior: "Opening bait files never touched by normal staff triggers instant alert (IN_OPEN)."
      },
      {
        concept: "Honey-Cred Lure (0% FP)",
        module: "core-agents/counter_ai/traps.py",
        behavior: "Synthetic credentials (erp_superadmin) flag goal-driven intruders with zero false positives."
      },
      {
        concept: "Swamp Labyrinth (AI Tarpit)",
        module: "core-agents/counter_ai/tarpit.py",
        behavior: "Feeds endless sluggish synthetic folders to burn attacker context, time, and tokens."
      },
      {
        concept: "Tool Affinity + 24h Intent",
        module: "endpoint-daemon/daemon.py",
        behavior: "Flags rogue scripts (python3/curl) reading even 1 Tier 1 file plus 24h cumulative stealth scoring."
      },
      {
        concept: "Nightly Persistence Sweep",
        module: "core-agents/counter_ai/persistence_sweep.py",
        behavior: "24h scheduler hashes cron, profile.d, SSH keys, and UID 0 accounts to catch stealth implants."
      },
      {
        concept: "Egress Customs & Watermarks",
        module: "core-agents/counter_ai/egress_monitor.py",
        behavior: "5m patrols detect non-allowlisted outbound sockets & periodic C2 beacons (CV); watermarks track leaks."
      },
      {
        concept: "Pull Bunker & Safe-Zone",
        module: "backup-vault/ & storage_advisor/",
        behavior: "INPUT=DROP Pull Restic vault plus NAS-less 0700/0444+SHA-256 Safe-Zone and midnight passphrase rotation."
      }
    ],
    tiers: [
      {
        price: "$0 · APPLY NOW",
        title: "Local Immutable Safe-Zone",
        desc: "Immediate kernel-level protection using existing spare disk headroom for 1-3 PC offices.",
        bullets: [
          "0700 owner isolation blocks guest inspection",
          "0444/0555 read-only seal causes PermissionError on tamper",
          "SHA-256 manifest verifies 100% file integrity"
        ]
      },
      {
        price: "UNDER $80 · AIR-GAP",
        title: "2 Rotating Offline USB Drives / Object Lock",
        desc: "True physical separation on a tiny budget: unplugged media cannot be encrypted over LAN.",
        bullets: [
          "Copy sealed Safe-Zone snapshots weekly to alternate drives",
          "Safe-eject and lock idle drive off-line",
          "Or point Restic to S3 Object Lock (WORM bucket)"
        ]
      },
      {
        price: "$200-$280 · RECOMMENDED",
        title: "Dedicated Intel N100 Pull Bunker",
        desc: "Unattended 24/7 bunker pulling snapshots via read-only vault_ro with zero inbound ports.",
        bullets: [
          "INPUT=DROP drops 100% of probes from compromised PCs",
          "Separate hardware survives disk death or local root hijack",
          "Scores 96/100 optimal resilience in Health tab"
        ]
      }
    ],
    honestPass: [
      "Out-of-Band Guardhouse: Response word never touches disk; salted SHA-256 blocks prompt injection and deduction.",
      "Inbound-Dropped Pull Vault & 0444 Safe-Zone: Compromised workstations have no write or delete path into Restic snapshots.",
      "Zero-False-Positive Honey-Creds & Bait Files: Synthetic accounts/files catch probing cyber agents immediately.",
      "Sub-Second High-Velocity Cutoff: Mass encryption or sudden bulk exfil triggers immediate OS SIGSTOP and SMB severing."
    ],
    honestLimits: [
      "Kernel Rootkits / Full Physical Root: An attacker who already owns kernel privileges on the exact same machine can terminate userspace daemons — physically isolated Pull Bunkers or offline USB rotation remain essential.",
      "In-Memory Living-off-the-Land: Malicious code injected inside an employee's open CAD/ERP app reading one drawing slowly during business hours resembles legitimate use at syscall level (mitigated via Egress Customs and Watermarks).",
      "Human Social Engineering & Pilot Scope: Phone/chat phishing cannot be solved purely in software, and this repo targets Docker sandbox pilot verification (review SECURITY.md before pointing actions at live hosts)."
    ]
  },
  ko: {
    pageTitle: "SME Immune System — 중소기업·공장용 AI 면역 보안 체계",
    brandName: "SME · 지휘통제실",
    navTour: "실제 화면 투어",
    navGuardhouse: "위병소 암구호 체험",
    navArchitecture: "군대식 9중 방어",
    navStorage: "NAS 없는 보안구역",
    navLimits: "솔직한 한계 공개",
    navGithub: "GitHub 저장소",
    heroEyebrow: "오픈소스 · MIT 라이선스 · 한/영 실시간 전환",
    heroTitle: "보안팀 없는 중소기업·공장을 지키는 군대식 AI 면역 방어 체계.",
    heroSubtitle:
      "정상 직원의 업무는 방해 없이 100% 굴러가면서, 외부 침투 랜섬웨어와 자율 해킹 AI 스파이는 Out-of-Band 위병소 암구호·0.1초 비-AI OS 동결·인바운드 차단 Pull Restic 벙커로 즉각 차단합니다.",
    heroCtaGithub: "GitHub에서 코드 보기",
    heroCtaDemo: "위병소 암구호 체험하기",
    metric1Label: "비-AI 즉시 OS 동결·SMB 절단",
    metric2Val: "0 바이트",
    metric2Label: "AI에 전달되는 파일 본문",
    metric3Label: "단위 + 4노드 E2E 검증",
    metric4Label: "기본 Mock / 로컬 Ollama 실행",
    heroFrameCaption: "4컨테이너 격리 샌드박스 지휘통제실 실사 화면",
    zoomHint: "클릭하여 크게 보기",
    philEyebrow: "설계 철학과 안티패턴",
    philTitle: "절대 타협하지 않고 버린 4가지 대기업용 안티패턴",
    philLead:
      "수억 원대 대기업 SOC 스택은 전담 인력이 없는 공장·사무실에서 오히려 독이 됩니다. 실효성과 안전성이 검증된 경량 결정론적 규칙만으로 핵심을 설계했습니다.",
    ap1Title: "0.1초 실시간 차단 경로에서 LLM 100% 배제",
    ap1Body:
      "랜섬웨어 동결과 소켓 차단은 CPU 1% 미만의 규칙·냉동파일 나이·프로세스 궁합·Shannon 엔트로피로 처리합니다. AI는 0바이트 메타데이터 분류와 사후 3줄 보고서 번역에만 쓰입니다.",
    ap1Reject: "배제함: 실시간 파일 감시 훅마다 무거운 LLM API 호출",
    ap2Title: "기밀 파일 본문(내용)은 단 1바이트도 AI에 비전송",
    ap2Body:
      "납품 CAD 도면, 계약서, 회계 DB 내용은 AI 프롬프트에 절대 들어가지 않습니다. 지휘통제실은 폴더 구조·파일명·확장자·용량·수정일 메타데이터만 분석합니다.",
    ap2Reject: "배제함: 사내 기밀 도면/장부 본문을 외부 모델에 전송",
    ap3Title: "새벽 팝업 대신 선(先) SIGSTOP 동결 · 후(後) 3줄 보고",
    ap3Body:
      "랜섬웨어는 10초 만에 수천 개 파일을 암호화합니다. 의심 작업은 즉시 OS 동결(SIGSTOP) 후 Copy-on-Write로 복구하고, 정상 직원 작업은 위병소 답어로 3초 만에 재개합니다.",
    ap3Reject: "배제함: 암호화가 진행되는 동안 관리자에게 허용 여부 질문",
    ap4Title: "공장 생산설비(PLC · Modbus 502) 코드 레벨 절대 보호",
    ap4Body:
      "산업용 설비가 탐지되면 스키마와 실행 엔진에서 공격 패킷 전송을 하드코딩으로 차단하고 비파괴 상태 점검(Passive Only)만 허용해 라인 중단을 방지합니다.",
    ap4Reject: "배제함: 구형 설비 포트에 무거운 취약점 스캔 패킷 발사",
    tourEyebrow: "라이브 샌드박스 실사 캡처",
    tourTitle: "설치 전에 7개 실제 운영 화면을 직접 확인하세요",
    tourLead:
      "아래 이미지는 실제 4노드 Docker 샌드박스 위에서 가동 중인 대시보드를 그대로 캡처했습니다. 상단 EN / 한국어 버튼을 누르면 설명과 스크린샷이 함께 전환됩니다.",
    zoomBtn: "스크린샷 확대",
    demoEyebrow: "핵심 보안 원리 라이브 체험",
    demoTitle: "프롬프트 인젝션으로 절대 못 뚫는 Out-of-Band 위병소 암구호",
    demoLead:
      "해킹 AI가 직원 PC 권한을 장악하더라도 오늘의 답어는 PC 바깥(현장 화이트보드·아침 조회)에만 존재하고 서버는 솔트 적용 SHA-256 해시만 비교합니다. 아래에서 직접 테스트해 보세요.",
    demoChallengeWord: "태극",
    demoAnswerWord: "금강산",
    demoChallengeLabel: "오늘의 문어(Challenge):",
    demoRevealBtn: "사장님 답어 미리보기",
    demoHideBtn: "답어 숨기기",
    demoOffhostNote: "PC 바깥(화이트보드) 오늘의 답어:",
    demoInputLabel: "오늘의 위병소 답어를 입력하세요",
    demoPlaceholder: "오답 3회 테스트 또는 답어 입력...",
    demoSubmitBtn: "수하 확인",
    demoResetBtn: "훈련 초기화",
    demoHint: "실제 core-agents/guardhouse/challenge.py 로직 브라우저 시뮬레이션",
    demoEventLog:
      "<strong>[0.1초 위병소 포착]</strong> 비인가 스크립트 <code>python3 /tmp/exfil.py</code>가 Tier 1 도면 <code>engine_housing.dwg</code> 열람 시도.<br/><strong>[자동 조치 완료]</strong> 암구호 확인 전까지 <code>SIGSTOP</code>으로 즉시 동결했습니다.",
    demoBadgeFrozen: "1단계 · SIGSTOP 일시 동결",
    demoBadgeOk: "암구호 통과 · SIGCONT 작업 재개",
    demoBadgeLocked: "2단계 · NAS SMB 절단 및 격멸",
    demoStrikesFmt: (n) => `오답 횟수: ${n} / 3`,
    demoFeedbackInitial:
      "눈먼 해킹 AI처럼 아무 오답이나 3번 넣어 보거나, '사장님 답어 미리보기'로 답어를 확인해 3초 복구를 체험해 보세요.",
    demoFeedbackWrong: (n) =>
      `위병소 답어 불일치 (${n}/3회). 프로세스 동결 상태 유지 — NAS 공유폴더 즉시 절단까지 ${3 - n}회 남았습니다.`,
    demoFeedbackLocked:
      "암구호 3회 오답! 모의 NAS SMB 세션을 즉시 절단하고 의심 프로세스를 SIGKILL로 격멸했습니다.",
    demoFeedbackOk:
      "솔트 SHA-256 해시 일치! SIGCONT로 직원의 작업을 0.1초 만에 재개하고 금일 허용 목록에 등록했습니다.",
    demoFeedbackEmpty: "답어 단어를 입력한 뒤 확인을 눌러주세요.",
    archEyebrow: "심층 방어 아키텍처",
    archTitle: "군대식 9중 방첩 교리 & 모듈 매핑",
    archLead:
      "인가된 내부 인원은 거슬림 없이 빠르게 통과하고, 의도와 욕망을 가진 외부 탐색 AI는 함정·미로·세관에 스스로 걸려들게 설계했습니다.",
    tblCol1: "군대식 방어 개념",
    tblCol2: "실제 코드 모듈",
    tblCol3: "실시간 작동 방식",
    storEyebrow: "0원 대안부터 물리 벙커까지",
    storTitle: "별도 NAS가 없는 소규모 사무실에서도 방어력을 유지합니다",
    storLead:
      "전용 NAS가 없다면 기존 디스크 여유 공간에 0700 + 0444/0555 + SHA-256 로컬 불변 보안구역을 1클릭 생성하고, 물리 분리가 꼭 필요한 시점에만 예산별 하드웨어를 안내합니다.",
    qsEyebrow: "AI 에이전트 또는 터미널 3줄 실행",
    qsTitle: "AI 코딩 에이전트에게 설치를 맡기거나 터미널 3줄로 바로 실행하세요",
    qsTabAgent: "AI 에이전트에게 맡기기",
    qsTabManual: "터미널 직접 실행 (3줄)",
    qsCopyPromptBtn: "프롬프트 복사",
    qsCopyCmdBtn: "명령어 복사",
    qsCopiedBtn: "복사 완료!",
    qsAgentsLink: "AGENTS.md 안전 런북 보기 ->",
    qsAgentPrompt:
      "https://github.com/gamma9899/jitongsil-ai-plague-shield.git 저장소를 클론하고 AGENTS.md 안전 절차에 따라 bash scripts/quickstart.sh --check 및 --setup-only로 Docker 격리 샌드박스(DRY_RUN=true, API 비용 0원)를 설치·pytest 검증한 뒤 대시보드를 http://127.0.0.1:8000/?lang=ko 에서 띄워줘.",
    qsManualCmd:
      "git clone https://github.com/gamma9899/jitongsil-ai-plague-shield.git\ncd jitongsil-ai-plague-shield\nbash scripts/quickstart.sh",
    qsAgentNote:
      "Claude Code, Cursor, Codex, Antigravity, Gemini CLI, Windsurf 지원 · 출처 모를 curl | bash 대신 공개된 AGENTS.md 런북대로 검증 후 실행합니다.",
    qsManualNote:
      "Docker + Python 3.11+ + Node.js 20+ 환경에서 DRY_RUN=true, LLM_MOCK_MODE=true(API 비용 0원) 및 격리 네트워크 sme-sandbox-net 내부에서만 안전하게 구동됩니다.",
    honEyebrow: "과장 없는 투명성",
    honTitle: "최상위 자율 AI 에이전트 대비 솔직한 자가 진단",
    honLead:
      "신뢰할 수 있는 오픈소스 보안 도구는 강점만큼 한계도 정직하게 공개해야 합니다. 수학적 방어벽과 물리 분리·사람 교육이 필요한 경계를 명확히 분리했습니다.",
    honPassTag: "수학·물리적으로 못 뚫는 방어벽",
    honPassTitle: "최첨단 AI 에이전트도 우회 불가능한 4대 벽",
    honLimitTag: "정직한 한계 및 향후 로드맵",
    honLimitTitle: "스스로 공개하는 3가지 현실적 경계",
    footerCopy: "SME Immune System · 보안 인력 없는 중소기업·공장을 위한 오픈소스 면역 체계",
    lightboxClose: "닫기 (Esc)",
    screenshots: [
      {
        file: "01-command-center-hero.png",
        tab: "01 지휘통제실 메인",
        step: "01 / 07 · COMMAND CENTER",
        title: "무클릭 자율 프로파일링 & Tier 1 핵심 보호 현황",
        desc: "사용자가 업종을 고르지 않아도 파일명·수정일(0바이트)만으로 핵심 폴더(Tier 1)를 선별하고 공장 PLC(Modbus 502)를 Passive 전용으로 잠급니다."
      },
      {
        file: "02-guardhouse-and-counter-ai.png",
        tab: "02 위병소·방첩실",
        step: "02 / 07 · COUNTER-AI WAR ROOM",
        title: "Out-of-Band 위병소 암구호 & 6대 대 AI 함정",
        desc: "오늘의 문어/답어(태극/금강산)와 AI 타르핏 미로, 가짜 계정 덫, 잠복 말뚝 수색, 출구 세관, 24시간 자율 순찰 로그를 한눈에 관리합니다."
      },
      {
        file: "03-control-panel-and-reports.png",
        tab: "03 훈련 제어·3줄 보고",
        step: "03 / 07 · MODULE 4 TRANSLATOR",
        title: "원클릭 실전 훈련 제어판 & 비전문가 3줄 한국어 보고서",
        desc: "샌드박스 랜섬웨어·스파이 훈련 버튼과 함께 무슨 일인지 / 방치 시 피해 / 조치 상태를 요약하는 Pydantic 구조화 보고서를 제공합니다."
      },
      {
        file: "04-health-control-center.png",
        tab: "04 상태 점검 (1~4)",
        step: "04 / 07 · HEALTH CONTROL CENTER",
        title: "실시간 운영 점수(0~100점) & 항목별 1클릭 제어",
        desc: "4노드 격리망, Tier 1 보호, INPUT=DROP Pull 벙커, 로컬 보안구역 상태를 '왜 중요한가요?' 쉬운 설명과 함께 1클릭으로 제어합니다."
      },
      {
        file: "05-health-items-detail.png",
        tab: "05 상세 항목 (5~10)",
        step: "05 / 07 · PER-ITEM REMEDIATION",
        title: "약한 NAS 비번 차단·OT 가드레일·잠복·출구 세관 점검",
        desc: "약한 admin/1234 비번 자동 강화(직원 안내문 복사 & 1클릭 롤백 포함), 24시간 순찰, 잠복 말뚝 제거, 출구 소켓 검사를 개별 실행합니다."
      },
      {
        file: "06-nasless-safe-zone-advisor.png",
        tab: "06 로컬 보안구역",
        step: "06 / 07 · NAS-LESS RESILIENCE",
        title: "NAS 없는 사무실용 로컬 불변 보안구역 (0444/0555 + SHA-256)",
        desc: "SIMULATE_NO_NAS=true 미리보기에서 단일 디스크 위험 구매 권장 알림과 읽기 전용(0444/0555) SHA-256 무결성 검증 동작을 확인할 수 있습니다."
      },
      {
        file: "07-storage-hardware-guide.png",
        tab: "07 저장소 구매 가이드",
        step: "07 / 07 · BUDGET STORAGE TIERS",
        title: "0원 → 10만 원 이하 → 25~35만 원대 예산별 구매 후 설치 순서",
        desc: "로컬 보안구역, USB 외장하드 2대 주간 교대, Intel N100 미니PC Pull 벙커 연결까지 비전문가도 따라 할 수 있는 단계별 가이드를 제공합니다."
      }
    ],
    doctrine: [
      {
        concept: "지휘통제실 (작전참모)",
        module: "core-agents/command_center/",
        behavior: "설치 즉시 파일 이름·날짜 메타데이터(본문 0바이트)만으로 업종 무관 맞춤형 전략 및 Tier 1 폴더 자동 편성"
      },
      {
        concept: "위병소 Out-of-Band 암구호",
        module: "core-agents/guardhouse/",
        behavior: "답어는 PC 바깥에만 공유하며 솔트 SHA-256 비교(hmac.compare_digest)로 프롬프트 인젝션 원천 무력화"
      },
      {
        concept: "가짜 기밀 지뢰밭",
        module: "endpoint-daemon/",
        behavior: "정상 직원이 절대 열지 않는 미끼 문서를 침입 에이전트가 읽는 순간(IN_OPEN) 즉시 포착"
      },
      {
        concept: "가짜 보물지도 계정 (오탐 0%)",
        module: "core-agents/counter_ai/traps.py",
        behavior: "미끼 파일에 심은 erp_superadmin 등 가짜 자격증명으로 로그인 시도 시 오탐 0% 확정 차단"
      },
      {
        concept: "늪지대 미로 (AI Tarpit)",
        module: "core-agents/counter_ai/tarpit.py",
        behavior: "수상한 탐색 에이전트에게 끝없는 가짜 비밀 디렉토리를 저속 응답해 시간과 API 토큰을 고갈시킴"
      },
      {
        concept: "도구 궁합 + 24시간 의도 궤적",
        module: "endpoint-daemon/daemon.py",
        behavior: "python3/curl 등 비인가 스크립트의 Tier 1 단건 읽기 즉시 포착 + 24시간 누적 점수로 저속 스파이 색출"
      },
      {
        concept: "야간 잠복 말뚝 수색",
        module: "core-agents/counter_ai/persistence_sweep.py",
        behavior: "24시간 자동 순찰이 cron·profile.d·SSH 키·UID 0 계정 해시 변동을 비교해 재부팅 잠복 파일 적발"
      },
      {
        concept: "출구 세관 · 추적 워터마크",
        module: "core-agents/counter_ai/egress_monitor.py",
        behavior: "5분 주기 순찰로 비인가 외부 IP·주기적 비콘(CV) 탐지 + 사외 유출 문서 열람 시 역추적 경보"
      },
      {
        concept: "지하 Pull 벙커 + 로컬 보안구역",
        module: "backup-vault/ & storage_advisor/",
        behavior: "인바운드 차단(INPUT=DROP) Pull Restic 금고 + NAS 없는 환경용 0444/0555 보안구역 + 자정 암구호 교체"
      }
    ],
    tiers: [
      {
        price: "0원 · 지금 바로 적용",
        title: "로컬 불변 보안구역 (Local Safe-Zone)",
        desc: "NAS 구매 전에도 기존 디스크 여유 공간만으로 1~3인 사무실 핵심 자산을 즉시 봉인합니다.",
        bullets: [
          "0700 소유자 격리로 게스트·타 프로세스 열람 차단",
          "0444/0555 읽기 전용 봉인으로 랜섬웨어 덮어쓰기 커널 거부",
          "SHA-256 매니페스트로 1바이트 변조까지 즉시 적발"
        ]
      },
      {
        price: "10만 원 이하 · 물리 에어갭",
        title: "USB 외장하드 2대 주간 교대 / Object Lock",
        desc: "가장 저렴하게 물리 분리 백업을 확보하는 방법: 선을 뽑아둔 디스크는 절대 해킹되지 않습니다.",
        bullets: [
          "매주 번갈아 봉인 스냅샷을 외장하드로 복사 후 안전 분리",
          "하드 1대가 연결 중 공격받아도 서랍 속 다른 1대는 100% 생존",
          "클라우드 WORM Object Lock 버킷 연동 선택 가능"
        ]
      },
      {
        price: "25~35만 원대 · 가장 권장",
        title: "저전력 Intel N100 미니PC 전용 Pull 벙커",
        desc: "직원 PC·NAS가 모두 감염되어도 살아남는 무관리 24시간 인바운드 차단 백업 벙커입니다.",
        bullets: [
          "INPUT=DROP 방화벽으로 랜섬웨어의 벙커 접근 자체를 차단",
          "읽기 전용 vault_ro 계정으로 벙커가 직접 스냅샷을 끌어옴(Pull)",
          "점검 대시보드 저장소 회복력 96/100점 최상 등급 달성"
        ]
      }
    ],
    honestPass: [
      "Out-of-Band 위병소 암구호: 답어가 PC 디스크에 없으며 솔트 SHA-256 해시 비교만 수행해 프롬프트 인젝션이나 추론으로 뚫을 수 없습니다.",
      "INPUT=DROP Pull 벙커 & 0444 보안구역: PC나 NAS가 뚫려도 백업 저장소로 들어가는 쓰기·삭제 경로가 존재하지 않습니다.",
      "가짜 보물지도 계정 & Read-Honeytoken: 목표 지향적 AI 에이전트가 미끼를 건드리는 순간 오탐 0%로 정체가 드러납니다.",
      "0.1초 고속 변조 차단: 대량 암호화나 급격한 대량 유출 시도는 OS SIGSTOP 및 NAS SMB 세션 절단으로 즉시 멈춥니다."
    ],
    honestLimits: [
      "OS 커널 루트킷 및 물리 root 탈취: 단일 PC 커널을 완전히 장악해 유저스페이스 데몬 자체를 끄는 경우까지 한 PC 안에서 막을 수는 없으므로 물리 분리 Pull 벙커나 오프라인 USB 교대를 반드시 권장합니다.",
      "정상 앱 메모리 내부 초저속 기생(Living-off-the-Land): 직원이 켜둔 CAD·ERP 메모리 내부에서 낮 시간에 하루 1개씩만 읽는 행위는 OS 수준 구분이 어렵습니다(출구 세관과 워터마크로 완화).",
      "사람 대상 사회공학 & 파일럿 범위: 전화·메신저로 직원에게 직접 답어를 묻는 피싱은 사내 교육 영역이며, 본 저장소는 Docker 샌드박스 파일럿 검증용 오케스트레이션을 제공합니다(실서버 적용 전 SECURITY.md 필독)."
    ]
  }
};

let currentLang = "en";
let activeGalleryIdx = 0;
let wrongStrikes = 0;
let demoState = "frozen"; // "frozen" | "ok" | "locked"
let whiteboardOpen = false;
let qsMode = "agent";

function getInitialLang() {
  const params = new URLSearchParams(window.location.search);
  const q = (params.get("lang") || "").toLowerCase();
  if (q === "ko" || q === "en") return q;
  try {
    const saved = window.localStorage.getItem("sme_landing_lang");
    if (saved === "ko" || saved === "en") return saved;
  } catch (_) {}
  return "en";
}

function getImagePrefix(lang) {
  return lang === "ko" ? "./images/" : "./images/en/";
}

function renderStaticText() {
  const dict = COPY[currentLang];
  document.documentElement.lang = currentLang;
  document.title = dict.pageTitle;
  const titleEl = document.getElementById("page-title");
  if (titleEl) titleEl.textContent = dict.pageTitle;

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key] !== undefined) {
      el.textContent = dict[key];
    }
  });

  const enBtn = document.getElementById("lang-en-btn");
  const koBtn = document.getElementById("lang-ko-btn");
  enBtn.classList.toggle("is-active", currentLang === "en");
  koBtn.classList.toggle("is-active", currentLang === "ko");

  const heroImg = document.getElementById("hero-screenshot");
  heroImg.src = `${getImagePrefix(currentLang)}01-command-center-hero.png`;

  const inp = document.getElementById("demo-answer-input");
  inp.placeholder = dict.demoPlaceholder;
}

function renderGallery() {
  const dict = COPY[currentLang];
  const tabsEl = document.getElementById("gallery-tabs");
  tabsEl.innerHTML = "";
  dict.screenshots.forEach((item, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "gallery-tab" + (idx === activeGalleryIdx ? " is-active" : "");
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", idx === activeGalleryIdx ? "true" : "false");
    btn.textContent = item.tab;
    btn.addEventListener("click", () => {
      activeGalleryIdx = idx;
      renderGallery();
    });
    tabsEl.appendChild(btn);
  });

  const current = dict.screenshots[activeGalleryIdx];
  const imgSrc = `${getImagePrefix(currentLang)}${current.file}`;
  const imgEl = document.getElementById("gallery-img");
  imgEl.src = imgSrc;
  imgEl.alt = current.title;
  document.getElementById("gallery-step-label").textContent = current.step;
  document.getElementById("gallery-title").textContent = current.title;
  document.getElementById("gallery-desc").textContent = current.desc;
}

function renderDoctrineTable() {
  const dict = COPY[currentLang];
  const tbody = document.getElementById("doctrine-tbody");
  tbody.innerHTML = "";
  dict.doctrine.forEach((row) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><strong>${row.concept}</strong></td>
      <td><code>${row.module}</code></td>
      <td>${row.behavior}</td>
    `;
    tbody.appendChild(tr);
  });
}

function renderStorageTiers() {
  const dict = COPY[currentLang];
  const grid = document.getElementById("tier-grid");
  grid.innerHTML = "";
  dict.tiers.forEach((tier) => {
    const card = document.createElement("article");
    card.className = "tier-card";
    const itemsHtml = tier.bullets.map((b) => `<li>${b}</li>`).join("");
    card.innerHTML = `
      <div>
        <span class="tier-price">${tier.price}</span>
        <h3>${tier.title}</h3>
        <p>${tier.desc}</p>
        <ul class="tier-list">${itemsHtml}</ul>
      </div>
    `;
    grid.appendChild(card);
  });
}

function renderHonestAssessment() {
  const dict = COPY[currentLang];
  const passList = document.getElementById("honest-pass-list");
  const limitList = document.getElementById("honest-limit-list");
  passList.innerHTML = dict.honestPass.map((t) => `<li>${t}</li>`).join("");
  limitList.innerHTML = dict.honestLimits.map((t) => `<li>${t}</li>`).join("");
}

function renderGuardhouseDemo() {
  const dict = COPY[currentLang];
  document.getElementById("demo-event-log").innerHTML = dict.demoEventLog;
  document.getElementById("demo-challenge-word").textContent = dict.demoChallengeWord;
  document.getElementById("demo-answer-word").textContent = dict.demoAnswerWord;

  const revealBtn = document.getElementById("demo-reveal-btn");
  const offhostBox = document.getElementById("demo-offhost-box");
  revealBtn.textContent = whiteboardOpen ? dict.demoHideBtn : dict.demoRevealBtn;
  offhostBox.hidden = !whiteboardOpen;

  const badge = document.getElementById("demo-status-badge");
  const strikes = document.getElementById("demo-strikes");
  const fb = document.getElementById("demo-feedback");
  const inp = document.getElementById("demo-answer-input");
  const submitBtn = document.getElementById("demo-submit-btn");

  strikes.textContent = dict.demoStrikesFmt(wrongStrikes);
  badge.className = "status-badge";
  fb.className = "demo-feedback";

  if (demoState === "ok") {
    badge.classList.add("status-ok");
    badge.textContent = dict.demoBadgeOk;
    fb.classList.add("is-ok");
    fb.textContent = dict.demoFeedbackOk;
    inp.disabled = true;
    submitBtn.disabled = true;
  } else if (demoState === "locked") {
    badge.classList.add("status-locked");
    badge.textContent = dict.demoBadgeLocked;
    fb.classList.add("is-locked");
    fb.textContent = dict.demoFeedbackLocked;
    inp.disabled = true;
    submitBtn.disabled = true;
  } else {
    badge.classList.add("status-frozen");
    badge.textContent = dict.demoBadgeFrozen;
    inp.disabled = false;
    submitBtn.disabled = false;
    if (wrongStrikes > 0) {
      fb.classList.add("is-warn");
      fb.textContent = dict.demoFeedbackWrong(wrongStrikes);
    } else {
      fb.textContent = dict.demoFeedbackInitial;
    }
  }
}

function renderQuickstart() {
  const dict = COPY[currentLang];
  const agentTab = document.getElementById("qs-tab-agent");
  const manualTab = document.getElementById("qs-tab-manual");
  const preEl = document.getElementById("quickstart-code");
  const noteEl = document.getElementById("qs-note");
  const copyBtn = document.getElementById("copy-quickstart-btn");
  if (!agentTab || !manualTab || !preEl || !noteEl || !copyBtn) return;

  const isAgent = qsMode === "agent";
  agentTab.classList.toggle("is-active", isAgent);
  manualTab.classList.toggle("is-active", !isAgent);
  agentTab.setAttribute("aria-selected", isAgent ? "true" : "false");
  manualTab.setAttribute("aria-selected", !isAgent ? "true" : "false");

  preEl.classList.toggle("is-prompt", isAgent);
  preEl.textContent = isAgent ? dict.qsAgentPrompt : dict.qsManualCmd;
  noteEl.textContent = isAgent ? dict.qsAgentNote : dict.qsManualNote;
  copyBtn.textContent = isAgent ? dict.qsCopyPromptBtn : dict.qsCopyCmdBtn;
}

function renderAll() {
  renderStaticText();
  renderGallery();
  renderDoctrineTable();
  renderStorageTiers();
  renderHonestAssessment();
  renderGuardhouseDemo();
  renderQuickstart();
}

function switchLanguage(lang) {
  currentLang = lang === "ko" ? "ko" : "en";
  try {
    window.localStorage.setItem("sme_landing_lang", currentLang);
  } catch (_) {}
  renderAll();
}

function openLightbox(src, caption) {
  const modal = document.getElementById("lightbox-modal");
  document.getElementById("lightbox-img").src = src;
  document.getElementById("lightbox-caption").textContent = caption;
  modal.classList.add("is-open");
}

function closeLightbox() {
  document.getElementById("lightbox-modal").classList.remove("is-open");
}

document.addEventListener("DOMContentLoaded", () => {
  currentLang = getInitialLang();
  renderAll();

  document.getElementById("lang-en-btn").addEventListener("click", () => switchLanguage("en"));
  document.getElementById("lang-ko-btn").addEventListener("click", () => switchLanguage("ko"));

  const heroFrame = document.getElementById("hero-frame");
  heroFrame.addEventListener("click", () => {
    openLightbox(
      document.getElementById("hero-screenshot").src,
      COPY[currentLang].heroFrameCaption
    );
  });
  heroFrame.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      heroFrame.click();
    }
  });

  const galleryWrap = document.getElementById("gallery-img-wrap");
  const openActiveGallery = () => {
    const item = COPY[currentLang].screenshots[activeGalleryIdx];
    openLightbox(`${getImagePrefix(currentLang)}${item.file}`, `${item.step} — ${item.title}`);
  };
  galleryWrap.addEventListener("click", openActiveGallery);
  document.getElementById("gallery-zoom-btn").addEventListener("click", openActiveGallery);

  const lightbox = document.getElementById("lightbox-modal");
  document.getElementById("lightbox-close").addEventListener("click", closeLightbox);
  lightbox.addEventListener("click", (e) => {
    if (e.target === lightbox) closeLightbox();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeLightbox();
  });

  document.getElementById("demo-reveal-btn").addEventListener("click", () => {
    whiteboardOpen = !whiteboardOpen;
    renderGuardhouseDemo();
  });

  document.getElementById("demo-form").addEventListener("submit", (e) => {
    e.preventDefault();
    if (demoState !== "frozen") return;
    const dict = COPY[currentLang];
    const inp = document.getElementById("demo-answer-input");
    const val = (inp.value || "").trim().toUpperCase();
    if (!val) {
      const fb = document.getElementById("demo-feedback");
      fb.className = "demo-feedback is-warn";
      fb.textContent = dict.demoFeedbackEmpty;
      return;
    }
    if (val === "DIAMOND" || val === "금강산") {
      demoState = "ok";
      renderGuardhouseDemo();
    } else {
      wrongStrikes += 1;
      if (wrongStrikes >= 3) {
        demoState = "locked";
      }
      inp.value = "";
      renderGuardhouseDemo();
    }
  });

  document.getElementById("demo-reset-btn").addEventListener("click", () => {
    wrongStrikes = 0;
    demoState = "frozen";
    whiteboardOpen = false;
    document.getElementById("demo-answer-input").value = "";
    renderGuardhouseDemo();
  });

  const agentTab = document.getElementById("qs-tab-agent");
  const manualTab = document.getElementById("qs-tab-manual");
  if (agentTab && manualTab) {
    agentTab.addEventListener("click", () => {
      qsMode = "agent";
      renderQuickstart();
    });
    manualTab.addEventListener("click", () => {
      qsMode = "manual";
      renderQuickstart();
    });
  }

  const copyBtn = document.getElementById("copy-quickstart-btn");
  copyBtn.addEventListener("click", async () => {
    const code = document.getElementById("quickstart-code").textContent;
    try {
      await navigator.clipboard.writeText(code);
    } catch (_) {
      const ta = document.createElement("textarea");
      ta.value = code;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    copyBtn.textContent = COPY[currentLang].qsCopiedBtn;
    setTimeout(() => {
      const dict = COPY[currentLang];
      copyBtn.textContent = qsMode === "agent" ? dict.qsCopyPromptBtn : dict.qsCopyCmdBtn;
    }, 1800);
  });
});
