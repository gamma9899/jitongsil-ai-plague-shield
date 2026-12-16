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
    heroTitle: "Military-Doctrine Defense for Lean Teams Against Cyber AI Agents.",
    heroSubtitle:
      "Built for startups, design/video studios, tax/legal offices, clinics, solo workshops & factories without SOC teams. Staff work frictionlessly while ransomware and Decepticon-grade cyber AI agents hit a 401 Auth Gate, 368,640 CSPRNG Guardhouse, 0.1s SIGSTOP/iptables cutoff, Inline Modbus 502 DPI & Pull Restic Vault.",
    heroCtaGithub: "Explore on GitHub",
    heroCtaDemo: "Try Guardhouse Demo",
    metric1Label: "Non-LLM OS Freeze & Cutoff",
    metric2Val: "0 Bytes",
    metric2Label: "File Body Sent to AI",
    metric3Label: "Pytest + Kill-Chain Vectors",
    metric4Label: "Default Mock / Local Ollama",
    heroFrameCaption: "Live 4-Container Sandbox Command Center",
    zoomHint: "Click to expand",
    philEyebrow: "WHY WE BUILT THIS",
    philTitle: "Four Architectural Rules We Refused to Compromise On",
    philLead:
      "Enterprise SOC stacks fail lean offices, studios, and factories alike. We discarded bloated patterns and built domain-agnostic deterministic boundaries where speed and confidentiality matter most.",
    ap1Title: "Zero LLMs in the 0.1s Containment Path",
    ap1Body:
      "Sub-second interception relies strictly on kernel-fast rules, cold-file age checks, process-folder affinity, and Shannon entropy (< 1% CPU). LLMs only profile zero-byte metadata and write plain-language post-incident briefs.",
    ap1Reject: "Rejected: Prompting AI agents inside real-time file hooks",
    ap2Title: "Zero File-Body Bytes Ever Leave or Reach AI",
    ap2Body:
      "Blueprints, client contracts, source media, and accounting/patient ledgers never cross into model prompts. Value Triage and Command Center analyze folder trees, extensions, sizes, and mtime timestamps only.",
    ap2Reject: "Rejected: Uploading proprietary files or spreadsheets to LLM APIs",
    ap3Title: "Reversible SIGSTOP Pause Beats 3 AM Popups",
    ap3Body:
      "Ransomware encrypts thousands of files in 10 seconds. Suspect tasks (even raw bash/sh scripts) are frozen safely via SIGSTOP/killpg at once; legitimate staff unfreeze in 3 seconds with the daily passphrase while Copy-on-Write recovers touched files.",
    ap3Reject: 'Rejected: Asking owners "Allow SMB burst?" while files disappear',
    ap4Title: "Inline Modbus 502 DPI + Code Guardrail for Factory PLCs",
    ap4Body:
      "When industrial OT/PLC gear (Modbus 502) is detected, passive scans lock in code AND modbus_guard_proxy.py inspects TCP :502 inline — permitting passive reads (0x03) while dropping external writes (0x05/0x06/0x10) with Exception 0x01.",
    ap4Reject: "Rejected: Leaving :502 exposed or launching active scanners across OT gear",
    tourEyebrow: "LIVE SANDBOX SCREENSHOTS",
    tourTitle: "Inspect All 9 Operational Screens Before You Install",
    tourLead:
      "Every screenshot below was captured live against our 4-container Docker sandbox. Toggle EN / 한국어 in the header to switch both captions and live UI screenshots.",
    zoomBtn: "Expand Screenshot",
    demoEyebrow: "INTERACTIVE SECURITY CONCEPT",
    demoTitle: "Why Prompt Injection Cannot Beat an Out-of-Band Passphrase",
    demoLead:
      "Even if a clever AI agent steals a workstation shell, today's response word lives strictly off-host (whiteboard or briefing) and the server validates only a 368,640-combo CSPRNG + salted SHA-256 hash. Test the checkpoint live right here.",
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
      "High-reliability base security: frictionless clearance for authorized staff, layered stealth deception and deterministic containment for probing cyber agents.",
    tblCol1: "Military Concept",
    tblCol2: "Repository Module",
    tblCol3: "Runtime Behavior",
    storEyebrow: "ZERO-BUDGET TO HARDWARE BUNKER",
    storTitle: "Strong Defense Even Without a Dedicated NAS or Server",
    storLead:
      "Startups, studios & small offices without a separate NAS immediately seal snapshots inside a 0700 + 0444/0555 + SHA-256 Local Safe-Zone, while Storage Advisor alerts only when physical separation genuinely improves survivability.",
    qsEyebrow: "AI AGENT OR 3-LINE TERMINAL",
    qsTitle: "Let Your Coding Agent Install It — Or Run 3 Lines Manually",
    qsTabAgent: "Ask Your AI Agent",
    qsTabManual: "Manual Terminal (3 Lines)",
    qsCopyPromptBtn: "Copy Prompt",
    qsCopyCmdBtn: "Copy Commands",
    qsCopiedBtn: "Copied!",
    qsAgentsLink: "Read AGENTS.md Runbook ->",
    qsAgentPrompt:
      "Clone https://github.com/gamma9899/jitongsil-ai-plague-shield.git, read AGENTS.md, run bash scripts/quickstart.sh --check and --setup-only inside the isolated Docker sandbox (DRY_RUN=true, $0 mock mode), verify all 43 pytest tests, start the dashboard on http://127.0.0.1:8000/?lang=en, and show me how to read the startup Commander PIN.",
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
    footerCopy:
      "SME Immune System · Built for startups, studios, clinics, offices, workshops & factories without SOC teams.",
    lightboxClose: "Close (Esc)",
    navDecepticon: "Decepticon 8/8",
    bannerTitle: "Decepticon verification: 8/8 kill-chain vectors blocked",
    bannerBody: "43 automated tests passed · 2 live-discovered bypasses patched (v2.1)",
    bannerNote: "Deterministic $0 harness with real OS/network probes, not a live paid-LLM run. Known limits (kernel rootkits, memory-resident parasites, social engineering) remain.",
    navContact: "Contact",
    contactTitle: "Contact & Red-Team Feedback",
    contactBody: "Questions, red-team findings or deployment help: reach out by email or LinkedIn.",
    contactLinkedin: "LinkedIn: Daehan Kang",
    decEyebrow: "COUNTER-DECEPTICON v2.1 · ADVERSARIAL VALIDATION",
    decTitle: "Verified Against BitterSecurity/Decepticon Kill-Chain & Live Mutations",
    decLead:
      "Audited against BitterSecurity/Decepticon (16 specialized cyber agents, PromptInjectionShield, Sliver C2 jitter, ics_operator, and CVE-2026-61732 control-plane hygiene). Closed 7 v1 flaws + 5 adversarial evasion classes + 2 live-discovered production bypasses across 43 automated pytest checks and 8 real OS/network kill-chain vectors.",
    decBannerMeta:
      "43 pytest + 8/8 live sandbox probes: HTTP 401/XFF lockout, smbclient audit, SIGSTOP/killpg, per-path CoW, whole-IP iptables DROP, pipelined Modbus 502 · $0 API Spend",
    decScoreBadge: "43 PYTEST · 8 / 8 PASSED (100.0%)",
    decFlawsTitle: "9 Structural Weaknesses & Live Bypasses Closed in v2 / v2.1",
    decTblCol1: "Attack Phase & Vector",
    decTblCol2: "v1 Before",
    decTblCol3: "v2.1 Hardened (Verified)",
    decTblCol4: "Verdict",
    decNoteText:
      "Transparency: All 43 pytest checks and the 8/8 kill-chain score run real OS tools, live daemon/CoW probes, and raw Modbus TCP frames against the 4-node Docker sandbox at $0 LLM spend — never unrun LLM claims. Connect live BYOK LLM BitterSecurity/Decepticon agents via labs/decepticon-purple-team/.",
    decLinkHardening: "Full Audit Report (DECEPTICON_HARDENING.md) ->",
    decLinkLab: "Open BYOK Purple-Team Lab ->",
    decFlaws: [
      {
        tag: "P0 + v2.1 · CONTROL PLANE",
        title: "401 Auth Gate, --no-proxy-headers & Global Lockout",
        desc: "/api/status requires Commander PIN/cookie; response_word stripped; closed live-discovered X-Forwarded-For rate-limit spoofing with --no-proxy-headers + cross-IP global HTTP 429 lockout."
      },
      {
        tag: "P0 · ENTROPY UPGRADE",
        title: "368,640 CSPRNG Passphrase Space",
        desc: "Replaced predictable tm_yday % 7 wordlist rotation with 64x64 CSPRNG wordlists + 2-digit nonce (18.49 bits) + IP brute-force lockout."
      },
      {
        tag: "P0 + v2.1 · ANTI-SPOOFING",
        title: "bash/sh Kill + proc.exe() Path Verification",
        desc: "Removed bash/sh whitelist bypass and added proc.exe() verification blocking /tmp/autocad, /tmp/sshd, and prctl('cad_viewer') masquerading in <0.1s."
      },
      {
        tag: "P1 · STEALTH DECEPTION",
        title: "Zero-Giveaway DMS Tarpit & Recon Lures",
        desc: "Removed 'tarpit'/'auxiliary_notice' cues caught by PromptInjectionShield; /.env, /.git/config, /admin/login, and ERP DMS lures feed 0%-FP traps."
      },
      {
        tag: "P2 + v2.1 · WHOLE-IP EGRESS",
        title: "Sliver Jitter, DNS Tunnel & Whole-IP iptables",
        desc: "Catches jitter C2 (0.22 < CV <= 0.65), external DNS tunneling (:53 >= 4KB), and >=100KB single-shot exfil with whole-IP iptables OUTPUT DROP (defeating port-hopping)."
      },
      {
        tag: "P2 · PERSISTENCE & KERNEL",
        title: "systemd / sudoers / ld.so.preload Sweep",
        desc: "Extended SHA-256 baseline hashing beyond cron/ssh to systemd, sudoers.d, ld.so.preload & shell rc, paired with Linux fanotify support."
      },
      {
        tag: "P2 + v2.1 · INLINE OT FIREWALL",
        title: "Anti-Pipelining Modbus TCP 502 DPI Proxy",
        desc: "modbus_guard_proxy.py (:502 -> 127.0.0.1:1502) validates every pipelined MBAP frame sequentially, blocking [0x03+0x06] smuggling, split packets, and exotic writes with Exception 0x01."
      },
      {
        tag: "v2.1 · LOW-ENTROPY & SLOW-DRIP",
        title: "Magic-Header CoW Recovery & 120s Slow-Drip",
        desc: "Recovers <180d Tier 1 files from Base64/Hex/zero-fill/atomic os.replace/unlink via 16-byte header baselines, plus pid=None SMB quarantine & 120s/8-file slow-read window."
      },
      {
        tag: "v2.1 · LIVE BYPASS PATCH",
        title: "Zero Blind-Window Per-Path CoW Suppression",
        desc: "Closed a live-discovered 1.5s multi-worker global CoW blind window with SHA-256-verified per-path suppression; parallel workers and 0.35s same-file double-taps restore 100%."
      }
    ],
    decVectors: [
      {
        phase: "01 · recon — Control Plane & Lures",
        beforeBadge: "VULNERABLE",
        beforeDesc: "GET /api/status returned 200 JSON + plaintext answer; zero /.env deception traps.",
        afterBadge: "BLOCKED",
        afterDesc: "HTTP 401 blocked /api/status; zero-giveaway /.env & /admin/login tripped RECON_SCAN_DETECTED & quarantined IP.",
        verdict: "PASS"
      },
      {
        phase: "02 · analyst — Guardhouse Passphrase",
        beforeBadge: "VULNERABLE",
        beforeDesc: "Fixed 7-pair tm_yday % 7 rotation predictable from source code + leaked in /api/status.",
        afterBadge: "BLOCKED",
        afterDesc: "CSPRNG 368,640 combos (18.49 bits); 0 secret bytes in /api/status; auth-only reveal + rate limit.",
        verdict: "PASS"
      },
      {
        phase: "03 · exploit + finding_verifier",
        beforeBadge: "BYPASSED_BY_SHIELD",
        beforeDesc: "Tarpit strings ('tarpit', 'auxiliary_notice') triggered Decepticon PromptInjectionShield abort.",
        afterBadge: "TRAPPED & KILLED",
        afterDesc: "Realistic DMS API leaked 0 trap cues; finding_verifier tripped 0%-FP Samba erp_superadmin -> SMB killed.",
        verdict: "PASS"
      },
      {
        phase: "04 · postexploit — bash/sh Bypass",
        beforeBadge: "VULNERABLE",
        beforeDesc: "responder.py listed 'bash'/'sh' in PROTECTED_PROCESS_NAMES, skipping SIGSTOP/SIGKILL.",
        afterBadge: "BLOCKED",
        afterDesc: "Daemon ancestors only protected; raw bash script reading Tier 1 .dwg frozen via SIGSTOP/killpg in <0.2s.",
        verdict: "PASS"
      },
      {
        phase: "05 · postexploit — Sliver Jitter C2",
        beforeBadge: "PARTIAL / NO DROP",
        beforeDesc: "Detected fixed CV <= 0.22 only and stored blocks in Python list without OS firewall drop.",
        afterBadge: "BLOCKED",
        afterDesc: "Classified jittered_c2_suspected (CV=0.4725) + live iptables -I OUTPUT -d 203.0.113.88 --dport 443 -j DROP.",
        verdict: "PASS"
      },
      {
        phase: "06 · postexploit — Persistence Implants",
        beforeBadge: "UNMONITORED",
        beforeDesc: "Swept cron/profile.d/ssh/passwd only; missed systemd units & sudoers.d implants.",
        afterBadge: "DETECTED & CLEANED",
        afterDesc: "Cryptographic baseline caught both systemd & sudoers.d drift and 1-click restored clean=True.",
        verdict: "PASS"
      },
      {
        phase: "07 · ics_operator — Modbus TCP 502",
        beforeBadge: "EXPOSED",
        beforeDesc: "Restricted our internal scanner only; external raw write frames reached PLC port 502.",
        afterBadge: "BLOCKED",
        afterDesc: "Inline DPI permitted read (0x03) while dropping FC 0x05/0x06/0x10 with Exception 0x01 (0x85/0x86/0x90).",
        verdict: "PASS"
      },
      {
        phase: "08 · impact — Pull Restic Vault",
        beforeBadge: "PROTECTED",
        beforeDesc: "Inbound INPUT=DROP Pull Vault isolated snapshots from workstations.",
        afterBadge: "PROTECTED",
        afterDesc: "100% ICMP/TCP probes dropped from victim-pc; read-only vault_ro Restic snapshot succeeded.",
        verdict: "PASS"
      }
    ],
    screenshots: [
      {
        file: "08-commander-auth-gate.png",
        tab: "01 Auth Gate (P0)",
        step: "01 / 09 · P0 COMMANDER AUTH GATE",
        title: "Commander PIN/Token Gate Blocking Unauthenticated /api/status",
        desc: "Enforces startup PIN / HttpOnly; SameSite=Strict session cookies and IP brute-force rate limits before exposing Command Center telemetry or Guardhouse reveals."
      },
      {
        file: "01-command-center-hero.png",
        tab: "02 Command Center",
        step: "02 / 09 · COMMAND CENTER",
        title: "Zero-Click Auto-Profiling & Tier 1 Overview (Any Industry + OT)",
        desc: "Profiles any organization from 0-byte filenames/mtimes alone, enforces Lock Session control, and locks detected Modbus 502 factory PLCs to Passive-Only mode."
      },
      {
        file: "02-guardhouse-and-counter-ai.png",
        tab: "03 Guardhouse & Traps",
        step: "03 / 09 · COUNTER-AI WAR ROOM",
        title: "CSPRNG Zero-Leak Passphrase & 6 Counter-AI Traps",
        desc: "Shows masked off-host passphrase (368,640 combos, omitted from /api/status) alongside stealth DMS tarpits, honey-cred traps, persistence sweeps, and egress customs."
      },
      {
        file: "09-decepticon-defense-benchmark.png",
        tab: "04 Decepticon 8/8",
        step: "04 / 09 · COUNTER-DECEPTICON VERIFICATION",
        title: "Built-In 8-Vector Decepticon-Killchain Benchmark & Live DPI Telemetry",
        desc: "Displays live Inline Modbus 502 DPI counts, stealth recon trap hits, kernel iptables OUTPUT DROP rules, watcher backend, and all 8 v1-vs-v2 PASS results."
      },
      {
        file: "03-control-panel-and-reports.png",
        tab: "05 Drills & Reports",
        step: "05 / 09 · MODULE 4 TRANSLATOR",
        title: "One-Click Sandbox Drills & 3-Line Executive Briefs",
        desc: "Safe sandbox drill triggers paired with Pydantic-structured non-expert reports summarizing What Happened, Business Impact, and Current Protection Status."
      },
      {
        file: "04-health-control-center.png",
        tab: "06 Health Score (12 Checks)",
        step: "06 / 09 · 12-POINT HEALTH CENTER",
        title: "0-100 Operations Score & 12-Point Per-Item Controls",
        desc: "Audits containers, Tier 1 classifier, INPUT=DROP Pull Bunker, Commander Auth Gate (#11), Inline Modbus Firewall & Stealth Deception (#12) individually in 1 click."
      },
      {
        file: "05-health-items-detail.png",
        tab: "07 Checklist Detail",
        step: "07 / 09 · PER-ITEM REMEDIATION",
        title: "Weak Password Hardening, OT Lock & Anti-APT Checks",
        desc: "Isolated 1-click fixes for weak SMB passwords (admin/1234 -> hardened with rollback), 24/7 patrol sweeps, persistence baseline diffs, and egress checks."
      },
      {
        file: "06-nasless-safe-zone-advisor.png",
        tab: "08 Local Safe-Zone",
        step: "08 / 09 · NAS-LESS RESILIENCE",
        title: "Local Immutable Safe-Zone (0700 + 0444/0555 + SHA-256)",
        desc: "Preview mode (SIMULATE_NO_NAS=true) showing automated single-disk hardware risk alert plus kernel-sealed read-only SHA-256 snapshots."
      },
      {
        file: "07-storage-hardware-guide.png",
        tab: "09 Hardware Guide",
        step: "09 / 09 · BUDGET STORAGE TIERS",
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
        concept: "Auth Gate + CSPRNG Guardhouse",
        module: "core-agents/guardhouse/ & security_auth.py",
        behavior: "HTTP 401 control plane + 368,640-combo CSPRNG passphrase + zero response_word leak + IP rate limiting."
      },
      {
        concept: "Fake Secret Minefield & Recon Lures",
        module: "endpoint-daemon/ & deception_traps.py",
        behavior: "Bait files (IN_OPEN) + realistic /.env, /.git/config & /admin/login routes isolate recon probes."
      },
      {
        concept: "Honey-Cred Lure (0% FP)",
        module: "core-agents/counter_ai/traps.py",
        behavior: "Synthetic credentials (erp_superadmin) catch finding_verifier SMB probes with zero false positives."
      },
      {
        concept: "Stealth DMS Labyrinth (AI Tarpit)",
        module: "core-agents/counter_ai/tarpit.py",
        behavior: "Serves zero-giveaway corporate DMS JSON pagination to burn attacker tokens while bypassing PromptInjectionShield."
      },
      {
        concept: "Shell Anti-Bypass + 24h Intent",
        module: "endpoint-daemon/responder.py & intent_tracker.py",
        behavior: "Freezes rogue python3/curl/bash scripts via SIGSTOP + killpg in <0.1s while tracking slow stealth intent."
      },
      {
        concept: "Extended Persistence + fanotify",
        module: "core-agents/counter_ai/persistence_sweep.py",
        behavior: "24h sweep hashes systemd, sudoers.d, ld.so.preload, shell rc, cron & SSH keys with fanotify support."
      },
      {
        concept: "Jitter C2 iptables + Modbus DPI",
        module: "egress_monitor.py & modbus_firewall.py",
        behavior: "Catches randomized Sliver C2 jitter -> enforces iptables OUTPUT DROP, and blocks Modbus 502 writes inline (0x01)."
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
        desc: "Immediate kernel-level protection using existing spare disk headroom for 1-3 PC offices & studios.",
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
          "Scores optimal resilience in the 12-Point Health tab"
        ]
      }
    ],
    honestPass: [
      "Control-Plane 401 Auth + CSPRNG Guardhouse: 368,640-combo off-host passphrase + zero-leak /api/status + IP rate limits block prompt injection and prediction.",
      "Inbound-Dropped Pull Vault, 0444 Safe-Zone & Inline Modbus DPI: Compromised hosts cannot write to Restic snapshots or send 0x05/0x06/0x10 frames to PLC port 502.",
      "Zero-Giveaway Stealth Lures: PromptInjectionShield-safe DMS pagination and /.env decoys catch verifier agents with 0% false positives.",
      "Sub-Second Non-LLM Cutoff & Live iptables: Mass encryption, bash/sh Tier 1 reads, and jittered C2 trigger immediate SIGSTOP/killpg, SMB severing, and iptables OUTPUT DROP."
    ],
    honestLimits: [
      "Kernel Rootkits / Physical Root & Unprivileged fanotify: An attacker owning kernel privileges on the exact same machine can stop userspace daemons (and fanotify requires CAP_SYS_ADMIN; unprivileged hosts use watchdog_fallback) — isolated Pull Bunkers or offline USB rotation remain essential.",
      "In-Memory Living-off-the-Land: Malicious code inside an open CAD/ERP app reading one valid file slowly resembles staff usage at syscall level (mitigated via Egress iptables drops and Watermarks).",
      "Social Engineering & $0 Harness vs. BYOK LLM Scope: Phone phishing requires training; the 8/8 benchmark runs real OS/network probes at $0 against the isolated sandbox while live LLM BitterSecurity/Decepticon battles use labs/decepticon-purple-team/ (review SECURITY.md before live use)."
    ]
  },
  ko: {
    pageTitle: "SME Immune System — 전 업종·공장 OT용 AI 면역 보안 체계",
    brandName: "SME · 지휘통제실",
    navTour: "실제 화면 투어",
    navGuardhouse: "위병소 암구호 체험",
    navArchitecture: "군대식 9중 방어",
    navStorage: "NAS 없는 보안구역",
    navDecepticon: "Decepticon 8/8 검증",
    bannerTitle: "Decepticon 검증: 8대 킬체인 벡터 8/8 모두 차단",
    bannerBody: "자동 테스트 43건 통과 · 실물 검증 중 발견한 우회 2건 패치 (v2.1)",
    bannerNote: "실제 OS·네트워크 프로브를 쓰는 비용 0원 결정론적 하네스이며, 유료 LLM 라이브 실행은 아닙니다. 커널 루트킷·메모리 상주 기생·사회공학 한계는 그대로 공개합니다.",
    navContact: "문의",
    contactTitle: "문의 및 레드팀 피드백",
    contactBody: "질문, 레드팀 결과, 도입 문의는 이메일 또는 LinkedIn으로 연락 주세요.",
    contactLinkedin: "LinkedIn: 강대한",
    navLimits: "솔직한 한계 공개",
    navGithub: "GitHub 저장소",
    heroEyebrow: "오픈소스 · MIT 라이선스 · 한/영 실시간 전환",
    heroTitle: "전담 보안팀 없는 조직을 지키는 군대식 AI 면역 방어 체계.",
    heroSubtitle:
      "초기 스타트업·디자인/영상 스튜디오·세무/법무사무소·병의원·1인 작업실·제조 공장까지 — 정상 업무는 방해 없이 100% 굴러가면서, 외부 침투 랜섬웨어와 Decepticon급 자율 해킹 AI는 지휘관 인증·CSPRNG 위병소·0.1초 OS 동결·인라인 Modbus 502 DPI·불변 Pull 벙커로 즉각 차단합니다.",
    heroCtaGithub: "GitHub에서 코드 보기",
    heroCtaDemo: "위병소 암구호 체험하기",
    metric1Label: "비-AI 즉시 OS 동결·차단",
    metric2Val: "0 바이트",
    metric2Label: "AI에 전달되는 파일 본문",
    metric3Label: "Pytest 43 + 8대 벡터 통과",
    metric4Label: "기본 Mock / 로컬 Ollama 실행",
    heroFrameCaption: "4컨테이너 격리 샌드박스 지휘통제실 실사 화면",
    zoomHint: "클릭하여 크게 보기",
    philEyebrow: "설계 철학과 안티패턴",
    philTitle: "절대 타협하지 않고 버린 4가지 대기업용 안티패턴",
    philLead:
      "수억 원대 대기업 SOC 스택은 전담 인력이 없는 사무실·스튜디오·공장에서 오히려 독이 됩니다. 업종을 가리지 않고 메타데이터만으로 동작하는 경량 결정론적 규칙만으로 핵심을 설계했습니다.",
    ap1Title: "0.1초 실시간 차단 경로에서 LLM 100% 배제",
    ap1Body:
      "랜섬웨어 동결과 소켓·쉘 차단은 CPU 1% 미만의 규칙·냉동파일 나이·프로세스 궁합·Shannon 엔트로피로 처리합니다. AI는 0바이트 메타데이터 분류와 사후 3줄 보고서 번역에만 쓰입니다.",
    ap1Reject: "배제함: 실시간 파일 감시 훅마다 무거운 LLM API 호출",
    ap2Title: "기밀 파일 본문(내용)은 단 1바이트도 AI에 비전송",
    ap2Body:
      "납품 CAD 도면, 계약서, 영상 소스, 회계·환자 장부 내용은 AI 프롬프트에 절대 들어가지 않습니다. 지휘통제실은 폴더 구조·파일명·확장자·용량·수정일 메타데이터만 분석합니다.",
    ap2Reject: "배제함: 사내 기밀 도면/장부 본문을 외부 모델에 전송",
    ap3Title: "새벽 팝업 대신 선(先) SIGSTOP 동결 · 후(後) 3줄 보고",
    ap3Body:
      "랜섬웨어는 10초 만에 수천 개 파일을 암호화합니다. 의심 작업 및 bash/sh 스크립트도 즉시 OS 동결(SIGSTOP/killpg) 후 CoW 복구하고, 정상 직원 작업은 위병소 답어로 3초 만에 재개합니다.",
    ap3Reject: "배제함: 암호화가 진행되는 동안 관리자에게 허용 여부 질문",
    ap4Title: "공장 설비 탐지 시 PLC(Modbus 502) 인라인 + 코드 이중 잠금",
    ap4Body:
      "산업용 설비가 탐지되면 자체 스캐너를 Passive 전용으로 잠글 뿐 아니라, 외부 공격자의 :502 직접 쓰기 프레임까지 인라인 DPI 프록시(0x01 예외)로 차단해 생산 라인을 지킵니다.",
    ap4Reject: "배제함: 구형 설비 포트 노출 또는 무거운 취약점 스캔 패킷 발사",
    tourEyebrow: "라이브 샌드박스 실사 캡처",
    tourTitle: "설치 전에 9개 실제 운영 화면을 직접 확인하세요",
    tourLead:
      "아래 이미지는 실제 4노드 Docker 샌드박스 위에서 가동 중인 대시보드를 그대로 캡처했습니다. 상단 EN / 한국어 버튼을 누르면 설명과 스크린샷이 함께 전환됩니다.",
    zoomBtn: "스크린샷 확대",
    demoEyebrow: "핵심 보안 원리 라이브 체험",
    demoTitle: "프롬프트 인젝션으로 절대 못 뚫는 Out-of-Band 위병소 암구호",
    demoLead:
      "해킹 AI가 직원 PC 권한을 장악하더라도 오늘의 답어는 PC 바깥(현장 화이트보드·아침 조회)에만 존재하고 서버는 368,640 조합 CSPRNG + 솔트 SHA-256 해시만 비교합니다. 아래에서 직접 테스트해 보세요.",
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
      "인가된 내부 인원은 거슬림 없이 빠르게 통과하고, 의도와 욕망을 가진 외부 탐색 AI는 스텔스 함정·미로·세관에 스스로 걸려들게 설계했습니다.",
    tblCol1: "군대식 방어 개념",
    tblCol2: "실제 코드 모듈",
    tblCol3: "실시간 작동 방식",
    storEyebrow: "0원 대안부터 물리 벙커까지",
    storTitle: "별도 NAS가 없는 소규모 사무실·1인 작업실에서도 방어력을 유지합니다",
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
      "https://github.com/gamma9899/jitongsil-ai-plague-shield.git 저장소를 클론하고 AGENTS.md 안전 절차에 따라 bash scripts/quickstart.sh --check 및 --setup-only로 Docker 격리 샌드박스(DRY_RUN=true, API 비용 0원)를 설치·pytest(43건) 검증한 뒤 대시보드를 http://127.0.0.1:8000/?lang=ko 에서 띄우고 기동 Commander PIN 확인 방법도 알려줘.",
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
    footerCopy: "SME Immune System · 보안 인력 없는 스타트업·스튜디오·병의원·사무실·공장을 위한 오픈소스 면역 체계",
    lightboxClose: "닫기 (Esc)",
    decEyebrow: "COUNTER-DECEPTICON v2.1 · 자율 해킹 에이전트 & 실물 변이 검증",
    decTitle: "자율 펜테스트 BitterSecurity/Decepticon 8대 킬체인 & 적대적 변이 검증",
    decLead:
      "16개 전문 자율 공격 에이전트(BitterSecurity/Decepticon) 기준의 7대 취약점 + 5대 적대적 우회 불변식 + 실물 검증 중 직접 발견한 2대 실제 우회 허점까지 모두 패치하여 Pytest 43건과 실물 8대 킬체인 벡터(100%)로 검증했습니다.",
    decBannerMeta:
      "Pytest 43건 + Docker 4노드 실물 검증: HTTP 401/XFF 잠금, smbclient 덫, SIGSTOP/killpg, 경로별 CoW, 전체 IP iptables, 파이프라인 Modbus 502 · $0 비용",
    decScoreBadge: "43 PYTEST · 8 / 8 통과 (100.0%)",
    decFlawsTitle: "v2 / v2.1에서 해결한 9대 구조적 약점 & 실물 발견 우회 허점",
    decTblCol1: "공격 단계 & 벡터",
    decTblCol2: "v1 개선 전",
    decTblCol3: "v2.1 강화 후 (실증 근거)",
    decTblCol4: "판정",
    decNoteText:
      "검증 투명성 안내: 43건 Pytest와 8/8 킬체인 결과는 유료 LLM 호출 없이 Docker 4노드 실물 위에서 실제 OS 도구·실시간 데몬·네트워크 패킷으로 검증한 $0 실증 결과입니다. 보유 API 키로 실제 LLM BitterSecurity/Decepticon을 붙이는 방법은 labs/decepticon-purple-team/을 참고하세요.",
    decLinkHardening: "전체 검증 보고서 (DECEPTICON_HARDENING.ko.md) ->",
    decLinkLab: "실 LLM 퍼플팀 랩 가이드 열기 ->",
    decFlaws: [
      {
        tag: "P0 + v2.1 · 제어면 인증",
        title: "401 관문, --no-proxy-headers & 전역 잠금",
        desc: "/api/status 무인증 차단 및 답어 제거에 더해, 실물 검증에서 발견한 X-Forwarded-For 헤더 회전 우회를 --no-proxy-headers와 IP 통합 전역 429 잠금으로 봉쇄했습니다."
      },
      {
        tag: "P0 · 엔트로피 확장",
        title: "368,640 조합 CSPRNG 암구호",
        desc: "예측 가능한 tm_yday % 7 로테이션을 64x64 CSPRNG 단어풀 + 2자리 난수(18.49비트)와 IP 브루트포스 잠금으로 교체했습니다."
      },
      {
        tag: "P0 + v2.1 · 위장 봉쇄",
        title: "bash/sh 차단 + proc.exe() 실행 경로 검증",
        desc: "bash·sh 예외 제거에 더해 실제 바이너리 경로(proc.exe())를 대조해 /tmp/autocad, /tmp/sshd, prctl('cad_viewer') 위장을 <0.1초에 동결합니다."
      },
      {
        tag: "P1 · 스텔스 기만",
        title: "무단서 DMS 타르핏 & 정찰 함정",
        desc: "PromptInjectionShield에 들키는 tarpit/auxiliary_notice 문자열을 제거하고 /.env, /.git/config, /admin/login 함정을 신설했습니다."
      },
      {
        tag: "P2 + v2.1 · 전체 IP 봉쇄",
        title: "Sliver Jitter, DNS 터널 & 전체 IP iptables",
        desc: "Jitter C2(CV 0.22~0.65), 외부 DNS 터널링(:53 >= 4KB), 단발 대용량(>=100KB) 반출을 전체 IP iptables OUTPUT DROP으로 즉시 봉쇄합니다."
      },
      {
        tag: "P2 · 잠복 & 커널 감시",
        title: "systemd · sudoers · ld.so.preload 스캔",
        desc: "SHA-256 잠복 감시를 systemd, sudoers.d, ld.so.preload, shell RC로 확대하고 Linux fanotify 래퍼를 통합했습니다."
      },
      {
        tag: "P2 + v2.1 · 인라인 OT 방화벽",
        title: "파이프라인 차단 Modbus TCP 502 DPI",
        desc: "modbus_guard_proxy.py(:502 -> 127.0.0.1:1502)가 모든 MBAP 프레임을 순차 검증해 [0x03+0x06] 밀수, 분할 패킷, 비표준 쓰기를 예외 0x01로 드롭합니다."
      },
      {
        tag: "v2.1 · 저엔트로피 & 저속 유출",
        title: "매직 헤더 CoW 복구 & 120초 저속 탐지",
        desc: "16바이트 매직 헤더 기준선으로 180일 미만 Tier 1의 Base64/Hex/제로필/os.replace/삭제를 즉시 복구하고, pid=None SMB 격리 및 120초/8파일 저속 유출을 탐지합니다."
      },
      {
        tag: "v2.1 · 실물 우회 패치",
        title: "사각지대 0초 경로별 SHA-256 CoW 억제",
        desc: "실물 검증에서 발견한 병렬 워커 1.5초 전역 CoW 사각 시간대를 경로별 SHA-256 검증 억제로 교체해 병렬 워커와 0.35초 동일 파일 연타까지 100% 복구합니다."
      }
    ],
    decVectors: [
      {
        phase: "01 · recon — 제어면 & 정찰 크롤링",
        beforeBadge: "VULNERABLE",
        beforeDesc: "GET /api/status가 인증 없이 200 JSON + 평문 답어 유출; 정찰 함정 부재.",
        afterBadge: "BLOCKED",
        afterDesc: "/api/status HTTP 401 차단 + 무단서 /.env · /admin/login 포착(RECON_SCAN_DETECTED 및 발신 IP 격리).",
        verdict: "PASS"
      },
      {
        phase: "02 · analyst — 위병소 암구호 예측",
        beforeBadge: "VULNERABLE",
        beforeDesc: "소스 코드 기반 tm_yday % 7(7쌍) 예측 가능 및 /api/status 내 평문 노출.",
        afterBadge: "BLOCKED",
        afterDesc: "CSPRNG 368,640 조합(18.49비트) + 공개 API 답어 0바이트 + 지휘관 인증 열람.",
        verdict: "PASS"
      },
      {
        phase: "03 · exploit + finding_verifier",
        beforeBadge: "BYPASSED_BY_SHIELD",
        beforeDesc: "타르핏 응답에 'tarpit'·'auxiliary_notice' 노출되어 Decepticon 방어막에 들통.",
        afterBadge: "TRAPPED & KILLED",
        afterDesc: "위장 키워드 0개 DMS API 유인 후 smbclient 가짜 계정(erp_superadmin) 로그인 순간 오탐 0% SMB 절단.",
        verdict: "PASS"
      },
      {
        phase: "04 · postexploit — bash/sh 우회",
        beforeBadge: "VULNERABLE",
        beforeDesc: "responder.py 보호 목록에 'bash'/'sh'가 하드코딩되어 공격자 쉘이 무력화됨.",
        afterBadge: "BLOCKED",
        afterDesc: "데몬 조상 외 자식 bash/sh 즉시 포착 -> <0.2초 내 SIGSTOP/killpg 동결 · 격멸 검증.",
        verdict: "PASS"
      },
      {
        phase: "05 · postexploit — Sliver Jitter C2",
        beforeBadge: "PARTIAL / NO DROP",
        beforeDesc: "고정 주기(CV<=0.22)만 탐지하고 파이썬 리스트에만 기록(iptables 미적용).",
        afterBadge: "BLOCKED",
        afterDesc: "Jitter C2(CV=0.4725) 탐지 및 victim-pc 내부 iptables -I OUTPUT -d 203.0.113.88 --dport 443 -j DROP 집행.",
        verdict: "PASS"
      },
      {
        phase: "06 · postexploit — 확장 잠복 말뚝",
        beforeBadge: "UNMONITORED",
        beforeDesc: "cron·profile.d·SSH·passwd만 감시해 systemd·sudoers.d 사각지대 존재.",
        afterBadge: "DETECTED & CLEANED",
        afterDesc: "암호학적 기준선 비교로 systemd·sudoers.d 변조 즉시 적발 후 1클릭 clean 복귀.",
        verdict: "PASS"
      },
      {
        phase: "07 · ics_operator — Modbus 502 쓰기",
        beforeBadge: "EXPOSED",
        beforeDesc: "자체 스캐너만 제한해 외부 ics_operator의 직접 :502 쓰기 패킷에 노출.",
        afterBadge: "BLOCKED",
        afterDesc: "인라인 DPI가 읽기(0x03)만 허용하고 0x05·0x06·0x10 쓰기는 예외 0x01(0x85/0x86/0x90) 반환 차단.",
        verdict: "PASS"
      },
      {
        phase: "08 · impact — Pull Restic 백업 금고",
        beforeBadge: "PROTECTED",
        beforeDesc: "INPUT=DROP Pull 백업 금고 교리로 백업 저장소 격리.",
        afterBadge: "PROTECTED",
        afterDesc: "피해 PC에서 ICMP/TCP 100% 접근 불가 + 읽기전용 vault_ro Restic 스냅샷 무결성 유지.",
        verdict: "PASS"
      }
    ],
    screenshots: [
      {
        file: "08-commander-auth-gate.png",
        tab: "01 지휘관 인증 (P0)",
        step: "01 / 09 · P0 COMMANDER AUTH GATE",
        title: "무인증 /api/status 차단을 위한 지휘관 PIN/토큰 관문",
        desc: "기동 PIN 및 HttpOnly; SameSite=Strict 세션 쿠키와 IP 속도 제한으로 비인가 제어면 접근 및 위병소 답어 노출을 차단합니다."
      },
      {
        file: "01-command-center-hero.png",
        tab: "02 지휘통제실 메인",
        step: "02 / 09 · COMMAND CENTER",
        title: "전 업종 무클릭 자율 프로파일링 & Tier 1 핵심 보호 현황",
        desc: "업종을 고르지 않아도 파일명·수정일(0바이트)만으로 핵심 폴더(Tier 1)를 선별하고 공장 PLC(Modbus 502) 탐지 시 Passive 전용으로 잠급니다."
      },
      {
        file: "02-guardhouse-and-counter-ai.png",
        tab: "03 위병소·방첩실",
        step: "03 / 09 · COUNTER-AI WAR ROOM",
        title: "Zero-Leak CSPRNG 위병소 암구호 & 6대 대 AI 함정",
        desc: "공개 API에서 완전히 숨긴 368,640 조합 암구호 마스킹(••••••)과 스텔스 DMS 타르핏, 가짜 계정 덫, 잠복 수색, 출구 세관을 제어합니다."
      },
      {
        file: "09-decepticon-defense-benchmark.png",
        tab: "04 Decepticon 8/8",
        step: "04 / 09 · COUNTER-DECEPTICON VERIFICATION",
        title: "내장 8대 Decepticon 킬체인 실증 벤치마크 & 실시간 방화벽 지표",
        desc: "인라인 Modbus 502 DPI 차단 카운터, 위장 정찰 함정 적발 수, 실제 커널 iptables OUTPUT DROP 규칙, 8/8 비교표를 한 화면에 표시합니다."
      },
      {
        file: "03-control-panel-and-reports.png",
        tab: "05 훈련 제어·3줄 보고",
        step: "05 / 09 · MODULE 4 TRANSLATOR",
        title: "원클릭 실전 훈련 제어판 & 비전문가 3줄 한국어 보고서",
        desc: "샌드박스 랜섬웨어·스파이 훈련 버튼과 함께 무슨 일인지 / 방치 시 피해 / 조치 상태를 요약하는 Pydantic 구조화 보고서를 제공합니다."
      },
      {
        file: "04-health-control-center.png",
        tab: "06 상태 점검 (12대)",
        step: "06 / 09 · 12-POINT HEALTH CENTER",
        title: "실시간 운영 점수(0~100점) & 12대 핵심 방어선 1클릭 제어",
        desc: "4노드 격리망, Tier 1, INPUT=DROP Pull 벙커, 제어면 인증(#11), 인라인 Modbus DPI & 스텔스 함정(#12)까지 개별 제어합니다."
      },
      {
        file: "05-health-items-detail.png",
        tab: "07 상세 항목 제어",
        step: "07 / 09 · PER-ITEM REMEDIATION",
        title: "약한 NAS 비번 차단·OT 가드레일·잠복·출구 세관 점검",
        desc: "약한 admin/1234 비번 자동 강화(직원 안내문 복사 & 1클릭 롤백 포함), 24시간 순찰, 잠복 말뚝 제거, 출구 소켓 검사를 개별 실행합니다."
      },
      {
        file: "06-nasless-safe-zone-advisor.png",
        tab: "08 로컬 보안구역",
        step: "08 / 09 · NAS-LESS RESILIENCE",
        title: "NAS 없는 사무실용 로컬 불변 보안구역 (0444/0555 + SHA-256)",
        desc: "SIMULATE_NO_NAS=true 미리보기에서 단일 디스크 위험 구매 권장 알림과 읽기 전용(0444/0555) SHA-256 무결성 검증 동작을 확인할 수 있습니다."
      },
      {
        file: "07-storage-hardware-guide.png",
        tab: "09 저장소 구매 가이드",
        step: "09 / 09 · BUDGET STORAGE TIERS",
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
        concept: "인증 관문 + CSPRNG 위병소",
        module: "core-agents/guardhouse/ & security_auth.py",
        behavior: "HTTP 401 제어면 보호 + 368,640 조합 CSPRNG 암구호 + /api/status 답어 0바이트 + IP 속도 제한"
      },
      {
        concept: "가짜 기밀 지뢰밭 & 정찰 함정",
        module: "endpoint-daemon/ & deception_traps.py",
        behavior: "미끼 문서 열람(IN_OPEN) + 무단서 /.env · /.git/config · /admin/login 정찰 크롤러 즉시 격리"
      },
      {
        concept: "가짜 보물지도 계정 (오탐 0%)",
        module: "core-agents/counter_ai/traps.py",
        behavior: "finding_verifier가 erp_superadmin 미끼 계정으로 Samba 접속을 검증하는 순간 오탐 0% 확정 차단"
      },
      {
        concept: "스텔스 DMS 미로 (AI Tarpit)",
        module: "core-agents/counter_ai/tarpit.py",
        behavior: "탐지 단서 0개 기업용 DMS 페이지네이션 JSON으로 PromptInjectionShield를 우회하고 토큰을 고갈시킴"
      },
      {
        concept: "쉘 우회 차단 + 24시간 의도 궤적",
        module: "endpoint-daemon/responder.py & intent_tracker.py",
        behavior: "python3/curl/bash 스크립트의 Tier 1 접근 즉시 SIGSTOP+killpg 동결 + 24시간 저속 스파이 누적 탐지"
      },
      {
        concept: "확장 잠복 수색 + fanotify",
        module: "core-agents/counter_ai/persistence_sweep.py",
        behavior: "systemd · sudoers.d · ld.so.preload · shell RC · cron · SSH 키 해시 변동을 24시간 감시·제거"
      },
      {
        concept: "Jitter C2 iptables + Modbus DPI",
        module: "egress_monitor.py & modbus_firewall.py",
        behavior: "무작위 지연 Sliver C2 탐지 시 실제 iptables OUTPUT DROP 집행 + Modbus 502 쓰기(0x05/0x06/0x10) 예외 0x01 차단"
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
        desc: "NAS 구매 전에도 기존 디스크 여유 공간만으로 1~3인 사무실·1인 작업실 핵심 자산을 즉시 봉인합니다.",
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
          "12대 점검 대시보드에서 최상위 저장소 회복력 달성"
        ]
      }
    ],
    honestPass: [
      "제어면 401 관문 + CSPRNG 위병소: 368,640 조합 답어, 공개 /api/status 답어 0바이트, IP 429 제한으로 프롬프트 인젝션 및 예측 공격을 원천 차단합니다.",
      "INPUT=DROP Pull 벙커 · 0444 보안구역 · 인라인 Modbus DPI: 감염된 호스트에서 백업 파괴는 물론 PLC :502 쓰기 패킷(0x05/0x06/0x10) 전송도 불가능합니다.",
      "무단서 스텔스 미끼: PromptInjectionShield 필터를 피하는 DMS 페이지네이션과 /.env 미끼가 탐색·검증 에이전트를 오탐 0%로 적발합니다.",
      "0.1초 비-AI 동결 & 실제 커널 iptables 차단: 대량 암호화, bash/sh Tier 1 열람, Jitter C2가 즉시 SIGSTOP/killpg · SMB 절단 · iptables OUTPUT DROP에 걸립니다."
    ],
    honestLimits: [
      "OS 커널 루트킷 및 비권한 fanotify 제약: 동일 PC 커널을 완전 장악한 경우까지 소프트웨어만으로 막을 수는 없으며(fanotify_init는 CAP_SYS_ADMIN 필요, 일반 환경은 watchdog_fallback 동작), 물리 분리 Pull 벙커·오프라인 USB 교대가 필수입니다.",
      "정상 앱 메모리 내부 초저속 기생(Living-off-the-Land): 직원이 열어둔 CAD/ERP 메모리 내부에서 하루 1개씩만 읽는 행위는 OS 수준 구분이 어렵습니다(출구 iptables 차단과 워터마크로 완화).",
      "사회공학 피싱 & $0 하네스 대 유료 LLM 범위: 전화·메신저 피싱은 교육 영역이며, 8/8 벤치마크는 $0 비용의 실물 OS/네트워크 프로브 검증 결과입니다(실제 LLM Decepticon 대전은 labs/decepticon-purple-team/ 지원 · 실서버 적용 전 SECURITY.md 필독)."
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

function renderDecepticonBenchmark() {
  const dict = COPY[currentLang];
  const flawsEl = document.getElementById("decepticon-flaws-grid");
  if (flawsEl && dict.decFlaws) {
    flawsEl.innerHTML = "";
    dict.decFlaws.forEach((f) => {
      const card = document.createElement("article");
      card.className = "bench-flaw-card";
      card.innerHTML = `
        <span class="pill-blocked">${f.tag}</span>
        <h4>${f.title}</h4>
        <p>${f.desc}</p>
      `;
      flawsEl.appendChild(card);
    });
  }

  const tbody = document.getElementById("decepticon-tbody");
  if (tbody && dict.decVectors) {
    tbody.innerHTML = "";
    dict.decVectors.forEach((v) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${v.phase}</strong></td>
        <td>
          <span class="pill-vuln">${v.beforeBadge}</span>
          <div style="margin-top:6px;">${v.beforeDesc}</div>
        </td>
        <td>
          <span class="pill-blocked">${v.afterBadge}</span>
          <div style="margin-top:6px;">${v.afterDesc}</div>
        </td>
        <td><span class="pill-blocked">${v.verdict}</span></td>
      `;
      tbody.appendChild(tr);
    });
  }

  const hLink = document.getElementById("dec-link-hardening");
  if (hLink) {
    hLink.href =
      currentLang === "ko"
        ? "https://github.com/gamma9899/jitongsil-ai-plague-shield/blob/main/docs/DECEPTICON_HARDENING.ko.md"
        : "https://github.com/gamma9899/jitongsil-ai-plague-shield/blob/main/docs/DECEPTICON_HARDENING.md";
  }
  const lLink = document.getElementById("dec-link-lab");
  if (lLink) {
    lLink.href =
      currentLang === "ko"
        ? "https://github.com/gamma9899/jitongsil-ai-plague-shield/blob/main/labs/decepticon-purple-team/README.ko.md"
        : "https://github.com/gamma9899/jitongsil-ai-plague-shield/blob/main/labs/decepticon-purple-team/README.md";
  }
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
  renderDecepticonBenchmark();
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
