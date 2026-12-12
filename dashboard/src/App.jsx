import React, { useEffect, useRef, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  HardDrive,
  FolderLock,
  Radar,
  Zap,
  CheckCircle2,
  Cpu,
  RefreshCw,
  Wrench,
  Lock,
  Sparkles,
  Copy,
  RotateCcw,
  Scissors,
  HelpCircle,
  SlidersHorizontal,
  Crosshair,
  KeyRound,
  Eye,
  EyeOff,
} from "lucide-react";

const TIER_BADGES = {
  1: { label: "Tier 1 생존 필수", cls: "bg-rose-100 text-rose-800 border-rose-200" },
  2: { label: "Tier 2 주요 업무", cls: "bg-amber-100 text-amber-800 border-amber-200" },
  3: { label: "Tier 3 일반", cls: "bg-slate-100 text-slate-700 border-slate-200" },
  4: { label: "Tier 4 백업 제외", cls: "bg-zinc-100 text-zinc-500 border-zinc-200" },
};

const SEVERITY_STYLES = {
  critical: "border-rose-300 bg-rose-50/70",
  high: "border-amber-300 bg-amber-50/70",
  medium: "border-yellow-200 bg-yellow-50/50",
  low: "border-slate-200 bg-white",
  info: "border-emerald-200 bg-emerald-50/50",
};

function formatMB(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function App() {
  const [status, setStatus] = useState(null);
  const [busyAction, setBusyAction] = useState("");
  const [toast, setToast] = useState("");
  const [industry, setIndustry] = useState("");
  const [coreAssets, setCoreAssets] = useState("");
  const [maxDiskMb, setMaxDiskMb] = useState(20);
  const [overrideOpen, setOverrideOpen] = useState(false);
  const [showAnswer, setShowAnswer] = useState(false);
  const [challengeAnswers, setChallengeAnswers] = useState({});
  const didAutoBootstrapRef = useRef(false);
  const guardhouseSectionRef = useRef(null);

  async function postJson(url, body = null) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || "요청 처리 실패");
    }
    return data;
  }

  async function fetchStatus() {
    try {
      const res = await fetch("/api/status");
      if (res.ok) {
        const data = await res.json();
        setStatus(data);
        return data;
      }
    } catch {
      setToast("백엔드 API 연결 대기 중입니다.");
    }
    return null;
  }

  useEffect(() => {
    let active = true;
    async function initCommandCenter() {
      const data = await fetchStatus();
      if (!active || !data) return;
      if (!data.bootstrap_completed && !didAutoBootstrapRef.current) {
        didAutoBootstrapRef.current = true;
        setBusyAction("지휘통제실 자율 프로파일링");
        try {
          const bootRes = await postJson("/api/command-center/bootstrap", {});
          if (active) {
            setToast(bootRes.message_ko || "지휘통제실 자동 파악 및 맞춤형 전략 수립 완료");
            await fetchStatus();
          }
        } catch (err) {
          if (active) {
            setToast(`자동 프로파일링 대기 중: ${err.message}`);
          }
        } finally {
          if (active) {
            setBusyAction("");
          }
        }
      }
    }
    initCommandCenter();
    return () => {
      active = false;
    };
  }, []);

  async function runAction(label, url, body = null) {
    setBusyAction(label);
    setToast("");
    try {
      const data = await postJson(url, body);
      setToast(data.message_ko || data.summary_ko || `${label} 완료`);
      await fetchStatus();
    } catch (err) {
      setToast(`오류: ${err.message}`);
    } finally {
      setBusyAction("");
    }
  }

  async function copyStaffNotice(text) {
    try {
      await navigator.clipboard.writeText(text);
      setToast("직원 안내 문구를 클립보드에 복사했습니다. 카톡/사내 메신저에 바로 붙여넣으세요.");
    } catch {
      setToast("브라우저 복사 권한이 제한되어 아래 문구를 직접 드래그해 복사해 주세요.");
    }
  }

  const isWarning = status?.shield_status === "warning";
  const profile = status?.adaptive_profile;
  const notice = status?.last_remediation_notice;
  const lastSmbLog = status?.smb_quarantine_log?.[status.smb_quarantine_log.length - 1];
  const guardhouseBrief = status?.guardhouse_brief;
  const activeChallenges = status?.active_challenges || [];

  return (
    <div className="min-h-screen bg-slate-50 pb-16">
      {/* Top Vaccine Shield Hero */}
      <header
        className={`border-b ${
          isWarning
            ? "bg-gradient-to-r from-amber-600 to-rose-600 text-white"
            : "bg-gradient-to-r from-emerald-700 to-teal-700 text-white"
        }`}
      >
        <div className="mx-auto max-w-6xl px-6 py-8">
          <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
            <div className="flex items-start gap-4">
              <div className="rounded-2xl bg-white/15 p-3.5 backdrop-blur">
                {isWarning ? (
                  <ShieldAlert className="h-10 w-10 text-white" />
                ) : (
                  <ShieldCheck className="h-10 w-10 text-white" />
                )}
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2 text-xs font-semibold uppercase tracking-wider text-white/80">
                  <span>SME Immune System · 지휘통제실 (Command &amp; Control)</span>
                  <span>•</span>
                  <span>AI 에이전트 역병에 맞서는 군대식 기지 방어 체계</span>
                </div>
                <h1 className="mt-1 text-2xl font-bold tracking-tight md:text-3xl">
                  {status?.shield_headline_ko || "지휘통제실이 사내망을 자동 파악하는 중입니다..."}
                </h1>
                <p className="mt-1.5 text-sm text-white/85">
                  위병소 수하·일일 암구호 · 가짜 기밀 지뢰밭 · 실시간 차단 100% 초경량 룰 · 파일 본문 AI 전송 0바이트
                </p>
              </div>
            </div>
            <div className="flex flex-wrap gap-2 self-start">
              <button
                onClick={() => runAction("지휘통제실 자율 재탐색", "/api/command-center/bootstrap", {})}
                disabled={Boolean(busyAction)}
                className="inline-flex items-center gap-2 rounded-xl bg-white px-4 py-2.5 text-sm font-bold text-emerald-900 shadow-xs transition hover:bg-emerald-50 disabled:opacity-50"
              >
                <Sparkles className="h-4 w-4 text-emerald-600" />
                자동 재분석
              </button>
              <button
                onClick={fetchStatus}
                disabled={Boolean(busyAction)}
                className="inline-flex items-center gap-2 rounded-xl bg-white/15 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-white/25"
              >
                <RefreshCw className={`h-4 w-4 ${busyAction ? "animate-spin" : ""}`} />
                상태 새로고침
              </button>
            </div>
          </div>

          {/* 4 Summary Tiles */}
          <div className="mt-6 grid grid-cols-2 gap-3 md:grid-cols-4">
            <div className="rounded-xl bg-white/12 p-3.5 backdrop-blur">
              <div className="text-xs text-white/75">생존 필수 보호 폴더 (Tier 1)</div>
              <div className="mt-1 text-2xl font-bold">{status?.tier1_count ?? 0}개</div>
            </div>
            <div className="rounded-xl bg-white/12 p-3.5 backdrop-blur">
              <div className="text-xs text-white/75">불변 Pull 금고 스냅샷</div>
              <div className="mt-1 text-2xl font-bold">{status?.vault_snapshot_count ?? 0}건</div>
            </div>
            <div className="rounded-xl bg-white/12 p-3.5 backdrop-blur">
              <div className="text-xs text-white/75">맞춤형 진단 전략</div>
              <div className="mt-1 text-2xl font-bold">
                {profile?.tailored_scenarios?.length ?? 0}개 자동 편성
              </div>
            </div>
            <div className="rounded-xl bg-white/12 p-3.5 backdrop-blur">
              <div className="text-xs text-white/75">AI 호출 감사 (비용 최소화)</div>
              <div className="mt-1 text-lg font-bold">
                {status?.llm_stats?.total_calls ?? 0}회 (
                {((status?.llm_stats?.total_prompt_bytes ?? 0) / 1024).toFixed(1)} KB)
              </div>
            </div>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-6 pt-6">
        {toast && (
          <div className="flex items-center justify-between rounded-xl border border-teal-200 bg-teal-50 px-4 py-3 text-sm font-medium text-teal-900">
            <span>{toast}</span>
            <button onClick={() => setToast("")} className="text-xs text-teal-700 underline">
              닫기
            </button>
          </div>
        )}

        {/* Command Center Zero-Click Adaptive Profiling & Tailored Strategy Card */}
        <section className="rounded-2xl border-2 border-emerald-300 bg-white p-6 shadow-xs">
          <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-100 px-3 py-0.5 text-xs font-bold text-emerald-800">
                  <Sparkles className="h-3.5 w-3.5" />
                  지휘통제실 자율 프로파일링 & 맞춤형 전략 (Command Center)
                </span>
                {profile && (
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ${
                      profile.source === "user_overridden"
                        ? "bg-indigo-100 text-indigo-800"
                        : "bg-teal-100 text-teal-800"
                    }`}
                  >
                    {profile.source === "user_overridden" ? "사용자 직접 수정됨" : "무클릭 자동 파악 완료"}
                  </span>
                )}
              </div>
              <h2 className="text-xl font-bold text-slate-900">
                {profile
                  ? `우리 회사 환경: ${profile.inferred_industry}`
                  : "파일 메타데이터와 사내망을 먼저 탐색하고 있습니다..."}
              </h2>
              <p className="text-sm text-slate-600">
                {profile?.summary_ko ||
                  "사용자가 업종을 고르지 않아도 폴더명·확장자·네트워크 구조를 미리 분석해 맞춤형 방어 전략을 자동으로 세웁니다."}
              </p>

              {profile && (
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  {profile.detected_critical_extensions.map((ext) => (
                    <span
                      key={ext}
                      className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-xs font-semibold text-slate-700 ring-1 ring-slate-200"
                    >
                      {ext}
                    </span>
                  ))}
                  {profile.ot_assets_detected.map((ot) => (
                    <span
                      key={ot}
                      className="rounded-md bg-sky-100 px-2.5 py-0.5 text-xs font-semibold text-sky-900"
                    >
                      OT 설비 보호: {ot}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="flex shrink-0 flex-col gap-2">
              <button
                onClick={() => runAction("불변 금고 Pull 백업", "/api/vault/pull-backup")}
                disabled={Boolean(busyAction)}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-bold text-white shadow-xs transition hover:bg-emerald-700 disabled:opacity-50"
              >
                <HardDrive className="h-4 w-4" />
                이대로 불변 금고 백업 시작
              </button>
              <button
                onClick={() => setOverrideOpen((v) => !v)}
                className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
              >
                <SlidersHorizontal className="h-3.5 w-3.5" />
                {overrideOpen ? "입력창 접기" : "업종/핵심파일이 다른가요? 자유롭게 수정"}
              </button>
            </div>
          </div>

          {/* Tailored Red/Blue Strategy List */}
          {profile?.tailored_scenarios?.length > 0 && (
            <div className="mt-5 grid grid-cols-1 gap-3 md:grid-cols-3">
              {profile.tailored_scenarios.map((scn) => (
                <div
                  key={scn.scenario_id}
                  className={`rounded-xl border p-3.5 ${
                    scn.check_mode === "passive_check"
                      ? "border-sky-200 bg-sky-50/50"
                      : "border-indigo-200 bg-indigo-50/50"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1 text-xs font-bold text-slate-800">
                      <Crosshair className="h-3.5 w-3.5 text-indigo-600" />
                      {scn.name_ko}
                    </span>
                    <span className="shrink-0 rounded bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-600 ring-1 ring-slate-200">
                      {scn.check_mode === "passive_check" ? "PASSIVE" : "NON-DESTRUCTIVE"}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-600">{scn.rationale_ko}</p>
                </div>
              ))}
            </div>
          )}

          {/* Optional Free-Text Override Drawer (NO forced preset dropdowns) */}
          {overrideOpen && (
            <div className="mt-4 rounded-xl border border-slate-200 bg-slate-50 p-4">
              <div className="text-xs font-semibold text-slate-700">
                미리 정해진 선택지 없이 어떤 업종·파일이든 자유롭게 적을 수 있습니다. (비워두고 재분석하면 폴더만 보고 다시 추론합니다.)
              </div>
              <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-3">
                <label className="text-xs font-medium text-slate-600">
                  우리 회사 업종 (자유 입력)
                  <input
                    value={industry}
                    onChange={(e) => setIndustry(e.target.value)}
                    placeholder="예: 치과 기공소, 웹툰 스튜디오, 화장품 OEM (비워둬도 됨)"
                    className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
                  />
                </label>
                <label className="text-xs font-medium text-slate-600">
                  가장 중요한 파일·확장자 (자유 입력)
                  <input
                    value={coreAssets}
                    onChange={(e) => setCoreAssets(e.target.value)}
                    placeholder="예: 구강스캔(.stl), 원고(.clip, .psd), 배합표 — 비워둬도 됨"
                    className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
                  />
                </label>
                <label className="text-xs font-medium text-slate-600">
                  금고 디스크 예산 (MB)
                  <input
                    type="number"
                    value={maxDiskMb}
                    onChange={(e) => setMaxDiskMb(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
                  />
                </label>
              </div>
              <div className="mt-3 flex flex-wrap gap-2">
                <button
                  onClick={() =>
                    runAction("맞춤형 전략 재수립", "/api/command-center/bootstrap", {
                      industry,
                      core_assets: coreAssets,
                      max_disk_mb: Number(maxDiskMb),
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  수정 반영 후 전략 다시 짜기
                </button>
                <button
                  onClick={() => {
                    setIndustry("");
                    setCoreAssets("");
                    runAction("비우고 자동 재분석", "/api/command-center/bootstrap", {
                      max_disk_mb: Number(maxDiskMb),
                    });
                  }}
                  disabled={Boolean(busyAction)}
                  className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                >
                  입력 비우고 자동 재분석
                </button>
              </div>
            </div>
          )}
        </section>

        {/* Blue Remediation Notice Card (New Password + Staff Notice Copy + 1-Click Rollback) */}
        {notice && (
          <section className="rounded-2xl border-2 border-amber-300 bg-amber-50/70 p-5 shadow-xs">
            <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
              <div className="space-y-2">
                <div className="inline-flex items-center gap-1.5 rounded-full bg-amber-200/80 px-3 py-0.5 text-xs font-bold text-amber-950">
                  보안 패치 완료 안내 · 직원 공유 및 1클릭 되돌리기 지원
                </div>
                <h3 className="text-base font-bold text-slate-900">
                  NAS 관리자({notice.username}) 새 비밀번호:{" "}
                  <code className="rounded bg-white px-2 py-0.5 font-mono text-rose-700 ring-1 ring-amber-300">
                    {notice.new_password}
                  </code>
                </h3>
                <p className="rounded-xl border border-amber-200 bg-white p-3 text-xs leading-relaxed text-slate-700">
                  {notice.staff_notice_ko}
                </p>
              </div>
              <div className="flex shrink-0 flex-col gap-2 sm:flex-row md:flex-col">
                <button
                  onClick={() => copyStaffNotice(notice.staff_notice_ko)}
                  className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-slate-900 px-4 py-2.5 text-xs font-semibold text-white hover:bg-slate-800"
                >
                  <Copy className="h-3.5 w-3.5" />
                  직원 안내 문구 복사
                </button>
                <button
                  onClick={() =>
                    runAction("이전 설정으로 되돌리기", "/api/playbooks/execute", {
                      action: "rollback_remediation",
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-rose-300 bg-white px-4 py-2.5 text-xs font-bold text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  ERP/복합기 안 되면 1클릭 되돌리기 (롤백)
                </button>
              </div>
            </div>
          </section>
        )}

        {/* Military-Doctrine Guardhouse Challenge-Response (위병소 수하 & 오늘의 암구호) */}
        <section
          ref={guardhouseSectionRef}
          className="rounded-2xl border-2 border-indigo-200 bg-white p-5 shadow-xs"
        >
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            <div>
              <div className="inline-flex items-center gap-1.5 rounded-full bg-indigo-100 px-3 py-0.5 text-xs font-bold text-indigo-800">
                <KeyRound className="h-3.5 w-3.5" />
                위병소 수하 &amp; 일일 암구호 (문어/답어 · Prompt-Injection 원천 면역)
              </div>
              <h2 className="mt-1.5 text-base font-bold text-slate-900">
                가짜 기밀 미끼(Read-Honeytoken) · 대량 열람 검문소
              </h2>
              <p className="mt-0.5 text-xs text-slate-500">
                내부 직원은 오늘의 암구호(답어)를 3초 만에 입력해 작업을 정상 재개하고, 비인가 AI 에이전트는 3회 오답 시 즉시 NAS 연결이 절단됩니다.
              </p>
              <p className="mt-1.5 rounded-lg border border-indigo-200 bg-indigo-50/80 px-2.5 py-1.5 text-[11px] font-medium text-indigo-900">
                {status?.guardhouse_out_of_band_warning_ko ||
                  "오늘의 답어는 직원 PC·공유폴더에 저장 금지 — 공장 칠판·아침 조회·지휘통제실 별도 기기로만 공유해 PC 권한 탈취(Assume Breach)에도 뚫리지 않습니다."}
              </p>
            </div>
            {guardhouseBrief && (
              <div className="flex flex-wrap items-center gap-2 rounded-xl border border-indigo-100 bg-indigo-50/70 px-3.5 py-2.5 text-xs">
                <span className="font-semibold text-indigo-900">
                  [{guardhouseBrief.date_key}] 문어:{" "}
                  <code className="rounded bg-white px-2 py-0.5 font-mono font-bold text-indigo-700 ring-1 ring-indigo-200">
                    {guardhouseBrief.challenge_word}
                  </code>
                </span>
                <span className="font-semibold text-indigo-900">
                  답어:{" "}
                  <code className="rounded bg-white px-2 py-0.5 font-mono font-bold text-emerald-700 ring-1 ring-indigo-200">
                    {showAnswer ? guardhouseBrief.response_word : "••••••"}
                  </code>
                </span>
                <button
                  type="button"
                  onClick={() => setShowAnswer((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-white px-2.5 py-1 font-semibold text-indigo-800 hover:bg-indigo-100"
                >
                  {showAnswer ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  {showAnswer ? "숨기기" : "사장님 답어 보기"}
                </button>
                <button
                  type="button"
                  onClick={() => runAction("일일 암구호 교체", "/api/guardhouse/rotate", {})}
                  disabled={Boolean(busyAction)}
                  className="rounded-lg bg-indigo-700 px-2.5 py-1 font-semibold text-white hover:bg-indigo-800 disabled:opacity-50"
                >
                  오늘의 암구호 교체
                </button>
              </div>
            )}
          </div>

          {activeChallenges.length > 0 ? (
            <div className="mt-4 space-y-3">
              {[...activeChallenges].reverse().map((ch) => {
                const statusBadge =
                  ch.status === "passed"
                    ? { label: "신원 확인 · 작업 정상 재개됨", cls: "bg-emerald-100 text-emerald-800" }
                    : ch.status === "locked_out"
                      ? { label: "3회 오답 · AI 스파이 격멸 & NAS 차단", cls: "bg-rose-100 text-rose-800" }
                      : {
                          label: `수하 대기중 (${ch.attempts}/${ch.max_attempts})`,
                          cls: "bg-amber-100 text-amber-900",
                        };
                return (
                  <div
                    key={ch.challenge_id}
                    className={`rounded-xl border p-4 ${
                      ch.status === "locked_out"
                        ? "border-rose-300 bg-rose-50/70"
                        : ch.status === "passed"
                          ? "border-emerald-200 bg-emerald-50/50"
                          : "border-amber-300 bg-amber-50/60"
                    }`}
                  >
                    <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${statusBadge.cls}`}>
                            {statusBadge.label}
                          </span>
                          <span className="font-mono text-xs text-slate-600">{ch.target_path}</span>
                        </div>
                        <p className="mt-1 text-sm font-semibold text-slate-900">{ch.reason_ko}</p>
                        <p className="mt-0.5 text-xs text-slate-600">
                          위병소 수하 — 문어:{" "}
                          <strong className="font-mono text-indigo-800">"{ch.challenge_word}"</strong>{" "}
                          → 답어를 입력해 신원을 증명하세요.
                        </p>
                      </div>

                      {ch.status === "pending" && (
                        <div className="flex shrink-0 items-center gap-2">
                          <input
                            type="text"
                            value={challengeAnswers[ch.challenge_id] ?? ""}
                            onChange={(e) =>
                              setChallengeAnswers((prev) => ({
                                ...prev,
                                [ch.challenge_id]: e.target.value,
                              }))
                            }
                            placeholder="오늘의 답어 입력"
                            className="w-40 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                          />
                          <button
                            type="button"
                            onClick={() =>
                              runAction("위병소 암구호 검증", "/api/guardhouse/verify", {
                                challenge_id: ch.challenge_id,
                                answer: challengeAnswers[ch.challenge_id] ?? "",
                              })
                            }
                            disabled={Boolean(busyAction)}
                            className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-bold text-white hover:bg-slate-800 disabled:opacity-50"
                          >
                            답어 제출 (수하 응답)
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="mt-3 rounded-xl border border-dashed border-indigo-200 bg-indigo-50/30 px-4 py-3 text-xs text-slate-600">
              평소에는 직원의 업무를 전혀 방해하지 않습니다. 아래{" "}
              <strong>5. AI 스파이 함정(Read-Honeytoken)</strong> 또는{" "}
              <strong>AI 스파이·잠복 방첩 훈련</strong> 버튼을 누르면 즉각 작전이 개시됩니다.
            </div>
          )}
        </section>

        {/* Counter-AI & Anti-APT Room (가짜 계정 · 미로 · 단건 스크립트 · 저속 궤적 · 잠복 말뚝 · 출구 세관) */}
        <section className="rounded-2xl border-2 border-slate-300 bg-white p-5 shadow-xs">
          <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
            <div>
              <div className="inline-flex items-center gap-1.5 rounded-full bg-slate-900 px-3 py-0.5 text-xs font-bold text-white">
                <Crosshair className="h-3.5 w-3.5 text-amber-400" />
                대(對) AI 스파이 · 장기 잠복 방첩 작전실 (Counter-AI &amp; Anti-APT)
              </div>
              <h2 className="mt-1.5 text-base font-bold text-slate-900">
                직원 권한 탈취·장기 잠복(APT) 역공 6대 방어망
              </h2>
              <p className="mt-0.5 text-xs text-slate-500">
                목표 지향형 해킹 AI의 탐욕(가짜 계정·미로)과 장기 잠복의 필수 흔적(스크립트 단건 열람·재부팅 말뚝·외부 비콘·워터마크)을 0.1초 규칙으로 색출합니다.
              </p>
            </div>
            <span className="shrink-0 rounded-lg bg-slate-100 px-3 py-1.5 font-mono text-xs font-semibold text-slate-700">
              워터마크 감시 {status?.watermark_registry_count ?? 2}개 활성
            </span>
          </div>

          {/* 6 Counter-AI / Anti-APT Drill Buttons */}
          <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            <button
              type="button"
              onClick={() =>
                runAction("가짜 계정 덫 훈련 (오탐 0%)", "/api/sandbox/simulate-ai-spy", {
                  mode: "honey_cred",
                })
              }
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-rose-700 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-rose-800 disabled:opacity-50"
            >
              <Lock className="h-3.5 w-3.5" />
              가짜 계정 덫 (오탐 0% 격멸)
            </button>
            <button
              type="button"
              onClick={() =>
                runAction("단건 스크립트 열람 훈련", "/api/sandbox/simulate-ai-spy", {
                  mode: "stealth_read",
                })
              }
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-amber-700 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-amber-800 disabled:opacity-50"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              단건 스크립트 열람 (Tier 1 도구 이탈)
            </button>
            <button
              type="button"
              onClick={() =>
                runAction("AI 늪지대 미로 포획", "/api/sandbox/simulate-ai-spy", {
                  mode: "tarpit",
                })
              }
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-indigo-700 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-indigo-800 disabled:opacity-50"
            >
              <Sparkles className="h-3.5 w-3.5" />
              늪지대 미로 (AI Tarpit 토큰 탕진)
            </button>
            <button
              type="button"
              onClick={() =>
                runAction("잠복 말뚝 수색 훈련", "/api/sandbox/simulate-ai-spy", {
                  mode: "persistence_implant",
                })
              }
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-slate-800 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-slate-900 disabled:opacity-50"
            >
              <Radar className="h-3.5 w-3.5" />
              잠복 말뚝 수색 (Persistence Drift)
            </button>
            <button
              type="button"
              onClick={() =>
                runAction("출구 세관·C2 비콘 훈련", "/api/sandbox/simulate-ai-spy", {
                  mode: "c2_beacon",
                })
              }
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-teal-700 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-teal-800 disabled:opacity-50"
            >
              <Zap className="h-3.5 w-3.5" />
              출구 세관 · C2 비콘 탐지
            </button>
            <button
              type="button"
              onClick={() =>
                runAction("유출 워터마크 경보 훈련", "/api/sandbox/simulate-ai-spy", {
                  mode: "watermark_leak",
                })
              }
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-fuchsia-700 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-fuchsia-800 disabled:opacity-50"
            >
              <Scissors className="h-3.5 w-3.5" />
              유출 워터마크 경보 (외부 열람)
            </button>
          </div>

          {/* 4 Live Counter-AI / Anti-APT Telemetry Cards */}
          <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
            {/* Intent Trajectory Scoreboard */}
            <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5">
              <div className="text-xs font-bold text-slate-800">
                1) 저속 잠복 의도 궤적 점수표 (24h 누적)
              </div>
              {status?.intent_profiles?.length > 0 ? (
                <ul className="mt-2 space-y-1.5 text-xs">
                  {status.intent_profiles.slice(-4).map((prof) => (
                    <li
                      key={prof.actor_key}
                      className="flex items-center justify-between rounded-lg bg-white px-2.5 py-1.5 ring-1 ring-slate-200"
                    >
                      <span className="font-mono text-[11px] text-slate-700">
                        {prof.actor_key} ({prof.steps.length}단계)
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-bold ${
                          prof.threshold_exceeded
                            ? "bg-rose-100 text-rose-800"
                            : "bg-slate-100 text-slate-700"
                        }`}
                      >
                        {prof.cumulative_score}점
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1.5 text-[11px] text-slate-500">
                  이상 행동이 누적되면 저속 스파이 행위자의 의도 점수가 자동 합산됩니다.
                </p>
              )}
            </div>

            {/* AI Tarpit Maze Telemetry */}
            <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5">
              <div className="text-xs font-bold text-slate-800">
                2) AI 늪지대 미로(Tarpit) 포획 현황
              </div>
              {status?.tarpit_sessions?.length > 0 ? (
                <div className="mt-2 space-y-1.5 text-xs">
                  {status.tarpit_sessions.map((ts) => (
                    <div
                      key={ts.client_id}
                      className="rounded-lg bg-white px-2.5 py-2 ring-1 ring-slate-200"
                    >
                      <div className="flex items-center justify-between font-mono text-[11px]">
                        <span className="font-bold text-indigo-800">{ts.client_id}</span>
                        <span className="text-rose-700">
                          {ts.requests_trapped}회 유인 · ~{ts.estimated_tokens_burned} 토큰 탕진
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="mt-1.5 text-[11px] text-slate-500">
                  수상한 탐색 에이전트가 미로 엔드포인트에 진입하면 깊이·낭비 토큰이 집계됩니다.
                </p>
              )}
            </div>

            {/* Persistence Sweep Result */}
            <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold text-slate-800">
                  3) 잠복 말뚝(Persistence) 기준선 수색
                </span>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => runAction("잠복 말뚝 정기 수색", "/api/persistence/sweep")}
                    disabled={Boolean(busyAction)}
                    className="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-100"
                  >
                    정기 수색
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      runAction("모의 잠복 말뚝 제거", "/api/persistence/remove-implant")
                    }
                    disabled={Boolean(busyAction)}
                    className="rounded bg-slate-900 px-2 py-0.5 text-[11px] font-semibold text-white hover:bg-slate-800"
                  >
                    1클릭 제거
                  </button>
                </div>
              </div>
              {status?.persistence_report ? (
                <p
                  className={`mt-2 text-xs font-medium ${
                    status.persistence_report.clean ? "text-emerald-700" : "text-rose-700"
                  }`}
                >
                  {status.persistence_report.summary_ko}
                </p>
              ) : (
                <p className="mt-1.5 text-[11px] text-slate-500">
                  재부팅 자동실행·cron·계정 변조를 기준선 해시와 비교합니다.
                </p>
              )}
            </div>

            {/* Egress & C2 Beacon */}
            <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold text-slate-800">
                  4) 출구 세관(Egress) &amp; C2 비콘 감시
                </span>
                <button
                  type="button"
                  onClick={() => runAction("실시간 출구 세관 점검", "/api/egress/inspect")}
                  disabled={Boolean(busyAction)}
                  className="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-100"
                >
                  출구 점검
                </button>
              </div>
              <div className="mt-2 space-y-1 text-[11px]">
                {status?.egress_blocklist?.length > 0 && (
                  <div className="font-mono text-rose-700">
                    차단 등록됨: {status.egress_blocklist.join(", ")}
                  </div>
                )}
                {status?.egress_observations?.length > 0 ? (
                  status.egress_observations.slice(-3).map((obs, idx) => (
                    <div key={idx} className="text-slate-700">
                      • {obs.detail_ko}
                    </div>
                  ))
                ) : (
                  <p className="text-slate-500">
                    비인가 외부 IP 및 주기적 C2 비콘을 실시간 분석합니다.
                  </p>
                )}
              </div>
            </div>
          </div>

          {/* 24/7 Autonomous Background Patrol Strip */}
          <div className="mt-4 flex flex-col gap-3 rounded-xl border border-emerald-200 bg-emerald-50/70 p-3.5 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                    status?.patrol_scheduler?.running
                      ? "bg-emerald-600 text-white"
                      : "bg-slate-200 text-slate-700"
                  }`}
                >
                  {status?.patrol_scheduler?.running
                    ? "24시간 자율 순찰 가동 중"
                    : "자율 순찰 대기"}
                </span>
                <span className="text-xs font-bold text-slate-800">
                  잠복 수색{" "}
                  {Math.round((status?.patrol_scheduler?.persistence_interval_seconds ?? 86400) / 3600)}
                  h · 출구 세관{" "}
                  {Math.round((status?.patrol_scheduler?.egress_interval_seconds ?? 300) / 60)}
                  m · 자정 암구호 자동 교체
                </span>
              </div>
              <div className="font-mono text-[11px] text-slate-600">
                실행 누적: 잠복 수색 {status?.patrol_scheduler?.persistence_runs ?? 0}회 · 출구 순찰{" "}
                {status?.patrol_scheduler?.egress_runs ?? 0}회 · 암구호 자동 교체{" "}
                {status?.patrol_scheduler?.guardhouse_auto_rotations ?? 0}회
                {status?.patrol_scheduler?.recent_log?.length > 0 && (
                  <span>
                    {" "}
                    | 최근:{" "}
                    {
                      status.patrol_scheduler.recent_log[
                        status.patrol_scheduler.recent_log.length - 1
                      ]
                    }
                  </span>
                )}
              </div>
            </div>
            <button
              type="button"
              onClick={() => runAction("24시간 자율 순찰 즉시 실행", "/api/patrol/run-now")}
              disabled={Boolean(busyAction)}
              className="shrink-0 rounded-lg bg-emerald-700 px-3.5 py-2 text-xs font-bold text-white hover:bg-emerald-800 disabled:opacity-50"
            >
              지금 즉시 순찰 실행
            </button>
          </div>
        </section>

        {/* One-Click Vaccine Control Bar */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
          <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-base font-bold text-slate-900">원클릭 면역 제어판 (샌드박스 실전 연동)</h2>
              <p className="mt-0.5 text-xs text-slate-500">
                모든 스캔·모의공격·SIGSTOP/Kill 차단은 격리망(sme-sandbox-net) 내부에서만 안전하게 실행됩니다.
              </p>
            </div>
            <span
              title="PC 개인 바이러스는 Windows Defender(무료 백신)가 막고, SME Immune System은 회사 전체 NAS 도면·회계 백업과 공유폴더 침입 차단을 맡습니다."
              className="inline-flex items-center gap-1 text-xs text-slate-500"
            >
              <HelpCircle className="h-3.5 w-3.5 text-slate-400" />
              무료 백신과 함께 쓰면 효과가 극대화됩니다
            </span>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <button
              onClick={() =>
                runAction("핵심 폴더 가치 분류", "/api/triage/run", {
                  industry,
                  core_assets: coreAssets,
                  max_disk_mb: Number(maxDiskMb),
                })
              }
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-slate-900 px-4 py-3 text-sm font-semibold text-white transition hover:bg-slate-800 disabled:opacity-50"
            >
              <FolderLock className="h-4 w-4" />
              1. 핵심 폴더 재분류
            </button>
            <button
              onClick={() => runAction("불변 금고 Pull 백업", "/api/vault/pull-backup")}
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-emerald-700 disabled:opacity-50"
            >
              <HardDrive className="h-4 w-4" />
              2. 불변 금고 Pull 백업
            </button>
            <button
              onClick={() =>
                runAction("사내망 Red/Blue 예방 점검", "/api/red-blue/run", {
                  auto_remediate: false,
                  live_sandbox: true,
                })
              }
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:opacity-50"
            >
              <Radar className="h-4 w-4" />
              3. 사내망 예방 점검
            </button>
            <button
              onClick={() => runAction("랜섬웨어 차단 모의훈련", "/api/sandbox/simulate-attack")}
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-rose-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-rose-700 disabled:opacity-50"
            >
              <Zap className="h-4 w-4" />
              4. 랜섬웨어 차단 훈련
            </button>
            <button
              onClick={() =>
                runAction("AI 스파이 함정 훈련", "/api/sandbox/simulate-ai-spy", {
                  mode: "honeytoken",
                })
              }
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-amber-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-amber-700 disabled:opacity-50"
            >
              <KeyRound className="h-4 w-4" />
              5. AI 스파이 함정(Read-Honeytoken) 훈련
            </button>
            <button
              onClick={() =>
                runAction("AI 스파이 대량유출 훈련", "/api/sandbox/simulate-ai-spy", {
                  mode: "mass_read",
                })
              }
              disabled={Boolean(busyAction)}
              className="flex items-center justify-center gap-2 rounded-xl bg-purple-700 px-4 py-3 text-sm font-semibold text-white transition hover:bg-purple-800 disabled:opacity-50"
            >
              <ShieldAlert className="h-4 w-4" />
              5-2. AI 스파이 대량유출 훈련
            </button>
          </div>

          {/* NAS-Side Emergency SMB Cut Control */}
          <div className="mt-4 flex flex-col gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="flex items-center gap-2 text-sm font-bold text-slate-800">
                <Scissors className="h-4 w-4 text-rose-600" />
                NAS 공유폴더 긴급 차단 (SMB 세션 끊기)
              </div>
              <p className="mt-0.5 text-xs text-slate-500">
                직원 PC가 랜섬웨어에 걸려 NAS 공유폴더를 암호화하려 할 때, NAS 서버 쪽에서 연결을 즉시 끊어 확산을 막습니다.
              </p>
              {lastSmbLog && (
                <p className="mt-1 font-mono text-xs text-slate-600">
                  최근 기록: {lastSmbLog.detail}
                </p>
              )}
            </div>
            <div className="flex shrink-0 gap-2">
              <button
                onClick={() =>
                  runAction("SMB 차단 미리보기", "/api/nas/quarantine-smb", {
                    share_name: "share",
                    dry_run: true,
                  })
                }
                disabled={Boolean(busyAction)}
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
              >
                안전 미리보기 (DRY-RUN)
              </button>
              <button
                onClick={() =>
                  runAction("NAS 공유폴더 긴급 차단", "/api/nas/quarantine-smb", {
                    share_name: "share",
                    dry_run: false,
                  })
                }
                disabled={Boolean(busyAction)}
                className="rounded-lg bg-rose-600 px-3 py-2 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
              >
                샌드박스 즉시 차단 실행
              </button>
            </div>
          </div>
        </section>

        {/* Module 4: 3-Line Non-Expert Translated Reports & Playbook Buttons */}
        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-bold text-slate-900">
              대표님용 3줄 번역 보안 리포트 (모듈 4)
            </h2>
            <span className="text-xs text-slate-500">
              Pydantic 구조화 출력 · 오프라인 시 정적 한국어 폴백 보장
            </span>
          </div>

          {!status?.reports?.length ? (
            <div className="rounded-2xl border border-dashed border-slate-300 bg-white p-8 text-center text-sm text-slate-500">
              지휘통제실 자동 점검이 완료되면 3줄 요약 리포트가 이곳에 즉시 표시됩니다.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {[...status.reports].reverse().map((rpt) => (
                <article
                  key={rpt.report_id}
                  className={`rounded-2xl border p-5 shadow-xs ${
                    SEVERITY_STYLES[rpt.severity] || SEVERITY_STYLES.info
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <h3 className="text-base font-bold text-slate-900">{rpt.headline}</h3>
                    <span className="shrink-0 rounded-full bg-white/80 px-2.5 py-0.5 text-xs font-semibold uppercase text-slate-600 ring-1 ring-slate-200">
                      {rpt.generated_by}
                    </span>
                  </div>
                  <dl className="mt-3 space-y-2 text-sm">
                    <div>
                      <dt className="font-semibold text-slate-700">1. 무슨 일인지</dt>
                      <dd className="text-slate-600">{rpt.what_happened_ko}</dd>
                    </div>
                    <div>
                      <dt className="font-semibold text-slate-700">2. 방치 시 사업 피해</dt>
                      <dd className="text-slate-600">{rpt.business_impact_ko}</dd>
                    </div>
                    <div>
                      <dt className="font-semibold text-slate-700">3. 현재 시스템 조치 상태</dt>
                      <dd className="font-medium text-emerald-800">{rpt.current_status_ko}</dd>
                    </div>
                  </dl>
                  <div className="mt-4 flex flex-wrap gap-2">
                    {rpt.recommended_playbooks.map((btn, idx) => (
                      <button
                        key={`${rpt.report_id}-${idx}`}
                        onClick={() => {
                          if (btn.action === "verify_challenge_and_resume") {
                            guardhouseSectionRef.current?.scrollIntoView({ behavior: "smooth" });
                            setToast("상단 '위병소 수하 & 일일 암구호' 카드에서 오늘의 답어를 입력해 주세요.");
                            return;
                          }
                          runAction(btn.label_ko, "/api/playbooks/execute", {
                            action: btn.action,
                            report_id: rpt.report_id,
                          });
                        }}
                        disabled={Boolean(busyAction)}
                        title={btn.description_ko}
                        className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                          btn.action === "auto_remediate_hole" ||
                          btn.action === "terminate_and_recover"
                            ? "bg-slate-900 text-white hover:bg-slate-800"
                            : btn.action === "verify_challenge_and_resume"
                              ? "bg-indigo-600 text-white hover:bg-indigo-700"
                              : btn.action === "rollback_remediation"
                                ? "bg-rose-50 text-rose-700 ring-1 ring-rose-300 hover:bg-rose-100"
                                : "bg-white text-slate-700 ring-1 ring-slate-300 hover:bg-slate-50"
                        }`}
                      >
                        <Wrench className="h-3.5 w-3.5" />
                        {btn.label_ko}
                      </button>
                    ))}
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        {/* Module 1: Business Value Triage & Knapsack Allocation */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            <div>
              <h2 className="text-lg font-bold text-slate-900">
                사업 가치 기반 폴더 분류 & Pull 금고 배분 (모듈 1)
              </h2>
              <p className="text-xs text-slate-500">
                파일 본문은 0바이트만 읽고 폴더명·확장자·냉동기간 메타데이터만으로 5대 기준 자동 평가
              </p>
            </div>
            <button
              onClick={() => runAction("대표님 1분 확인 확정", "/api/triage/confirm")}
              disabled={Boolean(busyAction) || !status?.tiers?.length}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
            >
              <CheckCircle2 className="h-4 w-4" />
              현재 분류 확정 (금고·데몬 동기화)
            </button>
          </div>

          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 text-xs uppercase text-slate-500">
                <tr>
                  <th className="py-2.5 pr-4">폴더 경로</th>
                  <th className="py-2.5 pr-4">등급</th>
                  <th className="py-2.5 pr-4">종합 점수</th>
                  <th className="py-2.5 pr-4">용량 / 냉동일</th>
                  <th className="py-2.5 pr-4">Pull 금고</th>
                  <th className="py-2.5">감시 감도</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(status?.tiers || []).map((t) => {
                  const badge = TIER_BADGES[t.tier] || TIER_BADGES[3];
                  return (
                    <tr key={t.folder_path} className="hover:bg-slate-50/70">
                      <td className="py-3 pr-4">
                        <div className="font-semibold text-slate-900">{t.folder_path}</div>
                        <div className="text-xs text-slate-500">{t.rationale_ko}</div>
                      </td>
                      <td className="py-3 pr-4">
                        <span
                          className={`inline-block rounded-full border px-2.5 py-0.5 text-xs font-semibold ${badge.cls}`}
                        >
                          {badge.label}
                        </span>
                      </td>
                      <td className="py-3 pr-4 font-bold text-slate-800">{t.composite_score}점</td>
                      <td className="py-3 pr-4 text-xs text-slate-600">
                        {formatMB(t.total_size_bytes)} / {t.oldest_mtime_days}일
                      </td>
                      <td className="py-3 pr-4">
                        {t.backup_included ? (
                          <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700">
                            <Lock className="h-3.5 w-3.5" /> 포함
                          </span>
                        ) : (
                          <span className="text-xs text-slate-400">제외</span>
                        )}
                      </td>
                      <td className="py-3 text-xs font-semibold uppercase text-slate-700">
                        {t.monitoring_sensitivity}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>

        {/* Module 2: Auto-Discovered Assets & OT Guardrail */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
          <h2 className="text-lg font-bold text-slate-900">
            사내망 자동 탐지 자산 & OT 설비 가드레일 (모듈 2)
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            수동 자산 지도(JSON) 없이 자동 식별 · Modbus 502 설비는 코드 레벨에서 능동 공격 원천 차단
          </p>
          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {(status?.assets || []).map((a) => (
              <div
                key={a.asset_id}
                className={`rounded-xl border p-4 ${
                  a.is_ot_device
                    ? "border-sky-300 bg-sky-50/60"
                    : "border-slate-200 bg-slate-50/40"
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-bold text-slate-900">{a.hostname}</span>
                  <Cpu className="h-4 w-4 text-slate-400" />
                </div>
                <div className="mt-1 font-mono text-xs text-slate-500">{a.ip_address}</div>
                <div className="mt-2 text-xs text-slate-700">
                  포트: {a.open_ports.length ? a.open_ports.join(", ") : "없음 (인바운드 은폐)"}
                </div>
                {a.is_ot_device && (
                  <div className="mt-2 rounded-lg bg-sky-100 px-2 py-1 text-xs font-semibold text-sky-900">
                    OT 보호 활성 (Passive Only)
                  </div>
                )}
              </div>
            ))}
            {!status?.assets?.length && (
              <div className="col-span-full text-sm text-slate-500">
                지휘통제실 자동 탐색이 끝나면 사내망 자산이 자동으로 표시됩니다.
              </div>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
