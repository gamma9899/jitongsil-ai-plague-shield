import React, { useEffect, useState } from "react";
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

const INDUSTRY_PRESETS = [
  {
    label: "정밀금형·제조",
    industry: "정밀금형 제조업",
    coreAssets: "고객 납품용 CAD 도면(.dwg), ERP 회계/매출 DB 백업(.bak, .xlsx)",
  },
  {
    label: "설계·건축사무소",
    industry: "건축·설계 엔지니어링",
    coreAssets: "건축 CAD 도면(.dwg, .dxf), 시방서·계약서, 기성 정산 엑셀(.xlsx)",
  },
  {
    label: "유통·세무회계",
    industry: "도소매 유통·세무회계",
    coreAssets: "거래처 매출원장(.xlsx), 세무신고 장부, ERP DB 백업(.bak)",
  },
];

function formatMB(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function App() {
  const [status, setStatus] = useState(null);
  const [busyAction, setBusyAction] = useState("");
  const [toast, setToast] = useState("");
  const [industry, setIndustry] = useState("정밀금형 제조업");
  const [coreAssets, setCoreAssets] = useState(
    "고객 납품용 CAD 도면(.dwg), ERP 회계/매출 DB 백업(.bak, .xlsx)"
  );
  const [maxDiskMb, setMaxDiskMb] = useState(20);
  const [wizardOpen, setWizardOpen] = useState(false);

  async function fetchStatus() {
    try {
      const res = await fetch("/api/status");
      if (res.ok) {
        const data = await res.json();
        setStatus(data);
        if (data.tier_policy_count === 0) {
          setWizardOpen(true);
        }
      }
    } catch {
      setToast("백엔드 API 연결 대기 중입니다.");
    }
  }

  useEffect(() => {
    fetchStatus();
  }, []);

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

  async function runOneClickSetupWizard() {
    setBusyAction("1분 초기 설정 및 금고 백업");
    setToast("");
    try {
      await postJson("/api/triage/run", {
        industry,
        core_assets: coreAssets,
        max_disk_mb: Number(maxDiskMb),
      });
      await postJson("/api/triage/confirm");
      const backupRes = await postJson("/api/vault/pull-backup");
      setToast(
        `1분 설정 완료! 핵심 폴더 ${backupRes.pulled_folders?.length ?? 0}개를 불변 금고에 안전하게 백업했습니다.`
      );
      setWizardOpen(false);
      await fetchStatus();
    } catch (err) {
      setToast(`초기 설정 오류: ${err.message}`);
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
  const notice = status?.last_remediation_notice;
  const lastSmbLog = status?.smb_quarantine_log?.[status.smb_quarantine_log.length - 1];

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
                <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-white/80">
                  <span>SME Immune System</span>
                  <span>•</span>
                  <span>무료 백신(Windows Defender) 옆에 두는 중소기업 전용 금고·경비원</span>
                </div>
                <h1 className="mt-1 text-2xl font-bold tracking-tight md:text-3xl">
                  {status?.shield_headline_ko || "시스템 상태를 확인하는 중입니다..."}
                </h1>
                <p className="mt-1.5 text-sm text-white/85">
                  실시간 차단 100% 초경량 룰 처리 · 파일 본문 AI 전송 0바이트 · 공장 설비(OT) 보호 가드레일 활성
                </p>
              </div>
            </div>
            <div className="flex flex-wrap gap-2 self-start">
              <button
                onClick={() => setWizardOpen((v) => !v)}
                disabled={Boolean(busyAction)}
                className="inline-flex items-center gap-2 rounded-xl bg-white px-4 py-2.5 text-sm font-bold text-emerald-900 shadow-xs transition hover:bg-emerald-50"
              >
                <Sparkles className="h-4 w-4 text-emerald-600" />
                1분 초보자 설정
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
              <div className="text-xs text-white/75">샌드박스 격리 노드</div>
              <div className="mt-1 text-2xl font-bold">
                {status?.sandbox_containers?.length ?? 0} / 4 정상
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

        {/* 1-Minute Setup Wizard for Non-IT Owners */}
        {wizardOpen && (
          <section className="rounded-2xl border-2 border-emerald-300 bg-white p-6 shadow-sm">
            <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
              <div>
                <div className="inline-flex items-center gap-1.5 rounded-full bg-emerald-100 px-3 py-0.5 text-xs font-bold text-emerald-800">
                  <Sparkles className="h-3.5 w-3.5" />
                  IT 지식 없이 1분 만에 끝내는 초기 설정
                </div>
                <h2 className="mt-2 text-lg font-bold text-slate-900">
                  우리 회사 업종만 고르면, 중요한 파일만 골라 해커가 못 닿는 금고에 넣어둡니다
                </h2>
                <p className="text-xs text-slate-500">
                  파일 내용은 단 1글자도 AI에게 보내지 않고 폴더·파일명 정보만 보고 자동 선별합니다.
                </p>
              </div>
              <button
                onClick={() => setWizardOpen(false)}
                className="self-start text-xs font-medium text-slate-400 hover:text-slate-600"
              >
                접기
              </button>
            </div>

            <div className="mt-4 flex flex-wrap gap-2">
              {INDUSTRY_PRESETS.map((preset) => (
                <button
                  key={preset.label}
                  onClick={() => {
                    setIndustry(preset.industry);
                    setCoreAssets(preset.coreAssets);
                  }}
                  className={`rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
                    industry === preset.industry
                      ? "border-emerald-600 bg-emerald-50 text-emerald-900"
                      : "border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100"
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>

            <div className="mt-4 flex flex-col gap-3 md:flex-row md:items-center md:justify-between rounded-xl bg-slate-50 p-4">
              <div className="text-xs text-slate-600">
                <div>
                  선택 업종: <strong className="text-slate-900">{industry}</strong>
                </div>
                <div className="mt-0.5">
                  핵심 보호 대상: <strong className="text-slate-900">{coreAssets}</strong>
                </div>
              </div>
              <button
                onClick={runOneClickSetupWizard}
                disabled={Boolean(busyAction)}
                className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-emerald-600 px-5 py-3 text-sm font-bold text-white shadow-xs transition hover:bg-emerald-700 disabled:opacity-50"
              >
                <CheckCircle2 className="h-4 w-4" />
                {busyAction === "1분 초기 설정 및 금고 백업"
                  ? "자동 분류 및 금고 백업 중..."
                  : "핵심 파일 찾고 불변 금고에 바로 백업하기"}
              </button>
            </div>
          </section>
        )}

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

        {/* One-Click Vaccine Control Bar */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
          <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-base font-bold text-slate-900">원클릭 면역 제어판 (샌드박스 실전 연동)</h2>
              <p className="mt-0.5 text-xs text-slate-500">
                모든 스캔·모의공격·SIGKILL 차단은 격리망(sme-sandbox-net) 내부에서만 안전하게 실행됩니다.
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

          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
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
              1. 핵심 폴더 자동 분류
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
              아직 생성된 보안 리포트가 없습니다. 위에서 <strong>[3. 사내망 예방 점검]</strong> 또는{" "}
              <strong>[4. 랜섬웨어 차단 훈련]</strong>을 눌러 실시간 3줄 번역 리포트를 확인하세요.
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
                        onClick={() =>
                          runAction(btn.label_ko, "/api/playbooks/execute", {
                            action: btn.action,
                            report_id: rpt.report_id,
                          })
                        }
                        disabled={Boolean(busyAction)}
                        title={btn.description_ko}
                        className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                          btn.action === "auto_remediate_hole" ||
                          btn.action === "terminate_and_recover"
                            ? "bg-slate-900 text-white hover:bg-slate-800"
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
                파일 본문은 0바이트만 읽고 폴더명·확장자·냉동기간 메타데이터만으로 5대 기준 평가
              </p>
            </div>
            <button
              onClick={() => runAction("대표님 1분 확인 확정", "/api/triage/confirm")}
              disabled={Boolean(busyAction) || !status?.tiers?.length}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
            >
              <CheckCircle2 className="h-4 w-4" />
              대표 1분 확인 확정 (금고·데몬 동기화)
            </button>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-3 rounded-xl bg-slate-50 p-3.5 md:grid-cols-3">
            <label className="text-xs font-medium text-slate-600">
              업종 (1줄 입력)
              <input
                value={industry}
                onChange={(e) => setIndustry(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900"
              />
            </label>
            <label className="text-xs font-medium text-slate-600">
              핵심 자산 설명
              <input
                value={coreAssets}
                onChange={(e) => setCoreAssets(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900"
              />
            </label>
            <label className="text-xs font-medium text-slate-600">
              금고 디스크 예산 (MB)
              <input
                type="number"
                value={maxDiskMb}
                onChange={(e) => setMaxDiskMb(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900"
              />
            </label>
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
                [3. 사내망 예방 점검]을 실행하면 공유기 내부 자산이 자동으로 표시됩니다.
              </div>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
