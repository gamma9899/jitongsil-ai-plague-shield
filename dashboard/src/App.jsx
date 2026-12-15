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
  Activity,
  AlertTriangle,
  Database,
  Server,
  LogOut,
  Swords,
  Network,
  ExternalLink,
} from "lucide-react";
import { UI_TEXT, formatFolderDisplay, getInitialLang } from "./i18n";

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

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n >= 1024 * 1024 * 1024) {
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  if (n >= 1024 * 1024) {
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }
  return `${Math.max(0, Math.round(n / 1024))} KB`;
}

export default function App() {
  const [lang, setLang] = useState(getInitialLang);
  const [status, setStatus] = useState(null);
  const [activeTab, setActiveTab] = useState("command");
  const [busyAction, setBusyAction] = useState("");
  const [toast, setToast] = useState("");
  const [industry, setIndustry] = useState("");
  const [coreAssets, setCoreAssets] = useState("");
  const [maxDiskMb, setMaxDiskMb] = useState(20);
  const [overrideOpen, setOverrideOpen] = useState(false);
  const [showAnswer, setShowAnswer] = useState(false);
  const [revealedResponse, setRevealedResponse] = useState("");
  const [revealBusy, setRevealBusy] = useState(false);
  const [challengeAnswers, setChallengeAnswers] = useState({});
  const [authChecked, setAuthChecked] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [useTokenLogin, setUseTokenLogin] = useState(false);
  const [pinInput, setPinInput] = useState("");
  const [tokenInput, setTokenInput] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState("");
  const didAutoBootstrapRef = useRef(false);
  const guardhouseSectionRef = useRef(null);

  const t = UI_TEXT[lang] || UI_TEXT.en;

  useEffect(() => {
    document.title = t.pageTitle;
    document.documentElement.lang = lang;
  }, [lang, t.pageTitle]);

  async function postJson(url, body = null) {
    const res = await fetch(url, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { detail: text };
      }
    }
    if (res.status === 401) {
      setAuthenticated(false);
      setStatus(null);
      setShowAnswer(false);
      setRevealedResponse("");
    }
    if (!res.ok) {
      throw new Error((data && data.detail) || text || `HTTP ${res.status}`);
    }
    return data;
  }

  async function fetchStatus(overrideLang = null) {
    const activeLang = overrideLang || lang;
    try {
      const res = await fetch(`/api/status?lang=${encodeURIComponent(activeLang)}`, {
        credentials: "include",
      });
      if (res.status === 401) {
        setAuthenticated(false);
        setStatus(null);
        setShowAnswer(false);
        setRevealedResponse("");
        return null;
      }
      if (res.ok) {
        const data = await res.json();
        setStatus(data);
        return data;
      }
    } catch {
      setToast((UI_TEXT[activeLang] || UI_TEXT.en).toastWaitingApi);
    }
    return null;
  }

  async function initCommandCenter(activeLang = lang) {
    const data = await fetchStatus(activeLang);
    if (!data) return;
    if (!data.bootstrap_completed && !didAutoBootstrapRef.current) {
      didAutoBootstrapRef.current = true;
      setBusyAction((UI_TEXT[activeLang] || UI_TEXT.en).ccBadge);
      try {
        const bootRes = await postJson("/api/command-center/bootstrap", {});
        setToast(
          activeLang === "en"
            ? (UI_TEXT[activeLang] || UI_TEXT.en).toastBootstrapDone
            : bootRes.message_ko || (UI_TEXT[activeLang] || UI_TEXT.en).toastBootstrapDone
        );
        await fetchStatus(activeLang);
      } catch (err) {
        setToast(`${(UI_TEXT[activeLang] || UI_TEXT.en).toastBootstrapPending}${err.message}`);
      } finally {
        setBusyAction("");
      }
    }
  }

  function handleLanguageSwitch(nextLang) {
    if (nextLang === lang) return;
    setLang(nextLang);
    setShowAnswer(false);
    setRevealedResponse("");
    try {
      window.localStorage.setItem("sme_ui_lang", nextLang);
    } catch {
      // Ignore storage access restrictions
    }
    if (authenticated) {
      fetchStatus(nextLang);
    }
  }

  useEffect(() => {
    let active = true;
    async function checkSessionAndBoot() {
      try {
        const sessRes = await fetch("/api/auth/session", { credentials: "include" });
        if (sessRes.ok) {
          const sess = await sessRes.json();
          if (active) {
            setAuthenticated(Boolean(sess.authenticated));
            setAuthChecked(true);
          }
          if (sess.authenticated && active) {
            await initCommandCenter(lang);
          }
          return;
        }
      } catch {
        // Ignore network errors while waiting for server
      }
      if (active) {
        setAuthenticated(false);
        setAuthChecked(true);
      }
    }
    checkSessionAndBoot();
    return () => {
      active = false;
    };
  }, []);

  async function handleLogin(e) {
    e.preventDefault();
    setAuthError("");
    setAuthBusy(true);
    try {
      const payload = useTokenLogin ? { token: tokenInput.trim() } : { pin: pinInput.trim() };
      const res = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (res.status === 429) {
        const errData = await res.json().catch(() => ({}));
        const detail = errData?.detail;
        const secs = typeof detail === "object" && detail?.retry_after_seconds ? detail.retry_after_seconds : 60;
        setAuthError(t.authRateLimited(secs));
        return;
      }
      if (!res.ok) {
        setAuthError(t.authInvalid);
        return;
      }
      setAuthenticated(true);
      setPinInput("");
      setTokenInput("");
      setAuthError("");
      await initCommandCenter(lang);
    } catch {
      setAuthError(t.authNetworkErr);
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleLogout() {
    try {
      await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "include",
      });
    } catch {
      // Proceed cleanly even if connection dropped
    }
    setAuthenticated(false);
    setStatus(null);
    setShowAnswer(false);
    setRevealedResponse("");
    setToast(t.authLockedToast);
  }

  async function handleToggleGuardhouseReveal() {
    if (showAnswer) {
      setShowAnswer(false);
      setRevealedResponse("");
      return;
    }
    setRevealBusy(true);
    try {
      const data = await postJson("/api/guardhouse/reveal-response", { lang });
      const word = data?.guardhouse_brief?.response_word || "";
      setRevealedResponse(word);
      setShowAnswer(true);
    } catch (err) {
      setToast(`Error: ${err.message}`);
    } finally {
      setRevealBusy(false);
    }
  }

  async function runAction(label, url, body = null) {
    setBusyAction(label);
    setToast("");
    if (url.includes("/guardhouse/rotate")) {
      setShowAnswer(false);
      setRevealedResponse("");
    }
    try {
      const data = await postJson(url, body);
      setToast(data.message_ko || data.summary_ko || `${label} OK`);
      await fetchStatus(lang);
    } catch (err) {
      setToast(`Error: ${err.message}`);
    } finally {
      setBusyAction("");
    }
  }

  async function copyStaffNotice(text) {
    try {
      await navigator.clipboard.writeText(text);
      setToast(t.toastClipboardOk);
    } catch {
      setToast(t.toastClipboardErr);
    }
  }

  const isWarning = status?.shield_status === "warning";
  const profile = status?.adaptive_profile;
  const notice = status?.last_remediation_notice;
  const lastSmbLog = status?.smb_quarantine_log?.[status.smb_quarantine_log.length - 1];
  const guardhouseBrief = status?.guardhouse_brief;
  const activeChallenges = status?.active_challenges || [];
  const healthDash = status?.health_dashboard;
  const storageDiag = status?.storage_diagnosis;
  const simulateNoNas = Boolean(status?.simulate_no_nas_mode ?? storageDiag?.simulate_no_nas);
  const healthAttentionCount = (healthDash?.warning_count || 0) + (healthDash?.error_count || 0);
  const decepticonBench = status?.decepticon_benchmark;
  const modbusFw = status?.modbus_firewall_status;
  const reconSummary = status?.recon_summary;
  const activeDrops = status?.active_iptables_drops || [];

  if (!authChecked || !authenticated) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-100">
        <header className="border-b border-slate-800 bg-gradient-to-r from-emerald-900 to-teal-900">
          <div className="mx-auto flex max-w-4xl flex-wrap items-center justify-between gap-4 px-6 py-5">
            <div className="flex items-center gap-3">
              <div className="rounded-xl bg-white/10 p-2.5 backdrop-blur">
                <ShieldCheck className="h-7 w-7 text-emerald-300" />
              </div>
              <div>
                <div className="text-xs font-bold uppercase tracking-wider text-emerald-200">
                  {t.heroBrand}
                </div>
                <div className="text-sm font-medium text-white/90">{t.heroTagline}</div>
              </div>
            </div>
            <div
              className="inline-flex rounded-xl bg-black/30 p-1 text-xs font-bold"
              role="group"
              aria-label="Language switch"
            >
              <button
                type="button"
                onClick={() => handleLanguageSwitch("en")}
                className={`rounded-lg px-2.5 py-1.5 transition ${
                  lang === "en" ? "bg-white text-slate-900 shadow-xs" : "text-white/80 hover:text-white"
                }`}
              >
                EN
              </button>
              <button
                type="button"
                onClick={() => handleLanguageSwitch("ko")}
                className={`rounded-lg px-2.5 py-1.5 transition ${
                  lang === "ko" ? "bg-white text-slate-900 shadow-xs" : "text-white/80 hover:text-white"
                }`}
              >
                한국어
              </button>
            </div>
          </div>
        </header>

        <main className="mx-auto max-w-lg px-6 py-12">
          <section className="rounded-2xl border border-slate-800 bg-slate-900 p-7 shadow-xl">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-3 py-1 text-[11px] font-bold tracking-wide text-emerald-300 ring-1 ring-emerald-500/30">
              <Lock className="h-3.5 w-3.5" />
              {t.authBadge}
            </span>
            <h1 className="mt-4 text-2xl font-bold text-white">{t.authTitle}</h1>
            <p className="mt-2 text-sm leading-relaxed text-slate-300">{t.authSubtitle}</p>

            {authError && (
              <div className="mt-4 rounded-xl border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-xs font-semibold text-rose-200">
                {authError}
              </div>
            )}

            <form onSubmit={handleLogin} className="mt-5 space-y-4">
              {!useTokenLogin ? (
                <label className="block text-xs font-semibold text-slate-300">
                  {t.authPinLabel}
                  <input
                    id="commander-pin-input"
                    type="password"
                    inputMode="numeric"
                    autoComplete="off"
                    value={pinInput}
                    onChange={(e) => setPinInput(e.target.value)}
                    placeholder={t.authPinPlaceholder}
                    className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm tracking-widest text-white placeholder-slate-500 focus:border-emerald-400 focus:outline-none"
                  />
                </label>
              ) : (
                <label className="block text-xs font-semibold text-slate-300">
                  {t.authTokenLabel}
                  <input
                    id="commander-token-input"
                    type="password"
                    autoComplete="off"
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    placeholder={t.authTokenPlaceholder}
                    className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-xs text-white placeholder-slate-500 focus:border-emerald-400 focus:outline-none"
                  />
                </label>
              )}

              <button
                id="commander-login-submit"
                type="submit"
                disabled={authBusy || !authChecked}
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-3 text-sm font-bold text-white shadow-xs transition hover:bg-emerald-500 disabled:opacity-50"
              >
                <KeyRound className="h-4 w-4" />
                {authBusy ? t.authLoggingIn : t.authLoginBtn}
              </button>

              <div className="text-center">
                <button
                  type="button"
                  onClick={() => {
                    setUseTokenLogin((v) => !v);
                    setAuthError("");
                  }}
                  className="text-xs font-semibold text-emerald-300 hover:underline"
                >
                  {useTokenLogin ? t.authTokenToggleHide : t.authTokenToggleShow}
                </button>
              </div>
            </form>

            <div className="mt-6 rounded-xl border border-slate-800 bg-slate-950/80 p-4 text-xs leading-relaxed text-slate-400">
              <div className="font-bold text-slate-200">{t.authHintTitle}</div>
              <div className="mt-1 font-mono text-[11px] text-slate-400">{t.authHintBody}</div>
            </div>
          </section>
        </main>
      </div>
    );
  }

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
                  <span>{t.heroBrand}</span>
                  <span>•</span>
                  <span>{t.heroTagline}</span>
                </div>
                <h1 className="mt-1 text-2xl font-bold tracking-tight md:text-3xl">
                  {status?.shield_headline_ko || t.heroLoadingHeadline}
                </h1>
                <p className="mt-1.5 text-sm text-white/85">{t.heroSubline}</p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 self-start">
              {/* Bilingual Switcher */}
              <div
                className="inline-flex rounded-xl bg-black/20 p-1 text-xs font-bold backdrop-blur"
                role="group"
                aria-label="Language switch"
              >
                <button
                  type="button"
                  onClick={() => handleLanguageSwitch("en")}
                  className={`rounded-lg px-2.5 py-1.5 transition ${
                    lang === "en" ? "bg-white text-slate-900 shadow-xs" : "text-white/85 hover:text-white"
                  }`}
                >
                  EN
                </button>
                <button
                  type="button"
                  onClick={() => handleLanguageSwitch("ko")}
                  className={`rounded-lg px-2.5 py-1.5 transition ${
                    lang === "ko" ? "bg-white text-slate-900 shadow-xs" : "text-white/85 hover:text-white"
                  }`}
                >
                  한국어
                </button>
              </div>
              <button
                onClick={() => runAction(t.reanalyzeBtn, "/api/command-center/bootstrap", {})}
                disabled={Boolean(busyAction)}
                className="inline-flex items-center gap-2 rounded-xl bg-white px-4 py-2.5 text-sm font-bold text-emerald-900 shadow-xs transition hover:bg-emerald-50 disabled:opacity-50"
              >
                <Sparkles className="h-4 w-4 text-emerald-600" />
                {t.reanalyzeBtn}
              </button>
              <button
                onClick={() => fetchStatus(lang)}
                disabled={Boolean(busyAction)}
                className="inline-flex items-center gap-2 rounded-xl bg-white/15 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-white/25"
              >
                <RefreshCw className={`h-4 w-4 ${busyAction ? "animate-spin" : ""}`} />
                {t.refreshBtn}
              </button>
              <button
                type="button"
                onClick={handleLogout}
                className="inline-flex items-center gap-1.5 rounded-xl border border-white/25 bg-black/20 px-3.5 py-2.5 text-xs font-semibold text-white/95 transition hover:bg-black/35"
              >
                <LogOut className="h-3.5 w-3.5" />
                {t.authLogoutBtn}
              </button>
            </div>
          </div>

          {/* 4 Summary Tiles */}
          <div className="mt-6 grid grid-cols-2 gap-3 md:grid-cols-4">
            <div className="rounded-xl bg-white/12 p-3.5 backdrop-blur">
              <div className="text-xs text-white/75">{t.tileTier1Label}</div>
              <div className="mt-1 text-2xl font-bold">
                {status?.tier1_count ?? 0}
                {t.countItemsSuffix}
              </div>
            </div>
            <div className="rounded-xl bg-white/12 p-3.5 backdrop-blur">
              <div className="text-xs text-white/75">{t.tileVaultLabel}</div>
              <div className="mt-1 text-2xl font-bold">
                {status?.vault_snapshot_count ?? 0}
                {t.countSnapSuffix}
              </div>
            </div>
            <div className="rounded-xl bg-white/12 p-3.5 backdrop-blur">
              <div className="text-xs text-white/75">{t.tileScenariosLabel}</div>
              <div className="mt-1 text-2xl font-bold">
                {profile?.tailored_scenarios?.length ?? 0}
                {t.tileScenariosUnit}
              </div>
            </div>
            <div className="rounded-xl bg-white/12 p-3.5 backdrop-blur">
              <div className="text-xs text-white/75">{t.tileLlmLabel}</div>
              <div className="mt-1 text-lg font-bold">
                {status?.llm_stats?.total_calls ?? 0}
                {t.tileLlmUnit} ({((status?.llm_stats?.total_prompt_bytes ?? 0) / 1024).toFixed(1)} KB)
              </div>
            </div>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-6 pt-6">
        {/* 2-Tab Navigation Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-2 shadow-xs">
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => setActiveTab("command")}
              className={`inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-sm font-bold transition ${
                activeTab === "command"
                  ? "bg-emerald-700 text-white shadow-xs"
                  : "text-slate-600 hover:bg-slate-100"
              }`}
            >
              <ShieldCheck className="h-4 w-4" />
              {t.tabCommand}
            </button>
            <button
              onClick={() => setActiveTab("health")}
              className={`inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-sm font-bold transition ${
                activeTab === "health"
                  ? "bg-slate-900 text-white shadow-xs"
                  : "text-slate-700 hover:bg-slate-100"
              }`}
            >
              <Activity className="h-4 w-4" />
              {t.tabHealth}
              {healthAttentionCount > 0 ? (
                <span className="rounded-full bg-amber-400 px-2 py-0.5 text-xs font-extrabold text-slate-950">
                  {t.tabBadgeAttention(healthAttentionCount)}
                </span>
              ) : (
                <span className="rounded-full bg-emerald-500/20 px-2 py-0.5 text-xs font-bold text-emerald-700">
                  {t.tabBadgeHealthy}
                </span>
              )}
            </button>
          </div>
          {busyAction && (
            <span className="inline-flex items-center gap-1.5 px-3 text-xs font-semibold text-emerald-700">
              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              {busyAction}
              {t.busyProgressSuffix}
            </span>
          )}
        </div>

        {toast && (
          <div className="flex items-center justify-between rounded-xl border border-teal-200 bg-teal-50 px-4 py-3 text-sm font-medium text-teal-900">
            <span>{toast}</span>
            <button onClick={() => setToast("")} className="text-xs text-teal-700 underline">
              {t.toastClose}
            </button>
          </div>
        )}

        {activeTab === "command" && (
          <>
            {/* Command Center Zero-Click Adaptive Profiling & Tailored Strategy Card */}
            <section className="rounded-2xl border-2 border-emerald-300 bg-white p-6 shadow-xs">
              <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-100 px-3 py-0.5 text-xs font-bold text-emerald-800">
                      <Sparkles className="h-3.5 w-3.5" />
                      {t.ccBadge}
                    </span>
                    {profile && (
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ${
                          profile.source === "user_overridden"
                            ? "bg-indigo-100 text-indigo-800"
                            : "bg-teal-100 text-teal-800"
                        }`}
                      >
                        {profile.source === "user_overridden" ? t.ccUserOverridden : t.ccAutoProfiled}
                      </span>
                    )}
                  </div>
                  <h2 className="text-xl font-bold text-slate-900">
                    {profile ? `${t.ccHeadingPrefix}${profile.inferred_industry}` : t.ccHeadingLoading}
                  </h2>
                  <p className="text-sm text-slate-600">
                    {profile?.summary_ko || t.ccSummaryFallback}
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
                          {t.ccOtLockPrefix}
                          {ot}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="flex shrink-0 flex-col gap-2">
                  <button
                    onClick={() => runAction(t.ccStartBackupBtn, "/api/vault/pull-backup")}
                    disabled={Boolean(busyAction)}
                    className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-bold text-white shadow-xs transition hover:bg-emerald-700 disabled:opacity-50"
                  >
                    <HardDrive className="h-4 w-4" />
                    {t.ccStartBackupBtn}
                  </button>
                  <button
                    onClick={() => setOverrideOpen((v) => !v)}
                    className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                  >
                    <SlidersHorizontal className="h-3.5 w-3.5" />
                    {overrideOpen ? t.ccOverrideOpen : t.ccOverrideClosed}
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

              {/* Optional Free-Text Override Drawer */}
              {overrideOpen && (
                <div className="mt-4 rounded-xl border border-slate-200 bg-slate-50 p-4">
                  <div className="text-xs font-semibold text-slate-700">{t.ccOverrideHint}</div>
                  <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-3">
                    <label className="text-xs font-medium text-slate-600">
                      {t.ccInputIndustry}
                      <input
                        value={industry}
                        onChange={(e) => setIndustry(e.target.value)}
                        placeholder={t.ccPlaceholderIndustry}
                        className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
                      />
                    </label>
                    <label className="text-xs font-medium text-slate-600">
                      {t.ccInputCoreAssets}
                      <input
                        value={coreAssets}
                        onChange={(e) => setCoreAssets(e.target.value)}
                        placeholder={t.ccPlaceholderCoreAssets}
                        className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
                      />
                    </label>
                    <label className="text-xs font-medium text-slate-600">
                      {t.ccInputBudget}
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
                        runAction(t.ccApplyOverrideBtn, "/api/command-center/bootstrap", {
                          industry,
                          core_assets: coreAssets,
                          max_disk_mb: Number(maxDiskMb),
                        })
                      }
                      disabled={Boolean(busyAction)}
                      className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                    >
                      {t.ccApplyOverrideBtn}
                    </button>
                    <button
                      onClick={() => {
                        setIndustry("");
                        setCoreAssets("");
                        runAction(t.ccClearOverrideBtn, "/api/command-center/bootstrap", {
                          max_disk_mb: Number(maxDiskMb),
                        });
                      }}
                      disabled={Boolean(busyAction)}
                      className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                    >
                      {t.ccClearOverrideBtn}
                    </button>
                  </div>
                </div>
              )}
            </section>

            {/* Blue Remediation Notice Card */}
            {notice && (
              <section className="rounded-2xl border-2 border-amber-300 bg-amber-50/70 p-5 shadow-xs">
                <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
                  <div className="space-y-2">
                    <div className="inline-flex items-center gap-1.5 rounded-full bg-amber-200/80 px-3 py-0.5 text-xs font-bold text-amber-950">
                      {t.noticeBadge}
                    </div>
                    <h3 className="text-base font-bold text-slate-900">
                      {t.noticeNewPassPrefix}
                      {notice.username}
                      {t.noticeNewPassMid}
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
                      {t.noticeCopyBtn}
                    </button>
                    <button
                      onClick={() =>
                        runAction(t.noticeRollbackBtn, "/api/playbooks/execute", {
                          action: "rollback_remediation",
                        })
                      }
                      disabled={Boolean(busyAction)}
                      className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-rose-300 bg-white px-4 py-2.5 text-xs font-bold text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      {t.noticeRollbackBtn}
                    </button>
                  </div>
                </div>
              </section>
            )}

            {/* Military-Doctrine Guardhouse Challenge-Response */}
            <section
              ref={guardhouseSectionRef}
              className="rounded-2xl border-2 border-indigo-200 bg-white p-5 shadow-xs"
            >
              <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                <div>
                  <div className="inline-flex items-center gap-1.5 rounded-full bg-indigo-100 px-3 py-0.5 text-xs font-bold text-indigo-800">
                    <KeyRound className="h-3.5 w-3.5" />
                    {t.ghBadge}
                  </div>
                  <h2 className="mt-1.5 text-base font-bold text-slate-900">{t.ghHeading}</h2>
                  <p className="mt-0.5 text-xs text-slate-500">{t.ghSubline}</p>
                  <p className="mt-1.5 rounded-lg border border-indigo-200 bg-indigo-50/80 px-2.5 py-1.5 text-[11px] font-medium text-indigo-900">
                    {status?.guardhouse_out_of_band_warning_ko || t.ghOobFallback}
                  </p>
                </div>
                {guardhouseBrief && (
                  <div className="flex flex-wrap items-center gap-2 rounded-xl border border-indigo-100 bg-indigo-50/70 px-3.5 py-2.5 text-xs">
                    <span className="font-semibold text-indigo-900">
                      [{guardhouseBrief.date_key}] {t.ghDateChallenge}{" "}
                      <code className="rounded bg-white px-2 py-0.5 font-mono font-bold text-indigo-700 ring-1 ring-indigo-200">
                        {guardhouseBrief.challenge_word}
                      </code>
                    </span>
                    <span className="font-semibold text-indigo-900">
                      {t.ghDateResponse}{" "}
                      <code className="rounded bg-white px-2 py-0.5 font-mono font-bold text-emerald-700 ring-1 ring-indigo-200">
                        {showAnswer ? (revealedResponse || "••••••") : "••••••"}
                      </code>
                    </span>
                    <button
                      type="button"
                      onClick={handleToggleGuardhouseReveal}
                      disabled={revealBusy || Boolean(busyAction)}
                      className="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-white px-2.5 py-1 font-semibold text-indigo-800 hover:bg-indigo-100 disabled:opacity-50"
                    >
                      {showAnswer ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                      {revealBusy ? t.ghRevealing : showAnswer ? t.ghHideAnswer : t.ghRevealAnswer}
                    </button>
                    {showAnswer && revealedResponse && (
                      <span className="rounded-md bg-emerald-100 px-2 py-0.5 text-[11px] font-semibold text-emerald-800">
                        {t.ghRevealAuditNote}
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={() => runAction(t.ghRotateBtn, "/api/guardhouse/rotate", {})}
                      disabled={Boolean(busyAction)}
                      className="rounded-lg bg-indigo-700 px-2.5 py-1 font-semibold text-white hover:bg-indigo-800 disabled:opacity-50"
                    >
                      {t.ghRotateBtn}
                    </button>
                  </div>
                )}
              </div>

              {activeChallenges.length > 0 ? (
                <div className="mt-4 space-y-3">
                  {[...activeChallenges].reverse().map((ch) => {
                    const statusBadge =
                      ch.status === "passed"
                        ? { label: t.ghStatusPassed, cls: "bg-emerald-100 text-emerald-800" }
                        : ch.status === "locked_out"
                          ? { label: t.ghStatusLocked, cls: "bg-rose-100 text-rose-800" }
                          : {
                              label: t.ghStatusPending(ch.attempts, ch.max_attempts),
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
                              {t.ghPromptLeft}
                              <strong className="font-mono text-indigo-800">{ch.challenge_word}</strong>
                              {t.ghPromptRight}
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
                                placeholder={t.ghInputPlaceholder}
                                className="w-40 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                              />
                              <button
                                type="button"
                                onClick={() =>
                                  runAction(t.ghSubmitBtn, "/api/guardhouse/verify", {
                                    challenge_id: ch.challenge_id,
                                    answer: challengeAnswers[ch.challenge_id] ?? "",
                                  })
                                }
                                disabled={Boolean(busyAction)}
                                className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-bold text-white hover:bg-slate-800 disabled:opacity-50"
                              >
                                {t.ghSubmitBtn}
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
                  {t.ghIdleBanner}
                </div>
              )}
            </section>

            {/* Counter-AI & Anti-APT War Room */}
            <section className="rounded-2xl border-2 border-slate-300 bg-white p-5 shadow-xs">
              <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
                <div>
                  <div className="inline-flex items-center gap-1.5 rounded-full bg-slate-900 px-3 py-0.5 text-xs font-bold text-white">
                    <Crosshair className="h-3.5 w-3.5 text-amber-400" />
                    {t.caBadge}
                  </div>
                  <h2 className="mt-1.5 text-base font-bold text-slate-900">{t.caHeading}</h2>
                  <p className="mt-0.5 text-xs text-slate-500">{t.caSubline}</p>
                </div>
                <span className="shrink-0 rounded-lg bg-slate-100 px-3 py-1.5 font-mono text-xs font-semibold text-slate-700">
                  {t.caWatermarkBadge(status?.watermark_registry_count ?? 2)}
                </span>
              </div>

              {/* 6 Counter-AI / Anti-APT Drill Buttons */}
              <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                <button
                  type="button"
                  onClick={() =>
                    runAction(t.caBtnHoneyCred, "/api/sandbox/simulate-ai-spy", {
                      mode: "honey_cred",
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-rose-700 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-rose-800 disabled:opacity-50"
                >
                  <Lock className="h-3.5 w-3.5" />
                  {t.caBtnHoneyCred}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    runAction(t.caBtnStealthRead, "/api/sandbox/simulate-ai-spy", {
                      mode: "stealth_read",
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-amber-700 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-amber-800 disabled:opacity-50"
                >
                  <ShieldAlert className="h-3.5 w-3.5" />
                  {t.caBtnStealthRead}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    runAction(t.caBtnTarpit, "/api/sandbox/simulate-ai-spy", {
                      mode: "tarpit",
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-indigo-700 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-indigo-800 disabled:opacity-50"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {t.caBtnTarpit}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    runAction(t.caBtnPersistence, "/api/sandbox/simulate-ai-spy", {
                      mode: "persistence_implant",
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-slate-800 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-slate-900 disabled:opacity-50"
                >
                  <Radar className="h-3.5 w-3.5" />
                  {t.caBtnPersistence}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    runAction(t.caBtnEgress, "/api/sandbox/simulate-ai-spy", {
                      mode: "c2_beacon",
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-teal-700 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-teal-800 disabled:opacity-50"
                >
                  <Zap className="h-3.5 w-3.5" />
                  {t.caBtnEgress}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    runAction(t.caBtnWatermark, "/api/sandbox/simulate-ai-spy", {
                      mode: "watermark_leak",
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-fuchsia-700 px-3.5 py-2.5 text-xs font-bold text-white hover:bg-fuchsia-800 disabled:opacity-50"
                >
                  <Scissors className="h-3.5 w-3.5" />
                  {t.caBtnWatermark}
                </button>
              </div>

              {/* 4 Live Counter-AI / Anti-APT Telemetry Cards */}
              <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5">
                  <div className="text-xs font-bold text-slate-800">{t.caPanel1Title}</div>
                  {status?.intent_profiles?.length > 0 ? (
                    <ul className="mt-2 space-y-1.5 text-xs">
                      {status.intent_profiles.slice(-4).map((prof) => (
                        <li
                          key={prof.actor_key}
                          className="flex items-center justify-between rounded-lg bg-white px-2.5 py-1.5 ring-1 ring-slate-200"
                        >
                          <span className="font-mono text-[11px] text-slate-700">
                            {prof.actor_key} ({prof.steps.length}
                            {t.caPanel1StepsSuffix})
                          </span>
                          <span
                            className={`rounded-full px-2 py-0.5 text-[11px] font-bold ${
                              prof.threshold_exceeded
                                ? "bg-rose-100 text-rose-800"
                                : "bg-slate-100 text-slate-700"
                            }`}
                          >
                            {prof.cumulative_score}
                            {t.caPanel1ScoreUnit}
                          </span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-1.5 text-[11px] text-slate-500">{t.caPanel1Empty}</p>
                  )}
                </div>

                <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5">
                  <div className="text-xs font-bold text-slate-800">{t.caPanel2Title}</div>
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
                              {t.caPanel2Stats(ts.requests_trapped, ts.estimated_tokens_burned)}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="mt-1.5 text-[11px] text-slate-500">{t.caPanel2Empty}</p>
                  )}
                </div>

                <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-slate-800">{t.caPanel3Title}</span>
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        onClick={() => runAction(t.caBtnSweep, "/api/persistence/sweep")}
                        disabled={Boolean(busyAction)}
                        className="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-100"
                      >
                        {t.caBtnSweep}
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          runAction(t.caBtnRemoveImplant, "/api/persistence/remove-implant")
                        }
                        disabled={Boolean(busyAction)}
                        className="rounded bg-slate-900 px-2 py-0.5 text-[11px] font-semibold text-white hover:bg-slate-800"
                      >
                        {t.caBtnRemoveImplant}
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
                    <p className="mt-1.5 text-[11px] text-slate-500">{t.caPanel3Empty}</p>
                  )}
                </div>

                <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-slate-800">{t.caPanel4Title}</span>
                    <button
                      type="button"
                      onClick={() => runAction(t.caBtnInspectEgress, "/api/egress/inspect")}
                      disabled={Boolean(busyAction)}
                      className="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-100"
                    >
                      {t.caBtnInspectEgress}
                    </button>
                  </div>
                  <div className="mt-2 space-y-1 text-[11px]">
                    {status?.egress_blocklist?.length > 0 && (
                      <div className="font-mono text-rose-700">
                        {t.caBlockedPrefix}
                        {status.egress_blocklist.join(", ")}
                      </div>
                    )}
                    {status?.egress_observations?.length > 0 ? (
                      status.egress_observations.slice(-3).map((obs, idx) => (
                        <div key={idx} className="text-slate-700">
                          • {obs.detail_ko}
                        </div>
                      ))
                    ) : (
                      <p className="text-slate-500">{t.caPanel4Empty}</p>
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
                      {status?.patrol_scheduler?.running ? t.patrolRunning : t.patrolIdle}
                    </span>
                    <span className="text-xs font-bold text-slate-800">
                      {t.patrolScheduleSpec(
                        Math.round(
                          (status?.patrol_scheduler?.persistence_interval_seconds ?? 86400) / 3600
                        ),
                        Math.round((status?.patrol_scheduler?.egress_interval_seconds ?? 300) / 60)
                      )}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-600">
                    {t.patrolStatsLine(
                      status?.patrol_scheduler?.persistence_runs ?? 0,
                      status?.patrol_scheduler?.egress_runs ?? 0,
                      status?.patrol_scheduler?.guardhouse_auto_rotations ?? 0,
                      status?.patrol_scheduler?.recent_log?.length
                        ? status.patrol_scheduler.recent_log[
                            status.patrol_scheduler.recent_log.length - 1
                          ]
                        : ""
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => runAction(t.patrolRunNowBtn, "/api/patrol/run-now")}
                  disabled={Boolean(busyAction)}
                  className="shrink-0 rounded-lg bg-emerald-700 px-3.5 py-2 text-xs font-bold text-white hover:bg-emerald-800 disabled:opacity-50"
                >
                  {t.patrolRunNowBtn}
                </button>
              </div>
            </section>

            {/* One-Click Vaccine Control Bar */}
            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <h2 className="text-base font-bold text-slate-900">{t.cpTitle}</h2>
                  <p className="mt-0.5 text-xs text-slate-500">{t.cpSubline}</p>
                </div>
                <span title={t.cpAvTitle} className="inline-flex items-center gap-1 text-xs text-slate-500">
                  <HelpCircle className="h-3.5 w-3.5 text-slate-400" />
                  {t.cpAvHint}
                </span>
              </div>

              <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                <button
                  onClick={() =>
                    runAction(t.cpBtn1, "/api/triage/run", {
                      industry,
                      core_assets: coreAssets,
                      max_disk_mb: Number(maxDiskMb),
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-slate-900 px-4 py-3 text-sm font-semibold text-white transition hover:bg-slate-800 disabled:opacity-50"
                >
                  <FolderLock className="h-4 w-4" />
                  {t.cpBtn1}
                </button>
                <button
                  onClick={() => runAction(t.cpBtn2, "/api/vault/pull-backup")}
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-emerald-700 disabled:opacity-50"
                >
                  <HardDrive className="h-4 w-4" />
                  {t.cpBtn2}
                </button>
                <button
                  onClick={() =>
                    runAction(t.cpBtn3, "/api/red-blue/run", {
                      auto_remediate: false,
                      live_sandbox: true,
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:opacity-50"
                >
                  <Radar className="h-4 w-4" />
                  {t.cpBtn3}
                </button>
                <button
                  onClick={() => runAction(t.cpBtn4, "/api/sandbox/simulate-attack")}
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-rose-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-rose-700 disabled:opacity-50"
                >
                  <Zap className="h-4 w-4" />
                  {t.cpBtn4}
                </button>
                <button
                  onClick={() =>
                    runAction(t.cpBtn5, "/api/sandbox/simulate-ai-spy", {
                      mode: "honeytoken",
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-amber-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-amber-700 disabled:opacity-50"
                >
                  <KeyRound className="h-4 w-4" />
                  {t.cpBtn5}
                </button>
                <button
                  onClick={() =>
                    runAction(t.cpBtn5b, "/api/sandbox/simulate-ai-spy", {
                      mode: "mass_read",
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className="flex items-center justify-center gap-2 rounded-xl bg-purple-700 px-4 py-3 text-sm font-semibold text-white transition hover:bg-purple-800 disabled:opacity-50"
                >
                  <ShieldAlert className="h-4 w-4" />
                  {t.cpBtn5b}
                </button>
              </div>

              {/* NAS-Side Emergency SMB Cut Control */}
              <div className="mt-4 flex flex-col gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <div className="flex items-center gap-2 text-sm font-bold text-slate-800">
                    <Scissors className="h-4 w-4 text-rose-600" />
                    {t.smbTitle}
                  </div>
                  <p className="mt-0.5 text-xs text-slate-500">{t.smbSubline}</p>
                  {lastSmbLog && (
                    <p className="mt-1 font-mono text-xs text-slate-600">
                      {t.smbLatestPrefix}
                      {lastSmbLog.detail}
                    </p>
                  )}
                </div>
                <div className="flex shrink-0 gap-2">
                  <button
                    onClick={() =>
                      runAction(t.smbDryBtn, "/api/nas/quarantine-smb", {
                        share_name: "share",
                        dry_run: true,
                      })
                    }
                    disabled={Boolean(busyAction)}
                    className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                  >
                    {t.smbDryBtn}
                  </button>
                  <button
                    onClick={() =>
                      runAction(t.smbExecBtn, "/api/nas/quarantine-smb", {
                        share_name: "share",
                        dry_run: false,
                      })
                    }
                    disabled={Boolean(busyAction)}
                    className="rounded-lg bg-rose-600 px-3 py-2 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
                  >
                    {t.smbExecBtn}
                  </button>
                </div>
              </div>
            </section>

            {/* Module 4: 3-Line Translated Reports & Playbook Buttons */}
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-bold text-slate-900">{t.repTitle}</h2>
                <span className="text-xs text-slate-500">{t.repSubline}</span>
              </div>

              {!status?.reports?.length ? (
                <div className="rounded-2xl border border-dashed border-slate-300 bg-white p-8 text-center text-sm text-slate-500">
                  {t.repEmpty}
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
                          <dt className="font-semibold text-slate-700">{t.repLine1}</dt>
                          <dd className="text-slate-600">{rpt.what_happened_ko}</dd>
                        </div>
                        <div>
                          <dt className="font-semibold text-slate-700">{t.repLine2}</dt>
                          <dd className="text-slate-600">{rpt.business_impact_ko}</dd>
                        </div>
                        <div>
                          <dt className="font-semibold text-slate-700">{t.repLine3}</dt>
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
                                setToast(t.repChallengePrompt);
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

            {/* Module 1: Business Value Triage */}
            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                <div>
                  <h2 className="text-lg font-bold text-slate-900">{t.triageTitle}</h2>
                  <p className="text-xs text-slate-500">{t.triageSubline}</p>
                </div>
                <button
                  onClick={() => runAction(t.triageConfirmBtn, "/api/triage/confirm")}
                  disabled={Boolean(busyAction) || !status?.tiers?.length}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  <CheckCircle2 className="h-4 w-4" />
                  {t.triageConfirmBtn}
                </button>
              </div>

              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-200 text-xs uppercase text-slate-500">
                    <tr>
                      <th className="py-2.5 pr-4">{t.triageColFolder}</th>
                      <th className="py-2.5 pr-4">{t.triageColTier}</th>
                      <th className="py-2.5 pr-4">{t.triageColScore}</th>
                      <th className="py-2.5 pr-4">{t.triageColSizeAge}</th>
                      <th className="py-2.5 pr-4">{t.triageColVault}</th>
                      <th className="py-2.5">{t.triageColSens}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {(status?.tiers || []).map((tierRow) => {
                      const badge = t.tierBadges[tierRow.tier] || t.tierBadges[3];
                      return (
                        <tr key={tierRow.folder_path} className="hover:bg-slate-50/70">
                          <td className="py-3 pr-4">
                            <div className="font-semibold text-slate-900">
                              {formatFolderDisplay(tierRow.folder_path, lang)}
                            </div>
                            <div className="text-xs text-slate-500">{tierRow.rationale_ko}</div>
                          </td>
                          <td className="py-3 pr-4">
                            <span
                              className={`inline-block rounded-full border px-2.5 py-0.5 text-xs font-semibold ${badge.cls}`}
                            >
                              {badge.label}
                            </span>
                          </td>
                          <td className="py-3 pr-4 font-bold text-slate-800">
                            {tierRow.composite_score}
                            {t.triageScoreUnit}
                          </td>
                          <td className="py-3 pr-4 text-xs text-slate-600">
                            {formatMB(tierRow.total_size_bytes)} / {tierRow.oldest_mtime_days}
                            {t.triageDaysUnit}
                          </td>
                          <td className="py-3 pr-4">
                            {tierRow.backup_included ? (
                              <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700">
                                <Lock className="h-3.5 w-3.5" /> {t.triageIncluded}
                              </span>
                            ) : (
                              <span className="text-xs text-slate-400">{t.triageExcluded}</span>
                            )}
                          </td>
                          <td className="py-3 text-xs font-semibold uppercase text-slate-700">
                            {tierRow.monitoring_sensitivity}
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
              <h2 className="text-lg font-bold text-slate-900">{t.assetsTitle}</h2>
              <p className="mt-0.5 text-xs text-slate-500">{t.assetsSubline}</p>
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
                      {t.assetsPortsPrefix}
                      {a.open_ports.length ? a.open_ports.join(", ") : t.assetsNoPorts}
                    </div>
                    {a.is_ot_device && (
                      <div className="mt-2 rounded-lg bg-sky-100 px-2 py-1 text-xs font-semibold text-sky-900">
                        {t.assetsOtBadge}
                      </div>
                    )}
                  </div>
                ))}
                {!status?.assets?.length && (
                  <div className="col-span-full text-sm text-slate-500">{t.assetsEmpty}</div>
                )}
              </div>
            </section>

            {/* Counter-Decepticon v2 Hardening & Live 8-Vector Verification */}
            <section
              id="decepticon-benchmark-section"
              className="rounded-2xl border-2 border-slate-800 bg-slate-900 p-6 text-slate-100 shadow-sm"
            >
              <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-3 py-0.5 text-xs font-bold text-emerald-300 ring-1 ring-emerald-500/30">
                      <Swords className="h-3.5 w-3.5" />
                      {t.decBadge}
                    </span>
                    <a
                      href="https://github.com/BitterSecurity/Decepticon"
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 rounded-full bg-slate-800 px-2.5 py-0.5 text-[11px] font-semibold text-slate-300 ring-1 ring-slate-700 hover:text-white"
                    >
                      {t.decRefLink}
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  </div>
                  <h2 className="text-lg font-bold text-white">{t.decTitle}</h2>
                  <p className="max-w-3xl text-xs leading-relaxed text-slate-300">{t.decSubline}</p>
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-3">
                  {decepticonBench?.vectors?.length > 0 && (
                    <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/50 px-3.5 py-2 text-right">
                      <div className="text-[11px] font-semibold text-emerald-300">{t.decScoreLabel}</div>
                      <div className="text-lg font-extrabold text-white">
                        {decepticonBench.passed_vectors} / {decepticonBench.total_vectors}{" "}
                        <span className="text-xs font-bold text-emerald-300">
                          ({decepticonBench.pass_rate_pct}%)
                        </span>
                      </div>
                    </div>
                  )}
                  <button
                    id="run-decepticon-benchmark-btn"
                    type="button"
                    onClick={() => runAction(t.decRunBtn, "/api/decepticon/run-benchmark")}
                    disabled={Boolean(busyAction)}
                    className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-xs font-bold text-white shadow-xs transition hover:bg-emerald-500 disabled:opacity-50"
                  >
                    <Swords className="h-4 w-4" />
                    {busyAction === t.decRunBtn ? t.decRunningBtn : t.decRunBtn}
                  </button>
                </div>
              </div>

              {/* 4 Live Hardening Telemetry Cards */}
              <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400">
                    <span>{t.decKpiModbus}</span>
                    <Network className="h-3.5 w-3.5 text-sky-400" />
                  </div>
                  <div className="mt-1 text-sm font-bold text-white">
                    {modbusFw?.proxy_online ? t.decKpiModbusOnline : t.decKpiModbusOffline}
                  </div>
                  <div className="mt-1 text-[11px] text-slate-400">
                    {t.decKpiModbusSub(modbusFw?.allowed_reads ?? 0, modbusFw?.blocked_count ?? 0)}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400">
                    <span>{t.decKpiRecon}</span>
                    <Radar className="h-3.5 w-3.5 text-amber-400" />
                  </div>
                  <div className="mt-1 text-sm font-bold text-white">
                    {reconSummary?.total_hits ?? 0} hits
                  </div>
                  <div className="mt-1 text-[11px] text-slate-400">
                    {t.decKpiReconSub(
                      reconSummary?.total_hits ?? 0,
                      (reconSummary?.quarantined_ips || []).length
                    )}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400">
                    <span>{t.decKpiIptables}</span>
                    <Scissors className="h-3.5 w-3.5 text-rose-400" />
                  </div>
                  <div className="mt-1 text-sm font-bold text-white">
                    {activeDrops.length} DROP rules
                  </div>
                  <div className="mt-1 truncate text-[11px] text-slate-400" title={activeDrops.join(" | ")}>
                    {activeDrops.length ? activeDrops[0] : t.decKpiIptablesSub}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400">
                    <span>{t.decKpiWatcher}</span>
                    <Cpu className="h-3.5 w-3.5 text-emerald-400" />
                  </div>
                  <div className="mt-1 font-mono text-sm font-bold text-white">
                    {status?.watcher_backend || "watchdog_fallback"}
                  </div>
                  <div className="mt-1 text-[11px] text-slate-400">{t.decKpiWatcherSub}</div>
                </div>
              </div>

              {/* 8-Vector Red vs Blue Table */}
              {decepticonBench?.vectors?.length > 0 ? (
                <div className="mt-5 space-y-3">
                  <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/80">
                    <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
                      <thead className="bg-slate-900/90 text-[11px] uppercase tracking-wide text-slate-400">
                        <tr>
                          <th className="px-3.5 py-2.5">{t.decColVector}</th>
                          <th className="px-3.5 py-2.5">{t.decColBefore}</th>
                          <th className="px-3.5 py-2.5">{t.decColAfter}</th>
                          <th className="px-3.5 py-2.5 text-right">{t.decColResult}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/80">
                        {decepticonBench.vectors.map((vec) => (
                          <tr key={vec.vector_id} className="hover:bg-slate-900/50">
                            <td className="px-3.5 py-2.5 align-top">
                              <div className="font-bold text-white">
                                {lang === "ko" ? vec.attack_ko : vec.attack_en}
                              </div>
                              <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                                {vec.vector_id} · {vec.agent_role}
                              </div>
                            </td>
                            <td className="px-3.5 py-2.5 align-top text-slate-300">
                              <span className="inline-block rounded bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-rose-300">
                                {vec.v1_before_status}
                              </span>
                              <div className="mt-1 text-[11px] leading-relaxed text-slate-400">
                                {lang === "ko" ? vec.v1_before_ko : vec.v1_before_en}
                              </div>
                            </td>
                            <td className="px-3.5 py-2.5 align-top text-slate-200">
                              <span className="inline-block rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-300">
                                {vec.v2_after_status}
                              </span>
                              <div className="mt-1 text-[11px] leading-relaxed text-slate-300">
                                {lang === "ko" ? vec.v2_after_ko : vec.v2_after_en}
                              </div>
                            </td>
                            <td className="px-3.5 py-2.5 text-right align-top">
                              <span
                                className={`inline-flex items-center rounded-full px-2.5 py-0.5 font-mono text-[11px] font-bold ${
                                  vec.passed
                                    ? "bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40"
                                    : "bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/40"
                                }`}
                              >
                                {vec.passed ? "PASS" : "FAIL"}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-[11px] leading-relaxed text-slate-400">
                    <strong className="text-slate-200">{t.decNoteLabel}</strong>{" "}
                    {lang === "ko" ? decepticonBench.note_ko : decepticonBench.note_en}
                  </div>
                </div>
              ) : (
                <div className="mt-4 rounded-xl border border-dashed border-slate-700 bg-slate-950/50 p-4 text-xs text-slate-400">
                  {t.decNotRunYet}
                </div>
              )}
            </section>
          </>
        )}

        {activeTab === "health" && (
          <>
            {/* Top Operations Health Score Banner */}
            <section
              className={`rounded-2xl border-2 p-6 shadow-xs ${
                healthDash?.overall_status === "critical"
                  ? "border-rose-300 bg-rose-50/70"
                  : healthDash?.overall_status === "attention"
                    ? "border-amber-300 bg-amber-50/70"
                    : "border-emerald-300 bg-emerald-50/70"
              }`}
            >
              <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full px-3 py-0.5 text-xs font-bold ${
                        healthDash?.overall_status === "critical"
                          ? "bg-rose-200 text-rose-900"
                          : healthDash?.overall_status === "attention"
                            ? "bg-amber-200 text-amber-900"
                            : "bg-emerald-200 text-emerald-900"
                      }`}
                    >
                      <Activity className="h-3.5 w-3.5" />
                      {healthDash?.overall_status === "critical"
                        ? t.hcCritical
                        : healthDash?.overall_status === "attention"
                          ? t.hcAttention
                          : t.hcHealthy}
                    </span>
                    <span className="text-sm font-bold text-slate-800">
                      {t.hcSummaryCounts(
                        healthDash?.ok_count ?? 0,
                        healthDash?.warning_count ?? 0,
                        healthDash?.error_count ?? 0
                      )}
                    </span>
                  </div>
                  <h2 className="text-xl font-extrabold text-slate-900 md:text-2xl">
                    {t.hcScoreTitle(healthDash?.score ?? 0)}
                  </h2>
                  <p className="text-xs text-slate-600">{t.hcScoreDesc}</p>
                </div>

                <div className="flex flex-wrap gap-2 self-start">
                  <button
                    onClick={async () => {
                      await fetchStatus(lang);
                      setToast(t.toastHealthRefreshed);
                    }}
                    disabled={Boolean(busyAction)}
                    className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white px-4 py-2.5 text-sm font-bold text-slate-800 shadow-xs transition hover:bg-slate-100 disabled:opacity-50"
                  >
                    <RefreshCw className={`h-4 w-4 ${busyAction ? "animate-spin" : ""}`} />
                    {t.hcRefreshBtn}
                  </button>
                  <button
                    onClick={() => runAction(t.hcFixAllBtn, "/api/health-checks/fix-all", {})}
                    disabled={Boolean(busyAction)}
                    className="inline-flex items-center gap-2 rounded-xl bg-slate-900 px-4 py-2.5 text-sm font-bold text-white shadow-xs transition hover:bg-slate-800 disabled:opacity-50"
                  >
                    <Wrench className="h-4 w-4" />
                    {t.hcFixAllBtn}
                  </button>
                </div>
              </div>
            </section>

            {/* 10-Item Health Check & Per-Item 1-Click Control Grid */}
            <section className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-lg font-bold text-slate-900">{t.hcGridTitle}</h3>
                <span className="text-xs text-slate-500">{t.hcGridSubline}</span>
              </div>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                {(healthDash?.items || []).map((item) => {
                  const isErr = item.status === "error";
                  const isWarn = item.status === "warning";
                  return (
                    <div
                      key={item.check_id}
                      className={`flex flex-col justify-between rounded-2xl border bg-white p-5 shadow-xs ${
                        isErr
                          ? "border-rose-300"
                          : isWarn
                            ? "border-amber-300"
                            : "border-slate-200"
                      }`}
                    >
                      <div className="space-y-3">
                        <div className="flex items-start justify-between gap-2">
                          <div className="space-y-1">
                            <span className="inline-block rounded-md bg-slate-100 px-2 py-0.5 text-[11px] font-bold text-slate-600">
                              {item.category_ko}
                            </span>
                            <h4 className="text-base font-bold text-slate-900">{item.title_ko}</h4>
                          </div>
                          <span
                            className={`shrink-0 rounded-full px-2.5 py-1 text-xs font-bold ${
                              isErr
                                ? "bg-rose-100 text-rose-800"
                                : isWarn
                                  ? "bg-amber-100 text-amber-800"
                                  : "bg-emerald-100 text-emerald-800"
                            }`}
                          >
                            {item.status_label_ko}
                          </span>
                        </div>

                        <p className="text-sm font-medium text-slate-800">{item.summary_ko}</p>

                        <div className="rounded-xl border border-slate-100 bg-slate-50 p-3 text-xs leading-relaxed text-slate-600">
                          <span className="font-bold text-slate-800">{t.hcWhyLabel}</span>
                          {item.why_important_ko}
                        </div>
                      </div>

                      {item.fix_button_label_ko && (
                        <div className="mt-4 flex flex-col gap-2 border-t border-slate-100 pt-3 sm:flex-row sm:items-center sm:justify-between">
                          <span className="text-xs text-slate-500">{item.fix_description_ko}</span>
                          <button
                            onClick={() =>
                              runAction(
                                item.fix_button_label_ko || item.title_ko,
                                `/api/health-checks/${item.check_id}/fix`,
                                {}
                              )
                            }
                            disabled={Boolean(busyAction)}
                            title={item.fix_description_ko || ""}
                            className={`shrink-0 inline-flex items-center justify-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-bold transition disabled:opacity-50 ${
                              isErr
                                ? "bg-rose-600 text-white hover:bg-rose-700"
                                : isWarn
                                  ? "bg-amber-500 text-slate-950 hover:bg-amber-400"
                                  : "bg-slate-900 text-white hover:bg-slate-800"
                            }`}
                          >
                            <Wrench className="h-3.5 w-3.5" />
                            {item.fix_button_label_ko}
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>

            {/* NAS-less Alternative Safe-Zone & Storage Environment Advisor */}
            <section className="space-y-5 rounded-2xl border border-slate-200 bg-white p-6 shadow-xs">
              <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-full bg-indigo-100 px-3 py-0.5 text-xs font-bold text-indigo-800">
                      <Database className="h-3.5 w-3.5" />
                      {t.stBadge}
                    </span>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                        storageDiag?.mode === "pull_bunker_optimal"
                          ? "bg-emerald-100 text-emerald-800"
                          : storageDiag?.mode === "local_safe_zone_active"
                            ? "bg-teal-100 text-teal-800"
                            : "bg-amber-100 text-amber-800"
                      }`}
                    >
                      {storageDiag?.mode === "pull_bunker_optimal"
                        ? t.stModeOptimal
                        : storageDiag?.mode === "local_safe_zone_active"
                          ? t.stModeSafeZone
                          : t.stModeAdvised}
                    </span>
                    <span className="text-xs font-bold text-slate-700">
                      {t.stScoreLabel(storageDiag?.security_score ?? 0)}
                    </span>
                  </div>
                  <h3 className="text-lg font-extrabold text-slate-900">
                    {storageDiag?.headline_ko || t.stHeadlineFallback}
                  </h3>
                </div>

                <button
                  onClick={() =>
                    runAction("Storage mode toggle", "/api/storage/mode", {
                      simulate_no_nas: !simulateNoNas,
                    })
                  }
                  disabled={Boolean(busyAction)}
                  className={`shrink-0 inline-flex items-center gap-2 rounded-xl border px-4 py-2 text-xs font-bold transition disabled:opacity-50 ${
                    simulateNoNas
                      ? "border-amber-400 bg-amber-100 text-amber-950 hover:bg-amber-200"
                      : "border-slate-300 bg-slate-50 text-slate-700 hover:bg-slate-100"
                  }`}
                >
                  <SlidersHorizontal className="h-4 w-4" />
                  {t.stToggleLabel(simulateNoNas)}
                </button>
              </div>

              {storageDiag?.purchase_alert_required && (
                <div className="space-y-1.5 rounded-xl border-2 border-amber-300 bg-amber-50 p-4 text-sm text-amber-950">
                  <div className="flex items-center gap-2 font-bold text-amber-900">
                    <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
                    {t.stPurchaseAlertTitle}
                  </div>
                  <p className="text-xs leading-relaxed text-amber-900">{t.stPurchaseAlertBody}</p>
                </div>
              )}

              {!!storageDiag?.reasons_ko?.length && (
                <ul className="space-y-1 rounded-xl bg-slate-50 p-4 text-xs text-slate-700">
                  {storageDiag.reasons_ko.map((reason, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" />
                      <span>{reason}</span>
                    </li>
                  ))}
                </ul>
              )}

              {/* Local Safe-Zone Card */}
              {storageDiag?.safe_zone && (
                <div className="space-y-4 rounded-2xl border border-slate-200 bg-slate-50/70 p-5">
                  <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <FolderLock className="h-4 w-4 text-indigo-700" />
                        <span className="text-sm font-bold text-slate-900">{t.szTitle}</span>
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                            storageDiag.safe_zone.active
                              ? "bg-emerald-100 text-emerald-800"
                              : "bg-slate-200 text-slate-700"
                          }`}
                        >
                          {storageDiag.safe_zone.active ? t.szActiveBadge : t.szInactiveBadge}
                        </span>
                      </div>
                      <p className="mt-1 font-mono text-xs text-slate-500">
                        {t.szPathPrefix}
                        {storageDiag.safe_zone.root_path}
                      </p>
                    </div>

                    <div className="flex flex-wrap gap-2">
                      <button
                        onClick={() =>
                          runAction(t.szProvisionBtn, "/api/storage/provision-safe-zone", {})
                        }
                        disabled={Boolean(busyAction)}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-indigo-700 disabled:opacity-50"
                      >
                        <Lock className="h-3.5 w-3.5" />
                        {t.szProvisionBtn}
                      </button>
                      <button
                        onClick={() =>
                          runAction(t.szVerifyBtn, "/api/storage/verify-safe-zone", {})
                        }
                        disabled={Boolean(busyAction)}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-indigo-200 bg-white px-3.5 py-2 text-xs font-bold text-indigo-800 transition hover:bg-indigo-50 disabled:opacity-50"
                      >
                        <ShieldCheck className="h-3.5 w-3.5" />
                        {t.szVerifyBtn}
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3 text-xs md:grid-cols-5">
                    <div className="rounded-xl border border-slate-200 bg-white p-3">
                      <div className="text-slate-500">{t.szMetricSnapFiles}</div>
                      <div className="mt-1 font-bold text-slate-900">
                        {t.szMetricSnapFilesVal(
                          storageDiag.safe_zone.snapshot_count,
                          storageDiag.safe_zone.protected_file_count
                        )}
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-200 bg-white p-3">
                      <div className="text-slate-500">{t.szMetricSeal}</div>
                      <div className="mt-1 font-bold text-slate-900">
                        {t.szMetricSealVal(storageDiag.safe_zone.sealed_read_only)}
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-200 bg-white p-3">
                      <div className="text-slate-500">{t.szMetricSha}</div>
                      <div className="mt-1 font-bold text-slate-900">
                        {t.szMetricShaVal(storageDiag.safe_zone.integrity_verified)}
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-200 bg-white p-3">
                      <div className="text-slate-500">{t.szMetricProtectedSize}</div>
                      <div className="mt-1 font-bold text-slate-900">
                        {formatBytes(storageDiag.safe_zone.protected_bytes)}
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-200 bg-white p-3">
                      <div className="text-slate-500">{t.szMetricFreeSpace}</div>
                      <div className="mt-1 font-bold text-slate-900">
                        {formatBytes(storageDiag.free_space_bytes)}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
                    <span>{storageDiag.safe_zone.detail_ko}</span>
                    {storageDiag.safe_zone.manifest_sha256 && (
                      <span className="font-mono text-[11px] text-slate-500">
                        manifest: {storageDiag.safe_zone.manifest_sha256.slice(0, 16)}...
                      </span>
                    )}
                  </div>
                </div>
              )}

              {/* Budget-Tiered Hardware Purchase & Setup Guide */}
              <div className="space-y-3">
                <div className="flex items-center gap-2">
                  <Server className="h-4 w-4 text-slate-700" />
                  <h4 className="text-base font-bold text-slate-900">{t.hwSectionTitle}</h4>
                </div>
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                  {(storageDiag?.recommendations || []).map((rec) => (
                    <div
                      key={rec.tier_id}
                      className="flex flex-col justify-between space-y-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs"
                    >
                      <div className="space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="rounded-full bg-emerald-100 px-2.5 py-0.5 text-xs font-bold text-emerald-800">
                            {rec.budget_label_ko}
                          </span>
                          <span className="text-[11px] font-semibold text-slate-500">
                            {rec.security_level_ko}
                          </span>
                        </div>
                        <h5 className="text-sm font-extrabold text-slate-900">{rec.title_ko}</h5>
                        <p className="text-xs text-slate-600">{rec.hardware_spec_ko}</p>
                      </div>

                      <div className="space-y-1.5 rounded-xl bg-slate-50 p-3">
                        <div className="text-[11px] font-bold text-slate-700">
                          {t.hwSetupStepsTitle}
                        </div>
                        <ol className="list-inside list-decimal space-y-1 text-xs text-slate-600">
                          {(rec.setup_steps_ko || []).map((step, i) => (
                            <li key={i}>{step}</li>
                          ))}
                        </ol>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          </>
        )}
      </main>
    </div>
  );
}
