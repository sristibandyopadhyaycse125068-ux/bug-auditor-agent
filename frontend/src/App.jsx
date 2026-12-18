import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  Download,
  GitBranch,
  History,
  Lock,
  Play,
  Plus,
  ShieldCheck,
  Sparkles,
  Square,
} from "lucide-react";
import PipelineStepper from "./components/PipelineStepper";
import LogTerminal from "./components/LogTerminal";
import BugCard from "./components/BugCard";

const INITIAL_STAGES = [
  {
    stage_id: 1,
    name: "Repo Map & Env Setup",
    status: "pending",
    detail: "Waiting to start",
    metrics: {},
  },
  {
    stage_id: 2,
    name: "Bug Hunting & Fail-First Proof",
    status: "pending",
    detail: "Waiting for Stage 1",
    metrics: {},
  },
  {
    stage_id: 3,
    name: "Root-Cause & Patching",
    status: "pending",
    detail: "Waiting for verified reproduction",
    metrics: {},
  },
  {
    stage_id: 4,
    name: "Bi-Directional Verification & Critic",
    status: "pending",
    detail: "Waiting for candidate patch",
    metrics: {},
  },
];

const TECH_STACK = [
  "LangGraph",
  "Tree-sitter",
  "Semgrep",
  "Hypothesis",
  "coverage.py",
  "Docker",
  "unidiff",
];

export default function App() {
  const [health, setHealth] = useState(null);
  const [repoSource, setRepoSource] = useState("");
  const [branch, setBranch] = useState("");
  const [commitHash, setCommitHash] = useState("");
  const [maxBugs, setMaxBugs] = useState(2);
  const [runHypothesis, setRunHypothesis] = useState(true);

  const [auditId, setAuditId] = useState(null);
  const [auditStatus, setAuditStatus] = useState("idle");
  const [auditError, setAuditError] = useState("");
  const [stages, setStages] = useState(INITIAL_STAGES);
  const [logs, setLogs] = useState([]);
  const [bugs, setBugs] = useState([]);
  const [recentAudits, setRecentAudits] = useState([]);
  const [tokenUsage, setTokenUsage] = useState({
    total_tokens: 0,
    max_tokens: 300000,
    percent_used: 0,
    scout_tokens: 0,
    reasoning_tokens: 0,
    budget_exceeded: false,
  });

  const eventSourceRef = useRef(null);
  const repoInputRef = useRef(null);

  const fetchHealthAndHistory = async () => {
    try {
      const [hRes, aRes] = await Promise.all([
        fetch("/api/health"),
        fetch("/api/audits"),
      ]);
      if (hRes.ok) {
        const hData = await hRes.json();
        setHealth(hData);
        if (hData.max_session_tokens) {
          setTokenUsage((prev) =>
            prev.total_tokens === 0
              ? { ...prev, max_tokens: hData.max_session_tokens }
              : prev
          );
        }
      }
      if (aRes.ok) setRecentAudits(await aRes.json());
    } catch {
      // Backend may still be starting
    }
  };

  useEffect(() => {
    fetchHealthAndHistory();
    return () => {
      if (eventSourceRef.current) eventSourceRef.current.close();
    };
  }, []);

  const connectSSE = (id) => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
    }
    const es = new EventSource(`/api/audits/${id}/events`);
    eventSourceRef.current = es;

    es.addEventListener("stage", (ev) => {
      const data = JSON.parse(ev.data);
      setStages((prev) =>
        prev.map((s) =>
          s.stage_id === data.stage_id
            ? {
                ...s,
                status: data.status,
                detail: data.detail,
                metrics: Object.keys(data.metrics || {}).length ? data.metrics : s.metrics,
              }
            : s
        )
      );
    });

    es.addEventListener("log", (ev) => {
      const data = JSON.parse(ev.data);
      setLogs((prev) => [...prev, data]);
    });

    es.addEventListener("bug_verified", (ev) => {
      const data = JSON.parse(ev.data);
      setBugs((prev) => {
        if (prev.some((b) => b.bug_id === data.bug_id)) return prev;
        return [...prev, data];
      });
    });

    es.addEventListener("token_usage", (ev) => {
      const data = JSON.parse(ev.data);
      setTokenUsage(data);
    });

    es.addEventListener("complete", (ev) => {
      const data = JSON.parse(ev.data);
      setAuditStatus(data.status || "completed");
      setAuditError(data.error || "");
      if (Array.isArray(data.stages)) setStages(data.stages);
      if (Array.isArray(data.bugs)) setBugs(data.bugs);
      if (data.token_usage) setTokenUsage(data.token_usage);
      es.close();
      fetchHealthAndHistory();
    });

    es.onerror = () => {
      // Allow EventSource automatic retry while audit is active
    };
  };

  const handleStartAudit = async (e) => {
    e.preventDefault();
    if (!repoSource.trim()) return;

    setAuditError("");
    setStages(INITIAL_STAGES.map((s) => ({ ...s, metrics: {} })));
    setLogs([]);
    setBugs([]);
    setTokenUsage({
      total_tokens: 0,
      max_tokens: health?.max_session_tokens || 150000,
      percent_used: 0,
      scout_tokens: 0,
      reasoning_tokens: 0,
      budget_exceeded: false,
    });
    setAuditStatus("running");

    try {
      const resp = await fetch("/api/audits", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo_source: repoSource.trim(),
          branch: branch.trim() || null,
          commit_hash: commitHash.trim() || null,
          max_bugs: Number(maxBugs) || 2,
          run_hypothesis: runHypothesis,
        }),
      });
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new Error(err.detail || "Failed to start audit");
      }
      const data = await resp.json();
      setAuditId(data.audit_id);
      connectSSE(data.audit_id);
      document.getElementById("audit-console")?.scrollIntoView({ behavior: "smooth" });
    } catch (err) {
      setAuditStatus("failed");
      setAuditError(err.message || "Could not reach backend API");
    }
  };

  const handleCancelAudit = async () => {
    if (!auditId) return;
    await fetch(`/api/audits/${auditId}/cancel`, { method: "POST" }).catch(() => {});
  };

  const handleLoadPastAudit = async (id) => {
    try {
      const resp = await fetch(`/api/audits/${id}`);
      if (!resp.ok) return;
      const data = await resp.json();
      setAuditId(data.audit_id);
      setAuditStatus(data.status);
      setAuditError(data.error || "");
      setStages(data.stages || INITIAL_STAGES);
      setLogs(data.logs || []);
      setBugs(data.bugs || []);
      if (data.token_usage) setTokenUsage(data.token_usage);
      if (data.status === "running") {
        connectSSE(data.audit_id);
      }
    } catch {
      // Ignore transient fetch errors
    }
  };

  const focusRepoInput = () => {
    window.scrollTo({ top: 0, behavior: "smooth" });
    setTimeout(() => repoInputRef.current?.focus(), 250);
  };

  const isRunning = auditStatus === "running";

  return (
    <div className="min-h-screen flex flex-col text-[#1E1B3A]">
      {/* 1. Top Floating Navigation Bar */}
      <header className="sticky top-3 z-30 px-4 sm:px-6 pt-3">
        <div className="max-w-7xl mx-auto rounded-full bg-white/85 backdrop-blur-md border border-white/80 shadow-sm px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-3">
          {/* Brand Left */}
          <a href="#" className="flex items-center gap-2.5 text-[#1E1B3A] no-underline">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-full bg-[#1E1B3A] text-white">
              <Plus className="h-4 w-4 stroke-[2.5]" aria-hidden="true" />
            </span>
            <span className="font-display text-sm sm:text-base font-bold tracking-tight">
              BugAuditor AI
            </span>
          </a>

          {/* Center Nav Links */}
          <nav aria-label="Primary sections" className="hidden md:flex items-center gap-6 text-xs font-medium text-[#5B5777]">
            <a href="#how-it-works" className="hover:text-[#1E1B3A] transition-colors">
              How It Works
            </a>
            <a href="#guardrails" className="hover:text-[#1E1B3A] transition-colors">
              Guardrails
            </a>
            <a href="#audit-console" className="hover:text-[#1E1B3A] transition-colors">
              Audit Console
            </a>
            <a href="#verified-fixes" className="hover:text-[#1E1B3A] transition-colors">
              Verified Fixes
            </a>
          </nav>

          {/* Right: CTA */}
          <div className="flex items-center gap-2.5">
            {isRunning ? (
              <button
                type="button"
                onClick={handleCancelAudit}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-rose-600 hover:bg-rose-500 text-white transition-colors cursor-pointer"
              >
                <Square className="h-3.5 w-3.5" aria-hidden="true" />
                Cancel Audit
              </button>
            ) : (
              <button
                type="button"
                onClick={focusRepoInput}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#1E1B3A] hover:bg-[#252046] text-white transition-colors cursor-pointer"
              >
                Start Audit
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="max-w-7xl w-full mx-auto px-4 sm:px-6 pt-5 pb-16 space-y-12 flex-1">
        {/* 2. Full-Width Rounded Hero Banner */}
        <section
          aria-label="Repository Audit Launcher"
          className="relative overflow-hidden rounded-[28px] hero-atmospheric border border-white/70 shadow-sm px-5 sm:px-10 pt-12 pb-16 sm:pt-16 sm:pb-20 text-center"
        >
          {/* Abstract 3D Horizon Geometric Rings at Bottom */}
          <svg
            aria-hidden="true"
            viewBox="0 0 1200 280"
            className="pointer-events-none absolute inset-x-0 bottom-0 w-full h-44 sm:h-56 opacity-65"
            preserveAspectRatio="none"
          >
            <defs>
              <radialGradient id="horizonGlow" cx="50%" cy="100%" r="65%">
                <stop offset="0%" stopColor="#A9A2F6" stopOpacity="0.45" />
                <stop offset="60%" stopColor="#463C8D" stopOpacity="0.2" />
                <stop offset="100%" stopColor="#231C4B" stopOpacity="0" />
              </radialGradient>
            </defs>
            <rect width="1200" height="280" fill="url(#horizonGlow)" />
            <ellipse cx="600" cy="290" rx="560" ry="155" fill="none" stroke="#C5C2F9" strokeOpacity="0.32" strokeWidth="1.2" />
            <ellipse cx="600" cy="290" rx="430" ry="118" fill="none" stroke="#D5D2FC" strokeOpacity="0.38" strokeWidth="1.2" />
            <ellipse cx="600" cy="290" rx="300" ry="82" fill="none" stroke="#E5E3FE" strokeOpacity="0.45" strokeWidth="1.4" />
            <circle cx="290" cy="202" r="4" fill="#E5E3FE" fillOpacity="0.7" />
            <circle cx="910" cy="202" r="4" fill="#E5E3FE" fillOpacity="0.7" />
            <circle cx="600" cy="208" r="5" fill="#FFFFFF" fillOpacity="0.85" />
          </svg>

          <div className="relative z-10 max-w-3xl mx-auto space-y-5">
            <div className="inline-flex h-10 w-10 items-center justify-center rounded-2xl bg-white/75 backdrop-blur-sm border border-white text-[#1E1B3A] shadow-xs">
              <Plus className="h-5 w-5 stroke-[2.2]" aria-hidden="true" />
            </div>

            <h1 className="font-display text-3xl sm:text-5xl font-extrabold tracking-tight text-[#1E1B3A] leading-[1.08]">
              Where Code Gets Verified
            </h1>

            <p className="text-sm sm:text-base text-[#353057] max-w-2xl mx-auto leading-relaxed">
              An autonomous neuro-symbolic agent that discovers hidden bugs, proves them with
              failing tests, and delivers verified patches.
            </p>

            {/* Embedded Sleek Repo Input Pill Bar */}
            <form onSubmit={handleStartAudit} className="pt-3 space-y-3">
              <div className="rounded-3xl sm:rounded-full bg-white/95 backdrop-blur-md border border-white shadow-xl p-2 flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                <label htmlFor="repo-source" className="sr-only">
                  GitHub Repository URL or Local Folder Path
                </label>
                <input
                  ref={repoInputRef}
                  id="repo-source"
                  type="text"
                  required
                  value={repoSource}
                  onChange={(e) => setRepoSource(e.target.value)}
                  placeholder="Paste GitHub URL or local repo path (e.g. C:\projects\repo)..."
                  className="flex-1 bg-transparent px-4 py-2.5 text-sm text-[#1E1B3A] placeholder:text-[#8681A3] focus:outline-none min-w-0"
                />

                <div className="flex items-center gap-2 px-2 sm:px-0 border-t sm:border-t-0 sm:border-l border-[#EAE8F5] pt-2 sm:pt-0 sm:pl-2">
                  <GitBranch className="h-3.5 w-3.5 text-[#7A7599] shrink-0" aria-hidden="true" />
                  <label htmlFor="branch-input" className="sr-only">
                    Optional branch
                  </label>
                  <input
                    id="branch-input"
                    type="text"
                    value={branch}
                    onChange={(e) => setBranch(e.target.value)}
                    placeholder="branch"
                    className="w-24 bg-transparent py-1.5 text-xs text-[#1E1B3A] placeholder:text-[#9893B3] focus:outline-none"
                  />
                </div>

                <button
                  type="submit"
                  disabled={isRunning}
                  className="inline-flex items-center justify-center gap-2 px-6 py-3 rounded-full text-xs sm:text-sm font-semibold bg-[#1E1B3A] hover:bg-[#252046] disabled:opacity-60 text-white transition-colors cursor-pointer shrink-0"
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  {isRunning ? "Auditing..." : "Run Audit"}
                </button>
              </div>

              {/* Subtle Advanced Controls Row */}
              <div className="flex flex-wrap items-center justify-center gap-4 text-xs text-[#F1EFFC]">
                <label className="inline-flex items-center gap-1.5 bg-[#1E1B3A]/45 backdrop-blur-sm px-3 py-1 rounded-full">
                  <span>Commit:</span>
                  <input
                    type="text"
                    value={commitHash}
                    onChange={(e) => setCommitHash(e.target.value)}
                    placeholder="HEAD"
                    aria-label="Optional commit hash"
                    className="w-20 bg-transparent text-white placeholder:text-indigo-200/70 focus:outline-none font-mono text-[11px]"
                  />
                </label>

                <label className="inline-flex items-center gap-1.5 bg-[#1E1B3A]/45 backdrop-blur-sm px-3 py-1 rounded-full">
                  <span>Max Bugs:</span>
                  <select
                    value={maxBugs}
                    onChange={(e) => setMaxBugs(Number(e.target.value))}
                    className="bg-transparent text-white font-semibold focus:outline-none cursor-pointer"
                  >
                    {[1, 2, 3, 4, 5].map((n) => (
                      <option key={n} value={n} className="text-[#1E1B3A]">
                        {n}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="inline-flex items-center gap-1.5 bg-[#1E1B3A]/45 backdrop-blur-sm px-3 py-1 rounded-full cursor-pointer">
                  <input
                    type="checkbox"
                    checked={runHypothesis}
                    onChange={(e) => setRunHypothesis(e.target.checked)}
                    className="accent-indigo-300 rounded"
                  />
                  <span>Hypothesis Edge Fuzzing</span>
                </label>
              </div>
            </form>
          </div>
        </section>

        {/* System Readiness Alert */}
        {health && (!health.api_key_configured || (!health.docker_available && !health.local_fallback_enabled)) && (
          <div
            role="alert"
            className="rounded-2xl border border-amber-200 bg-amber-50/90 px-5 py-3.5 text-xs text-amber-900 flex items-start gap-3"
          >
            <AlertTriangle className="h-4 w-4 text-amber-600 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-0.5">
              {!health.docker_available && !health.local_fallback_enabled && (
                <p>
                  <strong>Docker daemon is offline.</strong> Start Docker Desktop before launching a
                  sandboxed audit (or set <code>ALLOW_LOCAL_SANDBOX_FALLBACK=true</code> in{" "}
                  <code>.env</code> for trusted local repos).
                </p>
              )}
              {!health.api_key_configured && (
                <p>
                  <strong>GOOGLE_API_KEY is not configured.</strong> Set your Gemini API key in{" "}
                  <code>.env</code> and restart the backend server.
                </p>
              )}
            </div>
          </div>
        )}

        {health && !health.docker_available && health.local_fallback_enabled && health.api_key_configured && (
          <div
            role="status"
            className="rounded-2xl border border-indigo-200 bg-[#EEF0FC] px-5 py-3 text-xs text-[#2B2654] flex items-center gap-2.5"
          >
            <ShieldCheck className="h-4 w-4 text-indigo-600 shrink-0" aria-hidden="true" />
            <span>
              <strong>Local Temp-Dir Fallback Active:</strong> Docker is offline, so audits will run
              in temporary isolated directories (<code>ALLOW_LOCAL_SANDBOX_FALLBACK=true</code>). Use
              Docker for untrusted third-party repositories.
            </span>
          </div>
        )}

        {/* 3. Editorial Split Intro Section */}
        <section
          id="how-it-works"
          className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center px-1"
        >
          <div className="lg:col-span-5 space-y-4">
            <h2 className="font-display text-2xl sm:text-4xl font-bold tracking-tight text-[#1E1B3A]">
              What is BugAuditor?
            </h2>
            <a
              href="#audit-console"
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1E1B3A] hover:bg-[#252046] text-white transition-colors"
            >
              View Pipeline
              <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          </div>
          <div className="lg:col-span-7">
            <p className="text-base sm:text-lg text-[#4D496B] leading-relaxed">
              BugAuditor maps unfamiliar repositories with Tree-sitter AST graphs and static triage,
              reproduces real crashes and wrong-spec flaws with fail-first tests, and proves every
              fix inside network-isolated Docker sandboxes before shipping a verified patch.
            </p>
          </div>
        </section>

        {/* 4. 3-Column Asymmetric Bento Feature Row */}
        <section id="guardrails" aria-label="Core Verification Guardrails" className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          {/* Card 1: Wide ~50% soft lavender gradient */}
          <div className="lg:col-span-6 rounded-[28px] bento-lavender border border-white/80 p-7 sm:p-8 flex items-center justify-between gap-6 relative overflow-hidden">
            <div className="space-y-2.5 max-w-sm relative z-10">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#4338CA]">
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                Mutation Gate
              </span>
              <h3 className="font-display text-2xl font-bold tracking-tight text-[#1E1B3A]">
                Bi-directional proof
              </h3>
              <p className="text-sm text-[#433F62] leading-relaxed">
                Every patch fails before the fix, passes after, and fails again when reverted—zero
                fake tests.
              </p>
            </div>

            {/* Subtle 3D-style violet geometric sphere graphic */}
            <svg
              aria-hidden="true"
              viewBox="0 0 180 180"
              className="hidden sm:block w-36 h-36 shrink-0 opacity-90"
            >
              <defs>
                <radialGradient id="violetOrb" cx="35%" cy="30%" r="70%">
                  <stop offset="0%" stopColor="#FFFFFF" />
                  <stop offset="45%" stopColor="#B8B2FA" />
                  <stop offset="100%" stopColor="#5D4FD6" />
                </radialGradient>
              </defs>
              <circle cx="90" cy="90" r="56" fill="url(#violetOrb)" />
              <ellipse
                cx="90"
                cy="95"
                rx="78"
                ry="24"
                fill="none"
                stroke="#6C5CE7"
                strokeOpacity="0.45"
                strokeWidth="2"
                transform="rotate(-18 90 95)"
              />
              <circle cx="152" cy="68" r="5" fill="#6C5CE7" fillOpacity="0.7" />
            </svg>
          </div>

          {/* Card 2: ~25% Deep Indigo */}
          <div className="lg:col-span-3 rounded-[28px] bg-[#211D3B] text-white p-7 flex flex-col justify-between gap-6">
            <span className="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-white/10 text-indigo-200">
              <ShieldCheck className="h-4.5 w-4.5" aria-hidden="true" />
            </span>
            <div className="space-y-2">
              <h3 className="font-display text-xl font-bold tracking-tight">
                Anti-cheating gate
              </h3>
              <p className="text-xs text-indigo-100/80 leading-relaxed">
                Blocks edits to existing tests, skipped assertions, linter suppressions, and
                swallowed exceptions.
              </p>
            </div>
          </div>

          {/* Card 3: ~25% Deep Indigo */}
          <div className="lg:col-span-3 rounded-[28px] bg-[#211D3B] text-white p-7 flex flex-col justify-between gap-6">
            <span className="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-white/10 text-indigo-200">
              <Lock className="h-4.5 w-4.5" aria-hidden="true" />
            </span>
            <div className="space-y-2">
              <h3 className="font-display text-xl font-bold tracking-tight">
                100% isolated runs
              </h3>
              <p className="text-xs text-indigo-100/80 leading-relaxed">
                Runs untrusted code with stripped secrets, network isolation, and hard timeouts.
              </p>
            </div>
          </div>
        </section>

        {/* 5. Compact Trust / Tech Strip Row */}
        <section aria-label="Engine Stack" className="py-2">
          <div className="flex flex-wrap items-center justify-center gap-x-8 gap-y-3 text-xs sm:text-sm font-semibold tracking-tight text-[#7D789B]">
            {TECH_STACK.map((tool) => (
              <span key={tool} className="inline-flex items-center gap-2">
                <span className="h-1.5 w-1.5 rounded-full bg-[#B7B3D6]" aria-hidden="true" />
                {tool}
              </span>
            ))}
          </div>
        </section>

        {/* Error Alert for Audit Failure */}
        {auditError && (
          <div
            role="alert"
            className="rounded-2xl border border-rose-200 bg-rose-50 px-5 py-3.5 text-xs text-rose-800"
          >
            <strong>Audit Notice:</strong> {auditError}
          </div>
        )}

        {/* 6. Live Audit Console & Verified Fixes Split Section */}
        <section id="audit-console" className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Column: Vertical 4-Stage Stepper + Collapsible Dark Indigo Logs */}
          <div className="lg:col-span-5 space-y-5">
            <div className="space-y-1.5 px-1">
              <span className="text-xs font-semibold uppercase tracking-wider text-[#6A639C]">
                Live Execution
              </span>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-[#1E1B3A]">
                  Audit Pipeline
                </h2>
                {auditId && (
                  <span className="font-mono text-[11px] px-3 py-1 rounded-full bg-white border border-[#E2E1F0] text-[#5B5777]">
                    {auditId} · <strong className="uppercase text-[#1E1B3A]">{auditStatus}</strong>
                  </span>
                )}
              </div>
            </div>

            <PipelineStepper stages={stages} />

            <LogTerminal logs={logs} isRunning={isRunning} />
          </div>

          {/* Right Column: Tall Rounded White Card for Verified Bugs */}
          <div
            id="verified-fixes"
            className="lg:col-span-7 rounded-[28px] bg-white border border-[#E2E1F0] shadow-xs p-6 sm:p-8 space-y-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#EFEFF8] pb-4">
              <div className="flex flex-wrap items-center gap-3">
                <h2 className="font-display text-xl sm:text-2xl font-bold tracking-tight text-[#1E1B3A]">
                  Verified Fixes ({bugs.length})
                </h2>
                {auditId && bugs.length > 0 && (
                  <a
                    href={`/api/audits/${auditId}/bundle.patch`}
                    download="audit_bundle.patch"
                    className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full text-xs font-semibold bg-[#1E1B3A] hover:bg-[#252046] text-white transition-colors"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    Download audit_bundle.patch
                  </a>
                )}
              </div>

              {recentAudits.length > 0 && (
                <div className="flex items-center gap-2 text-xs">
                  <History className="h-3.5 w-3.5 text-[#7A7599]" aria-hidden="true" />
                  <label htmlFor="past-audits" className="text-[#5B5777]">
                    History:
                  </label>
                  <select
                    id="past-audits"
                    value={auditId || ""}
                    onChange={(e) => e.target.value && handleLoadPastAudit(e.target.value)}
                    className="px-3 py-1 rounded-full bg-[#F4F4F9] border border-[#E2E1F0] text-xs text-[#1E1B3A] focus:outline-none"
                  >
                    <option value="">Select run...</option>
                    {recentAudits.map((r) => (
                      <option key={r.audit_id} value={r.audit_id}>
                        {r.audit_id} · {r.repo_source.slice(-24)} ({r.bugs_count} bugs · {r.status})
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>

            {bugs.length === 0 ? (
              <div className="rounded-2xl bento-lavender border border-[#E5E3F6] p-8 sm:p-10 text-center space-y-4">
                <div className="inline-flex h-12 w-12 items-center justify-center rounded-2xl bg-white/85 text-[#1E1B3A] shadow-xs mx-auto">
                  <ShieldCheck className="h-6 w-6" aria-hidden="true" />
                </div>
                <div className="space-y-2 max-w-md mx-auto">
                  <h3 className="font-display text-lg font-bold text-[#1E1B3A]">
                    {isRunning ? "Auditing target repository..." : "Ready to audit"}
                  </h3>
                  <p className="text-xs sm:text-sm text-[#433F62] leading-relaxed">
                    {isRunning
                      ? "Verified patches will appear here once they pass fail-first reproduction, SBFL localization, 4-step bi-directional checks, and the Diff Critic."
                      : "Paste any GitHub repository URL or local folder path into the hero launcher above to generate verified patches and reproduction tests."}
                  </p>
                </div>
              </div>
            ) : (
              <div className="space-y-5">
                {bugs.map((bug) => (
                  <BugCard key={bug.bug_id} auditId={auditId} bug={bug} />
                ))}
              </div>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
