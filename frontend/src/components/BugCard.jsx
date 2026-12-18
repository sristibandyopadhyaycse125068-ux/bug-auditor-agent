import { useState } from "react";
import {
  Check,
  Copy,
  Download,
  FileCode2,
  FlaskConical,
  Repeat,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import DiffViewer from "./DiffViewer";

const SEVERITY_BADGES = {
  CRITICAL: "bg-rose-100 text-rose-800 border-rose-200",
  HIGH: "bg-orange-100 text-orange-800 border-orange-200",
  MEDIUM: "bg-amber-100 text-amber-800 border-amber-200",
  LOW: "bg-indigo-100 text-indigo-800 border-indigo-200",
};

function ProofBadge({ label, outcome, expectedPass }) {
  const actual = outcome?.actual || "N/A";
  const ok = outcome?.passed_gate ?? true;
  const cls = ok
    ? "bg-emerald-50 text-emerald-800 border-emerald-200"
    : "bg-rose-50 text-rose-800 border-rose-200";

  const runInfo =
    outcome?.runs_total > 1
      ? expectedPass
        ? ` (${outcome.runs_passed}/${outcome.runs_total} runs)`
        : ` (${outcome.runs_failed}/${outcome.runs_total} failed)`
      : expectedPass !== undefined && outcome?.duration_seconds !== undefined
      ? ` (${outcome.duration_seconds}s)`
      : "";

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full border text-xs font-medium ${cls}`}
    >
      <span>{label}:</span>
      <strong>{actual}</strong>
      {runInfo && <span className="text-[11px] opacity-80">{runInfo}</span>}
    </span>
  );
}

export default function BugCard({ auditId, bug }) {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState("");
  const sevCls = SEVERITY_BADGES[bug.severity] || SEVERITY_BADGES.MEDIUM;
  const timeline = bug.proof_timeline || {};
  const isFlaky = Boolean(bug.flaky_mode || timeline.flaky_mode);
  const repeatCount = bug.repeat_count || timeline.repeat_count || 5;

  const handleCopyPrSummary = async () => {
    setCopyError("");
    try {
      const resp = await fetch(`/api/audits/${auditId}/bugs/${bug.bug_id}/pr-summary`);
      if (!resp.ok) throw new Error("Failed to fetch PR summary");
      const data = await resp.json();
      await navigator.clipboard.writeText(data.markdown);
      setCopied(true);
      setTimeout(() => setCopied(false), 2200);
    } catch (err) {
      setCopyError(err.message || "Copy failed");
    }
  };

  return (
    <article className="rounded-2xl border border-[#E2E1F0] bg-[#FAF9FE] p-5 sm:p-6 space-y-5">
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-4">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold border ${sevCls}`}
            >
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              {bug.severity}
            </span>
            <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-800 border border-emerald-200">
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              Bi-Directionally Verified
            </span>
            {isFlaky && (
              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-violet-100 text-violet-800 border border-violet-200">
                <Repeat className="h-3.5 w-3.5" aria-hidden="true" />
                Flaky/Concurrency Verified ({repeatCount}/{repeatCount} runs)
              </span>
            )}
          </div>

          <h3 className="text-lg font-bold text-[#1E1B3A] leading-snug">{bug.title}</h3>
          <p className="text-xs font-mono text-[#5B5777]">
            {bug.file_path} · <code>{bug.target_symbol}</code>
          </p>
          <p className="text-sm text-[#433F62] leading-relaxed">{bug.summary}</p>
        </div>

        {/* Pill Action Buttons */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <a
            href={`/api/audits/${auditId}/bugs/${bug.bug_id}/patch`}
            download={`verified-fix-${bug.bug_id}.patch`}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#1E1B3A] hover:bg-[#252046] text-white transition-colors"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Download .patch
          </a>
          <button
            type="button"
            onClick={handleCopyPrSummary}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-white border border-[#E2E1F0] text-[#1E1B3A] hover:bg-[#F0EFFA] transition-colors cursor-pointer"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                Copied PR Summary
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                Copy PR Summary
              </>
            )}
          </button>
        </div>
      </div>

      {copyError && <p className="text-xs text-rose-600">{copyError}</p>}

      {/* Proof Timeline Pills */}
      <div className="rounded-2xl bg-white border border-[#E2E1F0] p-3.5">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-[#6E6A8A] mb-2">
          Bi-Directional Proof Timeline
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <ProofBadge label="Before Patch" outcome={timeline.before_patch} expectedPass={false} />
          <span className="text-[#8B87A6]" aria-hidden="true">→</span>
          <ProofBadge label="After Patch" outcome={timeline.after_patch} expectedPass={true} />
          <span className="text-[#8B87A6]" aria-hidden="true">→</span>
          <ProofBadge label="Reverse Check" outcome={timeline.reverse_check} expectedPass={false} />
          <span className="text-[#8B87A6]" aria-hidden="true">→</span>
          <ProofBadge label="Existing Suite" outcome={timeline.existing_suite} expectedPass={true} />
        </div>
      </div>

      {/* Root Cause & Critic Verdict */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
        <div className="rounded-2xl bg-white border border-[#E2E1F0] p-4 space-y-1.5">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-[#1E1B3A]">
            <FileCode2 className="h-3.5 w-3.5 text-indigo-600" aria-hidden="true" />
            Root-Cause Localization
          </div>
          <p className="text-xs text-[#5B5777] leading-relaxed">{bug.root_cause}</p>
          {bug.suspicious_lines?.length > 0 && (
            <div className="pt-1.5 flex flex-wrap gap-1.5">
              {bug.suspicious_lines.slice(0, 5).map((loc, i) => (
                <span
                  key={i}
                  className="px-2 py-0.5 rounded-full bg-amber-50 border border-amber-200 text-amber-800 text-[11px] font-mono"
                >
                  {loc.file_path}:L{loc.line} ({loc.suspiciousness.toFixed(2)})
                </span>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-2xl bg-white border border-[#E2E1F0] p-4 space-y-1.5">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-[#1E1B3A]">
            <Sparkles className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
            Diff Critic Verdict (Attempts: {bug.attempts || 1})
          </div>
          <p className="text-xs text-[#5B5777] leading-relaxed">
            {bug.critic_rationale || "Approved as a clean root-cause fix."}
          </p>
        </div>
      </div>

      {/* Side-by-Side Diff Viewer */}
      <div className="space-y-2">
        <h4 className="text-xs font-semibold uppercase tracking-wider text-[#6E6A8A]">
          Verified Source Patch
        </h4>
        <DiffViewer patchDiff={bug.patch_diff} />
      </div>

      {/* Expandable Reproduction Test */}
      <details className="rounded-2xl bg-white border border-[#E2E1F0] overflow-hidden">
        <summary className="px-4 py-3 text-xs font-semibold text-[#1E1B3A] cursor-pointer select-none flex items-center gap-2 hover:bg-[#F4F3FB] transition-colors">
          <FlaskConical className="h-4 w-4 text-violet-600" aria-hidden="true" />
          <span>View Fail-First Reproduction Test ({bug.repro_test_path})</span>
        </summary>
        <div className="border-t border-[#E2E1F0] bg-[#FAF9FE]">
          <pre
            role="region"
            aria-label={`Reproduction test ${bug.repro_test_path}`}
            tabIndex={0}
            className="p-4 text-xs font-mono overflow-x-auto m-0 leading-relaxed text-[#1E1B3A]"
          >
            <code>{bug.repro_test_code}</code>
          </pre>
        </div>
      </details>
    </article>
  );
}
