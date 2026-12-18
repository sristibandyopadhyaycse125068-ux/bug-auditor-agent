import { CheckCircle2, Circle, Loader2, XCircle, Map, Bug, Wrench, ShieldCheck } from "lucide-react";

const STAGE_ICONS = {
  1: Map,
  2: Bug,
  3: Wrench,
  4: ShieldCheck,
};

function StatusIndicator({ status }) {
  if (status === "completed") {
    return <CheckCircle2 className="h-5 w-5 text-emerald-600 shrink-0" aria-hidden="true" />;
  }
  if (status === "active") {
    return <Loader2 className="h-5 w-5 text-indigo-600 animate-spin shrink-0" aria-hidden="true" />;
  }
  if (status === "failed") {
    return <XCircle className="h-5 w-5 text-rose-600 shrink-0" aria-hidden="true" />;
  }
  return <Circle className="h-5 w-5 text-[#B4B0D0] shrink-0" aria-hidden="true" />;
}

export default function PipelineStepper({ stages }) {
  return (
    <ol aria-label="4-Stage Autonomous Audit Pipeline" className="space-y-3">
      {stages.map((stage, idx) => {
        const StageIcon = STAGE_ICONS[stage.stage_id] || Circle;
        const isActive = stage.status === "active";
        const isDone = stage.status === "completed";
        const isFailed = stage.status === "failed";

        const cardCls = isActive
          ? "bg-white border-indigo-400 shadow-md ring-2 ring-indigo-500/15"
          : isDone
          ? "bg-white border-emerald-200 shadow-xs"
          : isFailed
          ? "bg-white border-rose-300 shadow-xs"
          : "bg-white/80 border-[#E2E1F0]";

        const iconWrapCls = isActive
          ? "bg-[#1E1B3A] text-white"
          : isDone
          ? "bg-emerald-50 text-emerald-700 border border-emerald-200"
          : isFailed
          ? "bg-rose-50 text-rose-700 border border-rose-200"
          : "bg-[#F0EFFA] text-[#5B5777]";

        const metricEntries = Object.entries(stage.metrics || {});

        return (
          <li key={stage.stage_id} className="relative">
            {idx < stages.length - 1 && (
              <span
                aria-hidden="true"
                className={`absolute left-[1.65rem] top-12 bottom-[-0.85rem] w-px ${
                  isDone ? "bg-emerald-300" : "bg-[#E2E1F0]"
                }`}
              />
            )}

            <div className={`rounded-2xl border p-4 transition-all ${cardCls}`}>
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-3 min-w-0">
                  <span
                    className={`inline-flex h-9 w-9 items-center justify-center rounded-xl shrink-0 ${iconWrapCls}`}
                  >
                    <StageIcon className="h-4 w-4" aria-hidden="true" />
                  </span>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-[11px] font-semibold uppercase tracking-wider text-[#6E6A8A]">
                        Stage {stage.stage_id}
                      </span>
                      {isActive && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-indigo-50 px-2 py-0.5 text-[10px] font-semibold text-indigo-700">
                          Running
                        </span>
                      )}
                    </div>
                    <h3 className="text-sm font-bold text-[#1E1B3A] leading-snug">
                      {stage.name}
                    </h3>
                    <p className="text-xs text-[#5B5777] mt-0.5 leading-relaxed">
                      {stage.detail || "Waiting to start"}
                    </p>
                  </div>
                </div>
                <StatusIndicator status={stage.status} />
              </div>

              {metricEntries.length > 0 && (
                <div className="mt-3 ml-12 flex flex-wrap gap-1.5">
                  {metricEntries.slice(0, 4).map(([k, v]) => (
                    <span
                      key={k}
                      className="inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-medium bg-[#F4F4F9] text-[#433F62] border border-[#E2E1F0]"
                    >
                      {k.replace(/_/g, " ")}:
                      <strong className="ml-1 text-[#1E1B3A]">{String(v)}</strong>
                    </span>
                  ))}
                </div>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
