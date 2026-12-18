import { useEffect, useRef } from "react";
import { ChevronDown, Terminal } from "lucide-react";

const LEVEL_STYLES = {
  info: "text-indigo-300",
  warn: "text-amber-300",
  success: "text-emerald-300",
  error: "text-rose-300",
};

export default function LogTerminal({ logs, isRunning }) {
  const scrollRef = useRef(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs]);

  return (
    <details
      open={isRunning || logs.length > 0}
      className="rounded-2xl overflow-hidden bg-[#1E1B3A] text-[#EDECF8] shadow-sm border border-[#2F2A56] group"
    >
      <summary className="flex items-center justify-between px-4 py-3.5 cursor-pointer select-none list-none hover:bg-[#252046] transition-colors">
        <div className="flex items-center gap-2.5">
          <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg bg-white/10 text-indigo-200">
            <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <span className="text-xs font-semibold tracking-wide">
            Sandbox &amp; Agent Logs
          </span>
          <span className="text-[11px] px-2 py-0.5 rounded-full bg-white/10 text-indigo-200">
            {logs.length} event{logs.length === 1 ? "" : "s"}
          </span>
          {isRunning && (
            <span className="inline-flex items-center gap-1.5 text-[11px] text-emerald-300 font-medium">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse" />
              Live
            </span>
          )}
        </div>
        <ChevronDown
          className="h-4 w-4 text-indigo-200 transition-transform group-open:rotate-180"
          aria-hidden="true"
        />
      </summary>

      <div className="border-t border-white/10 bg-[#15122B]">
        <pre
          ref={scrollRef}
          role="region"
          aria-label="Live audit terminal log output"
          tabIndex={0}
          className="max-h-64 overflow-y-auto p-4 text-[11px] font-mono leading-relaxed space-y-1 m-0"
        >
          <code>
            {logs.length === 0 ? (
              <span className="text-indigo-300/60">
                Waiting for SSE stream events...
              </span>
            ) : (
              logs.map((entry, idx) => {
                const ts = entry.timestamp
                  ? new Date(entry.timestamp * 1000).toLocaleTimeString()
                  : "";
                const lvl = (entry.level || "info").toLowerCase();
                const lvlCls = LEVEL_STYLES[lvl] || LEVEL_STYLES.info;
                return (
                  <div key={idx} className="flex gap-2 py-0.5">
                    <span className="text-indigo-300/50 shrink-0 select-none">[{ts}]</span>
                    <span className={`uppercase w-13 shrink-0 font-semibold ${lvlCls}`}>
                      {lvl}
                    </span>
                    {entry.stage && (
                      <span className="text-violet-300 shrink-0">[{entry.stage}]</span>
                    )}
                    <span className="whitespace-pre-wrap break-words text-slate-100">
                      {entry.message}
                    </span>
                  </div>
                );
              })
            )}
          </code>
        </pre>
      </div>
    </details>
  );
}
