import { parseUnifiedDiff, tokenizeCodeLine } from "../utils/diffParser";

function HighlightedCode({ text }) {
  const tokens = tokenizeCodeLine(text);
  return (
    <>
      {tokens.map((tok, i) => {
        if (tok.type === "keyword") {
          return (
            <span key={i} className="text-indigo-700 font-semibold">
              {tok.text}
            </span>
          );
        }
        if (tok.type === "string") {
          return (
            <span key={i} className="text-amber-700">
              {tok.text}
            </span>
          );
        }
        if (tok.type === "comment") {
          return (
            <span key={i} className="text-slate-400 italic">
              {tok.text}
            </span>
          );
        }
        if (tok.type === "number") {
          return (
            <span key={i} className="text-violet-700">
              {tok.text}
            </span>
          );
        }
        return <span key={i}>{tok.text}</span>;
      })}
    </>
  );
}

export default function DiffViewer({ patchDiff }) {
  const files = parseUnifiedDiff(patchDiff);

  if (files.length === 0) {
    return (
      <pre
        role="region"
        aria-label="Raw patch diff"
        tabIndex={0}
        className="p-3.5 text-xs font-mono overflow-x-auto bg-[#F7F6FC] border border-[#E2E1F0] rounded-2xl text-[#1E1B3A]"
      >
        <code>{patchDiff}</code>
      </pre>
    );
  }

  return (
    <div className="space-y-3">
      {files.map((file, fIdx) => (
        <div
          key={fIdx}
          className="rounded-2xl border border-[#E2E1F0] overflow-hidden bg-white"
        >
          <div className="px-4 py-2.5 text-xs font-mono font-semibold bg-[#F4F3FB] border-b border-[#E2E1F0] flex items-center justify-between text-[#1E1B3A]">
            <span>{file.fileName}</span>
            <span className="text-[11px] font-sans font-medium text-[#5B5777]">
              Side-by-Side Verified Diff
            </span>
          </div>

          <div
            role="region"
            aria-label={`Side-by-side diff for ${file.fileName}`}
            tabIndex={0}
            className="overflow-x-auto bg-white"
          >
            <table className="w-full border-collapse text-xs font-mono text-[#1E1B3A]">
              <thead className="sr-only">
                <tr>
                  <th>Old Line</th>
                  <th>Original Code</th>
                  <th>New Line</th>
                  <th>Patched Code</th>
                </tr>
              </thead>
              <tbody>
                {file.rows.map((row, rIdx) => {
                  if (row.type === "hunk") {
                    return (
                      <tr key={rIdx} className="bg-[#EEF0FC] text-[#4338CA]">
                        <td colSpan={4} className="px-3.5 py-1.5 text-[11px]">
                          {row.oldText}
                        </td>
                      </tr>
                    );
                  }

                  const leftBg =
                    row.type === "del" || row.type === "change" ? "bg-rose-50" : "";
                  const rightBg =
                    row.type === "add" || row.type === "change" ? "bg-emerald-50" : "";

                  return (
                    <tr key={rIdx} className="border-t border-[#F0EFF8] align-top">
                      <td
                        className={`w-10 px-2.5 py-1 text-right select-none text-[#8B87A6] border-r border-[#F0EFF8] ${leftBg}`}
                      >
                        {row.oldLine ?? ""}
                      </td>
                      <td className={`w-1/2 px-3 py-1 whitespace-pre ${leftBg}`}>
                        {row.oldText ? (
                          <>
                            {(row.type === "del" || row.type === "change") && (
                              <span className="text-rose-600 mr-1.5 select-none font-bold">
                                -
                              </span>
                            )}
                            <HighlightedCode text={row.oldText} />
                          </>
                        ) : null}
                      </td>
                      <td
                        className={`w-10 px-2.5 py-1 text-right select-none text-[#8B87A6] border-x border-[#F0EFF8] ${rightBg}`}
                      >
                        {row.newLine ?? ""}
                      </td>
                      <td className={`w-1/2 px-3 py-1 whitespace-pre ${rightBg}`}>
                        {row.newText ? (
                          <>
                            {(row.type === "add" || row.type === "change") && (
                              <span className="text-emerald-600 mr-1.5 select-none font-bold">
                                +
                              </span>
                            )}
                            <HighlightedCode text={row.newText} />
                          </>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      ))}
    </div>
  );
}
