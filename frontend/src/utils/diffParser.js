/**
 * Parse a unified git diff into per-file side-by-side row pairs.
 */
export function parseUnifiedDiff(diffText) {
  if (!diffText || !diffText.trim()) return [];
  const lines = diffText.split(/\r?\n/);
  const files = [];
  let currentFile = null;
  let oldNum = 0;
  let newNum = 0;
  let delQueue = [];
  let addQueue = [];

  const flushQueues = () => {
    if (!currentFile) return;
    const maxLen = Math.max(delQueue.length, addQueue.length);
    for (let i = 0; i < maxLen; i += 1) {
      const d = delQueue[i] || null;
      const a = addQueue[i] || null;
      currentFile.rows.push({
        type: d && a ? "change" : d ? "del" : "add",
        oldLine: d ? d.num : null,
        oldText: d ? d.text : "",
        newLine: a ? a.num : null,
        newText: a ? a.text : "",
      });
    }
    delQueue = [];
    addQueue = [];
  };

  for (const raw of lines) {
    if (raw.startsWith("diff --git ")) {
      flushQueues();
      const match = raw.match(/^diff --git a\/(.+?) b\/(.+)$/);
      currentFile = {
        fileName: match ? match[2] : raw.replace("diff --git ", ""),
        rows: [],
      };
      files.push(currentFile);
      continue;
    }

    if (raw.startsWith("--- ")) {
      if (!currentFile) {
        currentFile = {
          fileName: raw.replace(/^---\s+(?:a\/)?/, ""),
          rows: [],
        };
        files.push(currentFile);
      }
      continue;
    }

    if (raw.startsWith("+++ ")) {
      if (currentFile) {
        const clean = raw.replace(/^\+\+\+\s+(?:b\/)?/, "");
        if (clean !== "/dev/null") {
          currentFile.fileName = clean;
        }
      }
      continue;
    }

    if (raw.startsWith("@@")) {
      flushQueues();
      const hunkMatch = raw.match(/@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@(.*)/);
      if (hunkMatch) {
        oldNum = parseInt(hunkMatch[1], 10);
        newNum = parseInt(hunkMatch[2], 10);
      }
      if (currentFile) {
        currentFile.rows.push({
          type: "hunk",
          oldLine: null,
          oldText: raw,
          newLine: null,
          newText: "",
        });
      }
      continue;
    }

    if (!currentFile) continue;

    if (raw.startsWith("-")) {
      delQueue.push({ num: oldNum, text: raw.slice(1) });
      oldNum += 1;
    } else if (raw.startsWith("+")) {
      addQueue.push({ num: newNum, text: raw.slice(1) });
      newNum += 1;
    } else if (raw.startsWith(" ") || raw === "") {
      flushQueues();
      if (raw !== "" || oldNum > 0 || newNum > 0) {
        currentFile.rows.push({
          type: "context",
          oldLine: oldNum,
          oldText: raw.startsWith(" ") ? raw.slice(1) : raw,
          newLine: newNum,
          newText: raw.startsWith(" ") ? raw.slice(1) : raw,
        });
        oldNum += 1;
        newNum += 1;
      }
    }
  }

  flushQueues();
  return files;
}

const PY_KEYWORDS = new Set([
  "def", "class", "return", "if", "elif", "else", "for", "while", "try",
  "except", "finally", "with", "as", "import", "from", "raise", "assert",
  "pass", "break", "continue", "in", "is", "not", "and", "or", "None",
  "True", "False", "async", "await", "yield", "lambda",
]);

/**
 * Lightweight deterministic tokenizer for syntax-highlighted code lines.
 */
export function tokenizeCodeLine(line) {
  if (!line) return [{ type: "plain", text: "" }];
  const tokens = [];
  const regex = /(#.*$|"(?:\\.|[^"])*"|'(?:\\.|[^'])*'|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/g;
  let lastIndex = 0;
  let match;

  while ((match = regex.exec(line)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ type: "plain", text: line.slice(lastIndex, match.index) });
    }
    const val = match[0];
    if (val.startsWith("#")) {
      tokens.push({ type: "comment", text: val });
    } else if (val.startsWith('"') || val.startsWith("'")) {
      tokens.push({ type: "string", text: val });
    } else if (/^\d/.test(val)) {
      tokens.push({ type: "number", text: val });
    } else if (PY_KEYWORDS.has(val)) {
      tokens.push({ type: "keyword", text: val });
    } else {
      tokens.push({ type: "plain", text: val });
    }
    lastIndex = regex.lastIndex;
  }

  if (lastIndex < line.length) {
    tokens.push({ type: "plain", text: line.slice(lastIndex) });
  }
  return tokens;
}
