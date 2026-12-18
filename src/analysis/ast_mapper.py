from __future__ import annotations

import ast
import json
import os
import re
import shutil
import sqlite3
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from tree_sitter import Parser
from tree_sitter_language_pack import get_language

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".audits",
    "coverage",
    ".tox",
}

EXTENSION_TO_LANG: Dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".java": "java",
    ".rs": "rust",
}

TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]+\.py$|_test\.py$|\.(test|spec)\.[jt]sx?$",
    re.IGNORECASE,
)


def is_test_file(rel_path: str) -> bool:
    """Return True if a relative path looks like a test file or test fixture."""
    normalized = rel_path.replace("\\", "/").lstrip("./")
    if normalized.endswith("conftest.py"):
        return True
    return bool(TEST_PATH_RE.search(normalized))


@dataclass
class SymbolNode:
    name: str
    qualified_name: str
    kind: str  # function | class | method
    file_path: str
    start_line: int
    end_line: int
    signature: str
    is_public: bool
    docstring: str = ""
    contracts: str = ""
    route_schema: str = ""
    calls: List[str] = field(default_factory=list)


@dataclass
class CallEdge:
    caller_file: str
    caller_symbol: str
    callee_name: str
    line: int


@dataclass
class FileWindowResult:
    file_path: str
    start_line: int
    end_line: int
    total_lines: int
    truncated: bool
    content: str


@dataclass
class SearchHit:
    file_path: str
    line: int
    text: str


class CodebaseIndex:
    """Tree-sitter AST symbol and call-graph index backed by SQLite."""

    def __init__(self, repo_path: Path, db_path: Optional[Path] = None) -> None:
        self.repo_path = repo_path.resolve()
        self.db_path = db_path
        if db_path:
            db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(
            str(db_path) if db_path else ":memory:",
            check_same_thread=False,
        )
        self.conn.row_factory = sqlite3.Row
        self.indexed_files: List[str] = []
        self.languages_detected: Dict[str, int] = {}
        if not (db_path and db_path.is_file() and db_path.stat().st_size > 0):
            self._init_schema()

    def load_from_cache(self) -> bool:
        """Load indexed metadata from an existing SQLite cache DB if valid."""
        try:
            cur = self.conn.cursor()
            rows = cur.execute("SELECT key, value FROM metadata").fetchall()
            meta = {r["key"]: r["value"] for r in rows}
            if "indexed_files" not in meta or "languages_detected" not in meta:
                return False
            self.indexed_files = json.loads(meta["indexed_files"])
            self.languages_detected = json.loads(meta["languages_detected"])
            return True
        except Exception:
            return False

    def _init_schema(self) -> None:
        cur = self.conn.cursor()
        cur.executescript(
            """
            DROP TABLE IF EXISTS metadata;
            DROP TABLE IF EXISTS symbols;
            DROP TABLE IF EXISTS calls;
            DROP TABLE IF EXISTS imports;

            CREATE TABLE metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE symbols (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                qualified_name TEXT NOT NULL,
                kind TEXT NOT NULL,
                file_path TEXT NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                signature TEXT NOT NULL,
                is_public INTEGER NOT NULL,
                docstring TEXT DEFAULT '',
                contracts TEXT DEFAULT '',
                route_schema TEXT DEFAULT ''
            );

            CREATE TABLE calls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                caller_file TEXT NOT NULL,
                caller_symbol TEXT NOT NULL,
                callee_name TEXT NOT NULL,
                line INTEGER NOT NULL
            );

            CREATE TABLE imports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL,
                module_name TEXT NOT NULL,
                imported_name TEXT NOT NULL
            );

            CREATE INDEX idx_symbols_file ON symbols(file_path);
            CREATE INDEX idx_symbols_name ON symbols(name);
            CREATE INDEX idx_calls_callee ON calls(callee_name);
            CREATE INDEX idx_calls_caller ON calls(caller_symbol);
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def build(self, max_files: int = 1500) -> Dict[str, Any]:
        """Walk repository and index supported source files with tree-sitter."""
        self._init_schema()
        self.indexed_files = []
        self.languages_detected = {}

        for root, dirs, files in os.walk(self.repo_path):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            for fname in sorted(files):
                if len(self.indexed_files) >= max_files:
                    break
                full_path = Path(root) / fname
                lang = EXTENSION_TO_LANG.get(full_path.suffix.lower())
                if not lang:
                    continue
                if full_path.stat().st_size > 512_000:
                    continue
                rel_path = full_path.relative_to(self.repo_path).as_posix()
                self.indexed_files.append(rel_path)
                self.languages_detected[lang] = self.languages_detected.get(lang, 0) + 1
                try:
                    source_bytes = full_path.read_bytes()
                    self._index_file(rel_path, lang, source_bytes)
                except Exception:
                    continue

        cur = self.conn.cursor()
        cur.execute(
            "INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)",
            ("indexed_files", json.dumps(self.indexed_files)),
        )
        cur.execute(
            "INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)",
            ("languages_detected", json.dumps(self.languages_detected)),
        )
        self.conn.commit()
        return self.stats()

    def stats(self) -> Dict[str, Any]:
        cur = self.conn.cursor()
        symbol_count = cur.execute("SELECT COUNT(*) FROM symbols").fetchone()[0]
        call_count = cur.execute("SELECT COUNT(*) FROM calls").fetchone()[0]
        public_count = cur.execute(
            "SELECT COUNT(*) FROM symbols WHERE is_public = 1"
        ).fetchone()[0]
        return {
            "files_indexed": len(self.indexed_files),
            "symbols_indexed": symbol_count,
            "public_entrypoints": public_count,
            "call_edges": call_count,
            "languages": dict(self.languages_detected),
        }

    def _index_file(self, rel_path: str, lang: str, source_bytes: bytes) -> None:
        parser = Parser()
        parser.language = get_language(lang)  # type: ignore[arg-type]
        tree = parser.parse(source_bytes)
        source_text = source_bytes.decode("utf-8", errors="replace")
        lines = source_text.splitlines()
        test_flag = is_test_file(rel_path)

        symbols: List[SymbolNode] = []
        calls: List[CallEdge] = []
        imports: List[tuple[str, str, str]] = []

        if lang == "python":
            self._extract_python_ts(
                tree.root_node, source_bytes, lines, rel_path, test_flag, symbols, calls, imports
            )
            if not symbols:
                self._extract_python_ast_fallback(
                    source_text, rel_path, test_flag, symbols, calls, imports
                )
        else:
            self._extract_generic_ts(
                tree.root_node, source_bytes, lines, rel_path, lang, test_flag, symbols, calls
            )

        cur = self.conn.cursor()
        for sym in symbols:
            cur.execute(
                """
                INSERT INTO symbols
                (name, qualified_name, kind, file_path, start_line, end_line, signature, is_public, docstring, contracts, route_schema)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sym.name,
                    sym.qualified_name,
                    sym.kind,
                    sym.file_path,
                    sym.start_line,
                    sym.end_line,
                    sym.signature,
                    1 if sym.is_public else 0,
                    sym.docstring,
                    sym.contracts,
                    sym.route_schema,
                ),
            )
        for edge in calls:
            cur.execute(
                """
                INSERT INTO calls (caller_file, caller_symbol, callee_name, line)
                VALUES (?, ?, ?, ?)
                """,
                (edge.caller_file, edge.caller_symbol, edge.callee_name, edge.line),
            )
        for mod, imp in imports:
            cur.execute(
                "INSERT INTO imports (file_path, module_name, imported_name) VALUES (?, ?, ?)",
                (rel_path, mod, imp),
            )

    def _node_text(self, node: Any, source_bytes: bytes) -> str:
        return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _extract_python_docstring(self, node: Any, source_bytes: bytes) -> str:
        body = node.child_by_field_name("body")
        if body is None or not body.children:
            return ""
        for child in body.children:
            if child.type == "expression_statement" and child.children:
                first = child.children[0]
                if first.type == "string":
                    raw = self._node_text(first, source_bytes).strip()
                    for quote in ('"""', "'''", '"', "'"):
                        if raw.startswith(quote) and raw.endswith(quote) and len(raw) >= 2 * len(quote):
                            raw = raw[len(quote) : -len(quote)]
                            break
                    return " ".join(raw.split())[:350]
                break
            elif child.type not in ("comment", "newline"):
                break
        return ""

    def _extract_python_ts(
        self,
        root: Any,
        source_bytes: bytes,
        lines: List[str],
        rel_path: str,
        test_flag: bool,
        symbols: List[SymbolNode],
        calls: List[CallEdge],
        imports: List[tuple[str, str]],
    ) -> None:
        def walk(node: Any, class_stack: List[str], current_fn: str) -> None:
            ntype = node.type
            if ntype == "class_definition":
                name_node = node.child_by_field_name("name")
                cname = self._node_text(name_node, source_bytes) if name_node else "UnknownClass"
                start_l = node.start_point[0] + 1
                end_l = node.end_point[0] + 1
                sig = lines[start_l - 1].strip() if 0 <= start_l - 1 < len(lines) else f"class {cname}"
                is_pub = (not test_flag) and (not cname.startswith("_"))
                qname = ".".join(class_stack + [cname])
                doc = self._extract_python_docstring(node, source_bytes)
                contracts = _extract_inline_contracts(lines, start_l, min(end_l, start_l + 40))
                symbols.append(
                    SymbolNode(
                        name=cname,
                        qualified_name=qname,
                        kind="class",
                        file_path=rel_path,
                        start_line=start_l,
                        end_line=end_l,
                        signature=sig[:160],
                        is_public=is_pub,
                        docstring=doc,
                        contracts=contracts,
                    )
                )
                for child in node.children:
                    walk(child, class_stack + [cname], qname)
                return

            if ntype in ("function_definition", "async_function_definition"):
                name_node = node.child_by_field_name("name")
                fname = self._node_text(name_node, source_bytes) if name_node else "unknown_fn"
                start_l = node.start_point[0] + 1
                end_l = node.end_point[0] + 1
                sig = lines[start_l - 1].strip() if 0 <= start_l - 1 < len(lines) else f"def {fname}"
                kind = "method" if class_stack else "function"
                parent_private = any(c.startswith("_") for c in class_stack)
                is_pub = (
                    (not test_flag)
                    and (not parent_private)
                    and (not fname.startswith("_"))
                )
                qname = ".".join(class_stack + [fname])
                doc = self._extract_python_docstring(node, source_bytes)
                contracts = _extract_inline_contracts(lines, start_l, min(end_l, start_l + 80))
                route_schema = _extract_route_decorator_and_schema(lines, start_l)
                symbols.append(
                    SymbolNode(
                        name=fname,
                        qualified_name=qname,
                        kind=kind,
                        file_path=rel_path,
                        start_line=start_l,
                        end_line=end_l,
                        signature=sig[:160],
                        is_public=is_pub,
                        docstring=doc,
                        contracts=contracts,
                        route_schema=route_schema,
                    )
                )
                for child in node.children:
                    walk(child, class_stack, qname)
                return

            if ntype == "call":
                fn_node = node.child_by_field_name("function")
                if fn_node is not None:
                    raw_callee = self._node_text(fn_node, source_bytes).strip()
                    callee = raw_callee.split("(")[0].split(".")[-1]
                    if callee:
                        calls.append(
                            CallEdge(
                                caller_file=rel_path,
                                caller_symbol=current_fn or "<module>",
                                callee_name=callee,
                                line=node.start_point[0] + 1,
                            )
                        )

            if ntype in ("import_statement", "import_from_statement"):
                txt = self._node_text(node, source_bytes).strip()
                imports.append((txt[:120], txt.split()[-1] if txt else ""))

            for child in node.children:
                walk(child, class_stack, current_fn)

        walk(root, [], "<module>")

    def _extract_python_ast_fallback(
        self,
        source_text: str,
        rel_path: str,
        test_flag: bool,
        symbols: List[SymbolNode],
        calls: List[CallEdge],
        imports: List[tuple[str, str]],
    ) -> None:
        try:
            tree = ast.parse(source_text)
        except SyntaxError:
            return
        lines = source_text.splitlines()

        class Visitor(ast.NodeVisitor):
            def __init__(self) -> None:
                self.stack: List[str] = []
                self.current_fn = "<module>"

            def visit_ClassDef(self, node: ast.ClassDef) -> None:
                qname = ".".join(self.stack + [node.name])
                sig = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else f"class {node.name}"
                symbols.append(
                    SymbolNode(
                        name=node.name,
                        qualified_name=qname,
                        kind="class",
                        file_path=rel_path,
                        start_line=node.lineno,
                        end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
                        signature=sig[:160],
                        is_public=(not test_flag) and (not node.name.startswith("_")),
                        docstring=(ast.get_docstring(node) or "")[:200],
                    )
                )
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                self._visit_fn(node)

            def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
                self._visit_fn(node)

            def _visit_fn(self, node: Any) -> None:
                qname = ".".join(self.stack + [node.name])
                sig = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else f"def {node.name}"
                parent_priv = any(c.startswith("_") for c in self.stack)
                symbols.append(
                    SymbolNode(
                        name=node.name,
                        qualified_name=qname,
                        kind="method" if self.stack else "function",
                        file_path=rel_path,
                        start_line=node.lineno,
                        end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
                        signature=sig[:160],
                        is_public=(not test_flag) and (not parent_priv) and (not node.name.startswith("_")),
                        docstring=(ast.get_docstring(node) or "")[:200],
                    )
                )
                prev = self.current_fn
                self.current_fn = qname
                self.generic_visit(node)
                self.current_fn = prev

            def visit_Call(self, node: ast.Call) -> None:
                callee = ""
                if isinstance(node.func, ast.Name):
                    callee = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    callee = node.func.attr
                if callee:
                    calls.append(
                        CallEdge(
                            caller_file=rel_path,
                            caller_symbol=self.current_fn,
                            callee_name=callee,
                            line=node.lineno,
                        )
                    )
                self.generic_visit(node)

            def visit_Import(self, node: ast.Import) -> None:
                for alias in node.names:
                    imports.append((alias.name, alias.asname or alias.name))

            def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
                mod = node.module or ""
                for alias in node.names:
                    imports.append((mod, alias.name))

        Visitor().visit(tree)

    def _extract_generic_ts(
        self,
        root: Any,
        source_bytes: bytes,
        lines: List[str],
        rel_path: str,
        lang: str,
        test_flag: bool,
        symbols: List[SymbolNode],
        calls: List[CallEdge],
    ) -> None:
        fn_types = {
            "function_declaration",
            "method_definition",
            "method_declaration",
            "function_item",
            "arrow_function",
        }
        cls_types = {"class_declaration", "struct_item", "interface_declaration"}
        call_types = {"call_expression", "method_invocation"}

        def walk(node: Any, scope: List[str], current_fn: str) -> None:
            ntype = node.type
            if ntype in cls_types:
                name_node = node.child_by_field_name("name")
                cname = self._node_text(name_node, source_bytes) if name_node else "Class"
                start_l = node.start_point[0] + 1
                end_l = node.end_point[0] + 1
                sig = lines[start_l - 1].strip() if 0 <= start_l - 1 < len(lines) else cname
                qname = ".".join(scope + [cname])
                symbols.append(
                    SymbolNode(
                        name=cname,
                        qualified_name=qname,
                        kind="class",
                        file_path=rel_path,
                        start_line=start_l,
                        end_line=end_l,
                        signature=sig[:160],
                        is_public=(not test_flag) and (not cname.startswith("_")),
                    )
                )
                for c in node.children:
                    walk(c, scope + [cname], qname)
                return

            if ntype in fn_types:
                name_node = node.child_by_field_name("name")
                if name_node is None and ntype == "arrow_function":
                    # skip anonymous inline callbacks
                    for c in node.children:
                        walk(c, scope, current_fn)
                    return
                fname = self._node_text(name_node, source_bytes) if name_node else "fn"
                start_l = node.start_point[0] + 1
                end_l = node.end_point[0] + 1
                sig = lines[start_l - 1].strip() if 0 <= start_l - 1 < len(lines) else fname
                qname = ".".join(scope + [fname])
                is_pub = (not test_flag) and (not fname.startswith("_"))
                if lang == "go":
                    is_pub = (not test_flag) and bool(fname and fname[0].isupper())
                symbols.append(
                    SymbolNode(
                        name=fname,
                        qualified_name=qname,
                        kind="method" if scope else "function",
                        file_path=rel_path,
                        start_line=start_l,
                        end_line=end_l,
                        signature=sig[:160],
                        is_public=is_pub,
                    )
                )
                for c in node.children:
                    walk(c, scope, qname)
                return

            if ntype in call_types:
                fn_node = node.child_by_field_name("function") or node.child_by_field_name("name")
                if fn_node is not None:
                    callee = self._node_text(fn_node, source_bytes).split("(")[0].split(".")[-1].strip()
                    if callee:
                        calls.append(
                            CallEdge(
                                caller_file=rel_path,
                                caller_symbol=current_fn or "<module>",
                                callee_name=callee,
                                line=node.start_point[0] + 1,
                            )
                        )

            for c in node.children:
                walk(c, scope, current_fn)

        walk(root, [], "<module>")

    def get_public_entrypoints(
        self, file_filter: Optional[Sequence[str]] = None, limit: int = 80
    ) -> List[Dict[str, Any]]:
        """Return public non-test symbols usable as Fail-First entry points."""
        cur = self.conn.cursor()
        if file_filter:
            placeholders = ",".join("?" for _ in file_filter)
            rows = cur.execute(
                f"""
                SELECT name, qualified_name, kind, file_path, start_line, end_line, signature
                FROM symbols
                WHERE is_public = 1 AND file_path IN ({placeholders})
                ORDER BY file_path, start_line
                LIMIT ?
                """,
                (*file_filter, limit),
            ).fetchall()
        else:
            rows = cur.execute(
                """
                SELECT name, qualified_name, kind, file_path, start_line, end_line, signature
                FROM symbols
                WHERE is_public = 1
                ORDER BY file_path, start_line
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_file_symbols(self, file_path: str) -> List[Dict[str, Any]]:
        cur = self.conn.cursor()
        rows = cur.execute(
            """
            SELECT name, qualified_name, kind, start_line, end_line, signature, is_public,
                   docstring, contracts, route_schema
            FROM symbols
            WHERE file_path = ?
            ORDER BY start_line
            """,
            (file_path.replace("\\", "/"),),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_semantic_spec_context(self, file_path: str, max_chars: int = 3500) -> str:
        """
        Extract documented intent for a target file: docstrings, inline contract
        comments, OpenAPI/route decorators, and matching `README.md` sections.
        """
        norm = file_path.replace("\\", "/")
        symbols = self.get_file_symbols(norm)
        parts: List[str] = []
        sym_names: List[str] = []

        for s in symbols:
            sym_names.append(s["name"])
            details: List[str] = []
            if s.get("route_schema"):
                details.append(f"route/schema: {s['route_schema']}")
            if s.get("docstring"):
                details.append(f"docstring: {s['docstring']}")
            if s.get("contracts"):
                details.append(f"contracts: {s['contracts']}")
            if details:
                parts.append(
                    f"- {s['qualified_name']} (L{s['start_line']}-L{s['end_line']}): "
                    + " | ".join(details)
                )

        readme_excerpt = extract_relevant_readme_sections(
            self.repo_path, norm, sym_names, max_chars=1600
        )
        if readme_excerpt:
            parts.append(f"\nRelevant README / Spec Sections:\n{readme_excerpt}")

        openapi_excerpt = extract_openapi_specs(self.repo_path, max_chars=1200)
        if openapi_excerpt:
            parts.append(f"\nOpenAPI / Schema Definitions:\n{openapi_excerpt}")

        combined = "\n".join(parts).strip()
        return combined[:max_chars] if combined else "(No docstrings, contracts, or README specs found)"

    def get_symbol_neighborhood(self, symbol_name: str) -> Dict[str, Any]:
        """Return symbol definitions, incoming callers, and outgoing callees."""
        cur = self.conn.cursor()
        defs = [
            dict(r)
            for r in cur.execute(
                "SELECT * FROM symbols WHERE name = ? OR qualified_name = ? LIMIT 10",
                (symbol_name, symbol_name),
            ).fetchall()
        ]
        callers = [
            dict(r)
            for r in cur.execute(
                "SELECT caller_file, caller_symbol, line FROM calls WHERE callee_name = ? LIMIT 25",
                (symbol_name,),
            ).fetchall()
        ]
        callees = [
            dict(r)
            for r in cur.execute(
                "SELECT callee_name, line FROM calls WHERE caller_symbol = ? OR caller_symbol LIKE ? LIMIT 25",
                (symbol_name, f"%.{symbol_name}"),
            ).fetchall()
        ]
        return {"definitions": defs, "callers": callers, "callees": callees}

    def get_repo_map(self, max_symbols: int = 120) -> str:
        """Render a compact, token-efficient AST map of the repository."""
        cur = self.conn.cursor()
        rows = cur.execute(
            """
            SELECT file_path, kind, qualified_name, start_line, end_line, signature, is_public
            FROM symbols
            ORDER BY is_public DESC, file_path, start_line
            LIMIT ?
            """,
            (max_symbols,),
        ).fetchall()
        by_file: Dict[str, List[str]] = {}
        for r in rows:
            tag = "PUB" if r["is_public"] else "INT"
            entry = (
                f"  [{tag}] {r['kind']} {r['qualified_name']} "
                f"(L{r['start_line']}-L{r['end_line']}): {r['signature']}"
            )
            by_file.setdefault(r["file_path"], []).append(entry)

        parts: List[str] = []
        for fpath, entries in by_file.items():
            parts.append(f"FILE: {fpath}")
            parts.extend(entries)
        return "\n".join(parts) if parts else "(No AST symbols indexed)"


CONTRACT_COMMENT_RE = re.compile(
    r"(?:invariant|requires|ensures|must|should|never|always|authorize|auth|permission|role|"
    r"returns?|raises?|spec|contract|guarantee|@param|@returns?)",
    re.IGNORECASE,
)

ROUTE_DECORATOR_RE = re.compile(
    r"@\s*(?:app|router|bp|blueprint|api)\.(?:get|post|put|patch|delete|route|api_route)\b|"
    r"response_model=|status_code=",
    re.IGNORECASE,
)


def _extract_inline_contracts(lines: List[str], start_line: int, end_line: int) -> str:
    """Collect leading and inline contract comments near a function/class definition."""
    collected: List[str] = []
    # Check up to 5 lines directly above definition
    pre_start = max(1, start_line - 5)
    for ln_no in range(pre_start, start_line):
        txt = lines[ln_no - 1].strip()
        if txt.startswith(("#", "//", "/*", "*")) and CONTRACT_COMMENT_RE.search(txt):
            collected.append(f"L{ln_no}: {txt[:140]}")

    for ln_no in range(start_line, min(len(lines), end_line) + 1):
        line_str = lines[ln_no - 1]
        for marker in ("#", "//"):
            if marker in line_str:
                idx = line_str.find(marker)
                comment = line_str[idx:].strip()
                if CONTRACT_COMMENT_RE.search(comment):
                    collected.append(f"L{ln_no}: {comment[:140]}")
                    break
        if len(collected) >= 6:
            break
    return " ; ".join(collected)[:450]


def _extract_route_decorator_and_schema(lines: List[str], start_line: int) -> str:
    """Extract FastAPI/Flask/Express route decorators & response schemas above a handler."""
    decorators: List[str] = []
    idx = start_line - 2  # 0-based line immediately above `def ...`
    while idx >= 0 and len(decorators) < 6:
        stripped = lines[idx].strip()
        if not stripped:
            idx -= 1
            continue
        if stripped.startswith("@") or ROUTE_DECORATOR_RE.search(stripped):
            decorators.append(stripped[:160])
            idx -= 1
            continue
        break
    decorators.reverse()
    return " ".join(decorators)[:320]


def extract_relevant_readme_sections(
    repo_path: Path,
    file_path: str,
    symbol_names: Sequence[str],
    max_chars: int = 1600,
) -> str:
    """Extract `README.md` sections relevant to the target file or its symbols."""
    readme_file = None
    for name in ("README.md", "readme.md", "README.rst"):
        cand = repo_path / name
        if cand.is_file():
            readme_file = cand
            break
    if readme_file is None:
        return ""

    try:
        text = readme_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""

    sections: List[tuple[int, str]] = []
    current_heading = "Overview"
    current_lines: List[str] = []
    stem = Path(file_path).stem.lower()
    keywords = {s.lower() for s in symbol_names if len(s) >= 3}
    if len(stem) >= 3:
        keywords.add(stem)

    def _flush() -> None:
        body = "\n".join(current_lines).strip()
        if not body:
            return
        low = f"{current_heading}\n{body}".lower()
        score = sum(2 for kw in keywords if kw in low)
        if any(w in low for w in ("api", "endpoint", "auth", "permission", "rule", "behavior", "return")):
            score += 1
        if score > 0:
            sections.append((score, f"## {current_heading}\n{body[:700]}"))

    for line in text.splitlines():
        if line.startswith("#"):
            _flush()
            current_heading = line.lstrip("#").strip() or "Section"
            current_lines = []
        else:
            current_lines.append(line)
    _flush()

    if not sections:
        return text[:min(len(text), 800)]

    sections.sort(key=lambda x: x[0], reverse=True)
    out: List[str] = []
    total = 0
    for _score, sec in sections[:4]:
        if total + len(sec) > max_chars:
            break
        out.append(sec)
        total += len(sec)
    return "\n\n".join(out)


def extract_openapi_specs(repo_path: Path, max_chars: int = 1200) -> str:
    """Summarize OpenAPI spec files (`openapi.json` / `openapi.yaml`) if present."""
    for fname in ("openapi.json", "openapi.yaml", "openapi.yml"):
        fpath = repo_path / fname
        if fpath.is_file():
            try:
                raw = fpath.read_text(encoding="utf-8", errors="replace")
                return f"[{fname}]\n{raw[:max_chars]}"
            except OSError:
                pass
    return ""


def is_sensitive_env_file(rel_path: str) -> bool:
    """Return True if a path points to a `.env` secret file (excluding `.env.example`)."""
    name = Path(rel_path.replace("\\", "/")).name.lower()
    if name == ".env.example":
        return False
    return name == ".env" or name.startswith(".env.")


def read_file_window(
    repo_path: Path,
    rel_path: str,
    start_line: int = 1,
    end_line: Optional[int] = None,
    max_lines: int = 150,
) -> FileWindowResult:
    """Read a bounded window of a repository file (capped at `max_lines`, default 150)."""
    repo_root = repo_path.resolve()
    clean_rel = rel_path.replace("\\", "/").lstrip("/")
    if is_sensitive_env_file(clean_rel):
        raise ValueError(f"Access to environment secret file blocked: {rel_path}")
    target = (repo_root / clean_rel).resolve()
    try:
        target.relative_to(repo_root)
    except ValueError as exc:
        raise ValueError(f"Path traversal blocked: {rel_path}") from exc

    if not target.is_file():
        raise FileNotFoundError(f"File not found: {rel_path}")

    all_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    total_lines = len(all_lines)
    if total_lines == 0:
        return FileWindowResult(
            file_path=clean_rel,
            start_line=1,
            end_line=0,
            total_lines=0,
            truncated=False,
            content="(empty file)",
        )

    s = max(1, int(start_line))
    requested_end = int(end_line) if end_line is not None else (s + max_lines - 1)
    capped_end = min(requested_end, s + max_lines - 1, total_lines)
    truncated = capped_end < requested_end or (s > 1) or (capped_end < total_lines)

    numbered = [
        f"{idx:>4d} | {all_lines[idx - 1]}" for idx in range(s, capped_end + 1)
    ]
    return FileWindowResult(
        file_path=clean_rel,
        start_line=s,
        end_line=capped_end,
        total_lines=total_lines,
        truncated=truncated,
        content="\n".join(numbered),
    )


def search_code(
    repo_path: Path,
    query: str,
    file_glob: Optional[str] = None,
    max_results: int = 50,
) -> List[SearchHit]:
    """Search repository code using ripgrep (`rg`) with pure-Python regex fallback."""
    repo_root = repo_path.resolve()
    rg_bin = shutil.which("rg")
    hits: List[SearchHit] = []

    if rg_bin:
        cmd = [
            rg_bin,
            "--no-heading",
            "--line-number",
            "--color",
            "never",
            "--max-count",
            "10",
            "--glob",
            "!.env",
            "--glob",
            "!.env.*",
        ]
        if file_glob:
            cmd.extend(["--glob", file_glob])
        cmd.extend([query, "."])
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        for line in proc.stdout.splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and parts[1].isdigit():
                rel = parts[0].lstrip("./").replace("\\", "/")
                if is_sensitive_env_file(rel):
                    continue
                hits.append(SearchHit(file_path=rel, line=int(parts[1]), text=parts[2][:220]))
                if len(hits) >= max_results:
                    break
        return hits

    # Pure-Python regex fallback when rg binary is absent on host
    try:
        pattern = re.compile(query)
    except re.error:
        pattern = re.compile(re.escape(query))

    for root, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for fname in files:
            full = Path(root) / fname
            if full.stat().st_size > 512_000:
                continue
            rel = full.relative_to(repo_root).as_posix()
            if is_sensitive_env_file(rel):
                continue
            if file_glob and not full.match(file_glob):
                continue
            try:
                text = full.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for idx, ln in enumerate(text.splitlines(), start=1):
                if pattern.search(ln):
                    hits.append(SearchHit(file_path=rel, line=idx, text=ln.strip()[:220]))
                    if len(hits) >= max_results:
                        return hits
    return hits
