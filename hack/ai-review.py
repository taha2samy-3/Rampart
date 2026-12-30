#!/usr/bin/env python3
"""Full-repository pull request reviewer powered by OpenRouter (default: qwen/qwen4-max).

Zero third-party dependencies. Runs from .github/workflows/ai-review.yml on a trusted
default-branch checkout while reading PR head code strictly as static text files through
bounded, read-only tools (read_file, list_dir, search_text, get_pr_diff) — never executing
untrusted PR code or shell commands.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_MODEL = "qwen/qwen4-max"
DEFAULT_REASONING_EFFORT = "medium"
DEFAULT_MAX_TOOL_TURNS = 24
DEFAULT_AUDIT_MAX_TURNS = 45
MAX_TOKENS = 49152
DEFAULT_TURN_DELAY_SECONDS = 3.2
MAX_OPENROUTER_RETRIES = 6
MAX_INLINE_DIFF_CHARS = 80_000
MAX_TOOL_OUTPUT_CHARS = 24_000
MAX_READ_LINES = 400
MAX_SEARCH_MATCHES = 60
MAX_LIST_ENTRIES = 200
MAX_COMMENT_CHARS = 60_000
MAX_AGENTS_CHARS = 16_000
MAX_FILES_PAGES = 3

# Large generated files skipped from inline diff overview (still readable on demand via read_file/get_pr_diff).
SKIP_DIFF_PATHS = {
    "web/src/api/schema.d.ts",
    "internal/query/openapi.json",
    "deploy/rampart-crds.yaml",
    "go.sum",
    "package-lock.json",
    "web/package-lock.json",
    "bun.lock",
    "bun.lockb",
    "web/bun.lock",
    "web/bun.lockb",
}

SKIP_SEARCH_DIRS = {".git", "node_modules", ".cache", "dist", "build", "__pycache__"}
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".wasm",
    ".gz", ".tar", ".zip", ".tgz", ".woff", ".woff2", ".ttf", ".bin", ".exe",
}

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a text file in full or by line range from the checked-out PR repository.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Repository-relative file path."},
                    "start_line": {"type": "integer", "description": "1-indexed start line (default 1)."},
                    "end_line": {"type": "integer", "description": "1-indexed inclusive end line (at most 400 lines per call)."},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_dir",
            "description": "List files and subdirectories at a repository-relative directory path.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Repository-relative directory path (default '.')."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_text",
            "description": "Search text or regex across the entire PR repository to find callers, definitions, migrations, tests, and schema references.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Literal substring or regex pattern to search for."},
                    "path": {"type": "string", "description": "Optional repository-relative directory or file to scope search (default '.')."},
                    "regex": {"type": "boolean", "description": "Treat query as a Python regular expression (default false)."},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_pr_diff",
            "description": "Return the unified git diff for a specific changed file path (or summary of all diff sections when path is empty).",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Changed file path to fetch diff for (omit for index of diff sections)."},
                },
            },
        },
    },
]


def should_skip_diff(path: str) -> bool:
    if path in SKIP_DIFF_PATHS:
        return True
    return path.endswith((".min.js", ".min.css", ".lock"))


def github_request(
    url: str,
    token: str,
    *,
    method: str = "GET",
    accept: str = "application/vnd.github+json",
    payload: dict | None = None,
) -> tuple[bytes, dict[str, str]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "rampart-ai-review",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read(), dict(resp.headers.items())


def fetch_pr_files(repo: str, pr_number: str, token: str) -> list[dict]:
    files: list[dict] = []
    for page in range(1, MAX_FILES_PAGES + 1):
        url = f"https://api.github.com/repos/{repo}/pulls/{pr_number}/files?per_page=100&page={page}"
        raw, _ = github_request(url, token)
        batch = json.loads(raw.decode("utf-8"))
        if not batch:
            break
        files.extend(batch)
        if len(batch) < 100:
            break
    return files


def split_diff_sections(diff_text: str) -> list[tuple[str, str]]:
    if not diff_text.strip():
        return []
    parts = re.split(r"(?m)^(?=diff --git )", diff_text)
    sections: list[tuple[str, str]] = []
    for part in parts:
        if not part.strip():
            continue
        m = re.match(r"^diff --git a/(.+?) b/(.+?)\r?\n", part)
        path = m.group(2) if m else "unknown"
        sections.append((path, part))
    return sections


def filter_diff(
    diff_text: str, max_chars: int = MAX_INLINE_DIFF_CHARS
) -> tuple[str, list[str], list[str], dict[str, str]]:
    kept: list[str] = []
    skipped_generated: list[str] = []
    skipped_size: list[str] = []
    by_path: dict[str, str] = {}
    used = 0
    for path, section in split_diff_sections(diff_text):
        by_path[path] = section
        if should_skip_diff(path):
            skipped_generated.append(path)
            continue
        if used + len(section) > max_chars:
            skipped_size.append(path)
            continue
        kept.append(section)
        used += len(section)
    return "".join(kept), skipped_generated, skipped_size, by_path


class RepoTools:
    """Strictly read-only static file tools confined to repo_root."""

    def __init__(self, repo_root: Path, diff_by_path: dict[str, str]) -> None:
        self.root = repo_root.resolve()
        self.diff_by_path = diff_by_path
        self.inspected_files: set[str] = set()
        self.call_log: list[str] = []

    def _safe_path(self, rel: str) -> Path:
        raw = (rel or ".").strip()
        if raw.startswith(("/", "\\")):
            raise ValueError(f"path must be repository-relative: {rel!r}")
        cleaned = raw or "."
        target = (self.root / cleaned).resolve()
        if target != self.root and self.root not in target.parents:
            raise ValueError(f"path escapes repository root: {rel!r}")
        if target != self.root:
            parts = target.relative_to(self.root).parts
            if ".git" in parts:
                raise ValueError("access to .git is forbidden")
        return target

    def read_file(self, path: str, start_line: int = 1, end_line: int | None = None) -> str:
        target = self._safe_path(path)
        if not target.is_file():
            return f"ERROR: file not found: {path}"
        if target.suffix.lower() in BINARY_SUFFIXES:
            return f"ERROR: binary file skipped: {path}"
        rel = str(target.relative_to(self.root))
        try:
            raw = target.read_bytes()
        except OSError as exc:
            return f"ERROR: cannot read {rel}: {exc}"
        if b"\x00" in raw[:4096]:
            return f"ERROR: binary content skipped: {rel}"
        lines = raw.decode("utf-8", errors="replace").splitlines()
        total = len(lines)
        start = max(1, int(start_line or 1))
        if end_line is None:
            end = min(total, start + MAX_READ_LINES - 1)
        else:
            end = min(total, int(end_line), start + MAX_READ_LINES - 1)
        if start > total and total > 0:
            return f"{rel}: requested start_line {start} exceeds total lines ({total})."
        self.inspected_files.add(rel)
        body = [f"{i}: {lines[i - 1]}" for i in range(start, end + 1)]
        text = "\n".join(body)
        if len(text) > MAX_TOOL_OUTPUT_CHARS:
            text = text[:MAX_TOOL_OUTPUT_CHARS] + "\n... [truncated]"
        header = f"=== {rel} (lines {start}-{end} of {total}) ==="
        if end < total:
            header += f" [more lines remain; call read_file with start_line={end + 1}]"
        return f"{header}\n{text}"

    def list_dir(self, path: str = ".") -> str:
        target = self._safe_path(path)
        if not target.is_dir():
            return f"ERROR: directory not found: {path}"
        entries = sorted(
            (p for p in target.iterdir() if p.name != ".git"),
            key=lambda p: (not p.is_dir(), p.name.lower()),
        )
        lines = [f"{p.name}/" if p.is_dir() else p.name for p in entries[:MAX_LIST_ENTRIES]]
        if len(entries) > MAX_LIST_ENTRIES:
            lines.append(f"... [{len(entries) - MAX_LIST_ENTRIES} more entries omitted]")
        rel = "." if target == self.root else str(target.relative_to(self.root))
        return f"=== dir: {rel} ({len(entries)} entries) ===\n" + "\n".join(lines)

    def search_text(self, query: str, path: str = ".", regex: bool = False) -> str:
        if not query:
            return "ERROR: query must not be empty"
        target = self._safe_path(path)
        if not target.exists():
            return f"ERROR: path not found: {path}"
        matcher = re.compile(query) if regex else None
        candidates: list[Path] = []
        if target.is_file():
            candidates = [target]
        else:
            for root_dir, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_SEARCH_DIRS)
                for fn in sorted(files):
                    fp = Path(root_dir) / fn
                    if fp.is_symlink():  # a link of the pull request could name any file of the runner
                        continue
                    if fp.suffix.lower() not in BINARY_SUFFIXES:
                        candidates.append(fp)

        hits: list[str] = []
        for fp in candidates:
            if len(hits) >= MAX_SEARCH_MATCHES:
                break
            try:
                raw = fp.read_bytes()
            except OSError:
                continue
            if len(raw) > 2 * 1024 * 1024 or b"\x00" in raw[:4096]:
                continue
            rel = str(fp.relative_to(self.root))
            text = raw.decode("utf-8", errors="replace")
            for idx, line in enumerate(text.splitlines(), 1):
                matched = bool(matcher.search(line)) if matcher else (query in line)
                if matched:
                    hits.append(f"{rel}:{idx}: {line[:220]}")
                    if len(hits) >= MAX_SEARCH_MATCHES:
                        break
        if not hits:
            return f"No matches for {query!r} under {path or '.'}."
        out = "\n".join(hits)
        if len(hits) >= MAX_SEARCH_MATCHES:
            out += f"\n... [stopped at {MAX_SEARCH_MATCHES} matches; narrow query or path]"
        return out

    def get_pr_diff(self, path: str = "") -> str:
        p = (path or "").strip()
        if not p:
            return "Changed diff sections:\n" + "\n".join(
                f"- `{k}` ({len(v)} chars)" for k, v in sorted(self.diff_by_path.items())
            )
        diff = self.diff_by_path.get(p)
        if diff is None:
            return f"ERROR: no diff section for {p!r}"
        if len(diff) > MAX_TOOL_OUTPUT_CHARS:
            return diff[:MAX_TOOL_OUTPUT_CHARS] + "\n... [diff truncated; use read_file for full file]"
        return diff

    def execute(self, name: str, raw_args: str) -> str:
        try:
            args = json.loads(raw_args) if raw_args else {}
        except json.JSONDecodeError as exc:
            return f"ERROR: invalid JSON arguments: {exc}"
        if not isinstance(args, dict):
            return "ERROR: tool arguments must be a JSON object"
        try:
            if name == "read_file":
                self.call_log.append(f"read_file({args.get('path', '')}, {args.get('start_line', 1)}-{args.get('end_line', 'auto')})")
                return self.read_file(
                    str(args.get("path", "")),
                    int(args.get("start_line") or 1),
                    int(args["end_line"]) if args.get("end_line") is not None else None,
                )
            if name == "list_dir":
                self.call_log.append(f"list_dir({args.get('path', '.')})")
                return self.list_dir(str(args.get("path") or "."))
            if name == "search_text":
                self.call_log.append(f"search_text({args.get('query', '')!r}, path={args.get('path', '.')!r})")
                return self.search_text(
                    str(args.get("query", "")),
                    str(args.get("path") or "."),
                    bool(args.get("regex", False)),
                )
            if name == "get_pr_diff":
                self.call_log.append(f"get_pr_diff({args.get('path', '')})")
                return self.get_pr_diff(str(args.get("path") or ""))
            return f"ERROR: unknown tool {name!r}"
        except Exception as exc:
            return f"ERROR: {exc}"


def parse_openrouter_retry_wait(headers: dict[str, str], body: str, attempt: int) -> float:
    """Computes a bounded retry wait from Retry-After or OpenRouter X-RateLimit-Reset (seconds or ms epoch)."""
    now = time.time()
    norm = {k.lower(): v for k, v in headers.items()}
    ra = (norm.get("retry-after") or "").strip()
    if ra:
        try:
            secs = float(ra)
            if secs > 0:
                return min(max(secs + 1.0, 5.0), 70.0)
        except ValueError:
            pass
    reset_raw = (norm.get("x-ratelimit-reset") or "").strip()
    if not reset_raw:
        try:
            parsed = json.loads(body)
            meta_headers = (parsed.get("error") or {}).get("metadata", {}).get("headers") or {}
            reset_raw = str(meta_headers.get("X-RateLimit-Reset") or meta_headers.get("x-ratelimit-reset") or "").strip()
        except Exception:
            reset_raw = ""
    if reset_raw:
        try:
            epoch = float(reset_raw)
            if epoch > 1e12:  # OpenRouter sends millisecond timestamps.
                epoch /= 1000.0
            wait = epoch - now + 1.5
            if wait > 0:
                return min(max(wait, 5.0), 70.0)
        except ValueError:
            pass
    return min(max(10.0 * (attempt + 1), 5.0), 70.0)


def call_openrouter(
    api_key: str,
    model: str,
    repo: str,
    messages: list[dict],
    *,
    tools: list[dict] | None = None,
    reasoning_effort: str = "",
) -> dict:
    payload: dict = {
        "model": model,
        "temperature": 0.2,
        "max_tokens": MAX_TOKENS,
        "messages": messages,
    }
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"
    if reasoning_effort and model.startswith("qwen/qwen4"):
        payload["reasoning"] = {"effort": reasoning_effort}
    data = json.dumps(payload).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": f"https://github.com/{repo}",
        "X-Title": "Rampart AI PR Reviewer",
    }

    last_err: Exception | None = None
    for attempt in range(MAX_OPENROUTER_RETRIES + 1):
        req = urllib.request.Request(
            OPENROUTER_URL, data=data, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")[:800]
            if err.code in (429, 502, 503, 504) and attempt < MAX_OPENROUTER_RETRIES:
                wait_s = parse_openrouter_retry_wait(dict(err.headers.items()), body, attempt)
                print(f"OpenRouter HTTP {err.code}; waiting {wait_s:.1f}s before retry {attempt + 1}/{MAX_OPENROUTER_RETRIES}", flush=True)
                time.sleep(wait_s)
                last_err = RuntimeError(f"OpenRouter HTTP {err.code}: {body}")
                continue
            raise RuntimeError(f"OpenRouter HTTP {err.code}: {body}") from err
        except (urllib.error.URLError, TimeoutError) as err:
            last_err = err
            if attempt < MAX_OPENROUTER_RETRIES:
                wait_s = min(5.0 * (attempt + 1), 30.0)
                print(f"OpenRouter network error; waiting {wait_s:.1f}s before retry {attempt + 1}/{MAX_OPENROUTER_RETRIES}", flush=True)
                time.sleep(wait_s)
                continue
            raise RuntimeError(f"OpenRouter network error: {err}") from err
    raise RuntimeError(f"OpenRouter failed after retries: {last_err}")


def merge_usage(total: dict, usage: dict) -> None:
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        val = usage.get(key)
        if isinstance(val, (int, float)):
            total[key] = int(total.get(key, 0) + val)
    cost = usage.get("cost")
    if isinstance(cost, (int, float)):
        total["cost"] = float(total.get("cost", 0.0) + cost)
    details = usage.get("completion_tokens_details") or {}
    rt = details.get("reasoning_tokens")
    if isinstance(rt, (int, float)):
        total["reasoning_tokens"] = int(total.get("reasoning_tokens", 0) + rt)


def extract_review_text(response: dict) -> tuple[str, str]:
    choices = response.get("choices") or []
    if not choices:
        raise RuntimeError(f"OpenRouter returned no choices: {json.dumps(response)[:500]}")
    choice = choices[0]
    finish = str(choice.get("finish_reason") or "unknown")
    message = choice.get("message") or {}
    content = message.get("content")
    if isinstance(content, list):
        content = "".join(
            part.get("text", "") for part in content if isinstance(part, dict)
        )
    text = (content or "").strip()
    if not text:
        raise RuntimeError(f"OpenRouter returned empty content (finish_reason={finish}).")
    return text, finish


def run_agent_review(
    api_key: str,
    model: str,
    repo: str,
    system_prompt: str,
    user_prompt: str,
    repo_tools: RepoTools | None,
    *,
    tools: list[dict] | None = None,
    reasoning_effort: str = "",
    max_turns: int = DEFAULT_MAX_TOOL_TURNS,
) -> tuple[str, str, dict, int]:
    active_tools = TOOLS if tools is None else tools
    messages: list[dict] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    total_usage: dict = {}
    turns = 0

    if repo_tools is None:
        resp = call_openrouter(api_key, model, repo, messages, reasoning_effort=reasoning_effort)
        merge_usage(total_usage, resp.get("usage") or {})
        text, finish = extract_review_text(resp)
        return text, finish, total_usage, 1

    turn_delay = float(os.environ.get("TURN_DELAY_SECONDS", str(DEFAULT_TURN_DELAY_SECONDS)).strip() or DEFAULT_TURN_DELAY_SECONDS)
    last_call_at = 0.0

    for turn in range(1, max_turns + 1):
        turns = turn
        allow_tools = turn < max_turns
        if not allow_tools:
            messages.append({
                "role": "user",
                "content": (
                    "You have reached the tool inspection limit. Write the complete final Markdown code review now "
                    "using only what you verified in the diff and files you read."
                ),
            })
        if last_call_at > 0 and turn_delay > 0:
            elapsed = time.monotonic() - last_call_at
            if elapsed < turn_delay:
                time.sleep(turn_delay - elapsed)
        last_call_at = time.monotonic()
        resp = call_openrouter(
            api_key,
            model,
            repo,
            messages,
            tools=active_tools if allow_tools else None,
            reasoning_effort=reasoning_effort,
        )
        merge_usage(total_usage, resp.get("usage") or {})
        choices = resp.get("choices") or []
        if not choices:
            raise RuntimeError(f"OpenRouter returned no choices on turn {turn}.")
        choice = choices[0]
        finish = str(choice.get("finish_reason") or "unknown")
        msg = choice.get("message") or {}
        tool_calls = msg.get("tool_calls") or []

        if not tool_calls or not allow_tools:
            text, finish = extract_review_text(resp)
            return text, finish, total_usage, turns

        assistant_msg: dict = {
            "role": "assistant",
            "content": msg.get("content"),
            "tool_calls": tool_calls,
        }
        if msg.get("reasoning_details") is not None:
            assistant_msg["reasoning_details"] = msg["reasoning_details"]
        messages.append(assistant_msg)

        for tc in tool_calls:
            fn = tc.get("function") or {}
            name = str(fn.get("name") or "")
            raw_args = str(fn.get("arguments") or "{}")
            result = repo_tools.execute(name, raw_args)
            print(f"  [turn {turn}] {name} -> {len(result)} chars", flush=True)
            messages.append({
                "role": "tool",
                "tool_call_id": tc.get("id", ""),
                "content": result,
            })

    raise RuntimeError("Review loop exited without producing a report.")


def parse_command(event_name: str, body: str, focus_input: str, mode_input: str = "") -> tuple[str, str]:
    if event_name == "workflow_dispatch":
        mode = (mode_input or "pr").strip().lower()
        if mode not in ("pr", "audit"):
            raise RuntimeError(f"Unsupported REVIEW_MODE: {mode!r}")
        return mode, focus_input.strip()
    stripped = body.strip()
    m = re.match(r"^/(test|audit)(?:\s+(.*))?$", stripped, flags=re.DOTALL)
    if not m:
        raise SystemExit("Comment does not start with /test or /audit; exiting safely.")
    mode = "audit" if m.group(1) == "audit" else "pr"
    return mode, (m.group(2) or "").strip()


def build_repo_tree_summary(repo_root: Path) -> str:
    """Builds a compact top-level directory overview so /audit starts with the full map of the codebase."""
    lines: list[str] = []
    for base in (".", "cmd", "internal", "web/src", "deploy", "docs", "hack"):
        target = repo_root / base
        if not target.is_dir():
            continue
        entries = sorted(
            (p for p in target.iterdir() if p.name not in SKIP_SEARCH_DIRS and not p.name.startswith(".env")),
            key=lambda p: (not p.is_dir(), p.name.lower()),
        )
        names = [f"{p.name}/" if p.is_dir() else p.name for p in entries[:80]]
        if len(entries) > 80:
            names.append(f"... (+{len(entries) - 80} more)")
        lines.append(f"- `{base}/`: " + ", ".join(names))
    return "\n".join(lines)


def build_audit_prompts(
    repo: str,
    repo_root: Path,
    agents_md: str,
    extra_focus: str,
    ref_label: str,
) -> tuple[str, str]:
    system_prompt = (
        "You are a senior principal software & security engineer performing a standalone FULL-REPOSITORY audit "
        "of the Rampart ASPM codebase (Go backend, PostgreSQL with FORCE ROW LEVEL SECURITY, Kubernetes CRDs/Helm, "
        "React/TypeScript frontend).\n\n"
        "You have read-only tools (`read_file`, `list_dir`, `search_text`) covering the ENTIRE repository. "
        "This is NOT a single-PR diff review — systematically inspect representative and high-risk modules across "
        "`cmd/`, `internal/` (auth, query, store, migrations, ingest, analysis, registry, operator, connectors), "
        "`web/src/`, `deploy/` (CRDs & Helm), and `.github/workflows/`.\n"
        "Batch independent tool calls in parallel turns to cover broad ground cleanly. "
        "Be strictly grounded in code you actually read; never invent bugs, line numbers, APIs, or metrics. "
        "Explicitly list areas you did not reach so the report stays 100% honest.\n\n"
        "Output clean, complete Markdown with these exact sections:\n"
        "1. **Executive Summary & Risk Rating** (overall health and top 3–5 priorities).\n"
        "2. **Critical & High Findings** (security flaws, auth/RBAC/RLS bypasses, data loss, race conditions, broken migrations, supply-chain issues).\n"
        "3. **Medium & Low Findings** (bugs, silent errors, unbounded caches/memory leaks, performance risks, UI/honesty/accessibility issues).\n"
        "4. **Rampart Guardrails Audit** (zero-mock principle, CRD mirror/bundle/compat, RLS & schema versioning, OpenAPI sync, single-flight/rate limits).\n"
        "5. **Test Coverage & Reliability Gaps** (missing unit/integration/e2e/migration tests).\n"
        "6. **Areas Not Inspected** (honest list of subsystems not yet read).\n"
        "7. **Prioritized Remediation Plan** (concrete follow-up PRs ordered by impact)."
    )
    if agents_md:
        system_prompt += f"\n\n### Project Rules (AGENTS.md)\n{agents_md[:MAX_AGENTS_CHARS]}"

    tree = build_repo_tree_summary(repo_root)
    user_parts = [
        f"## Full Repository Audit: `{repo}` (`{ref_label}`)",
        "",
        "### Repository Map",
        tree or "(empty)",
    ]
    if extra_focus:
        user_parts.extend(["", "### Audit Scope / Extra Instructions", extra_focus])
    user_parts.extend([
        "",
        "Start by surveying high-risk entry points across backend, store/migrations, auth/RLS, operator/CRDs, Helm, workflows, and frontend, then produce the complete Markdown audit report.",
    ])
    return system_prompt, "\n".join(user_parts)


def build_audit_report_markdown(
    repo: str,
    ref_label: str,
    model: str,
    run_url: str,
    usage: dict,
    finish_reason: str,
    turns: int,
    inspected_files: list[str],
    call_log: list[str],
    extra_focus: str,
    review_text: str,
) -> str:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    prompt_toks = usage.get("prompt_tokens", "n/a")
    comp_toks = usage.get("completion_tokens", "n/a")
    reasoning_toks = usage.get("reasoning_tokens", 0)
    total_toks = usage.get("total_tokens", "n/a")
    cost = usage.get("cost")
    cost_str = f"${cost:.5f}" if isinstance(cost, (int, float)) else "n/a"

    lines = [
        f"# Full Repository AI Audit — `{repo}` (`{ref_label}`)",
        "",
        f"- **Model**: `{model}` (via OpenRouter)",
        f"- **Mode**: Full-repository audit (`{turns}` turn{'s' if turns != 1 else ''}, `{len(call_log)}` tool call{'s' if len(call_log) != 1 else ''}, `{len(inspected_files)}` files read)",
        f"- **Generated**: {now}",
        f"- **Tokens**: prompt `{prompt_toks}` / completion `{comp_toks}` (reasoning `{reasoning_toks}`) / total `{total_toks}` (cost: `{cost_str}`)",
        f"- **Finish reason**: `{finish_reason}`",
    ]
    if run_url:
        lines.append(f"- **Workflow run & downloadable `.md` artifact**: {run_url}")
    if extra_focus:
        lines.append(f"- **Scope / focus**: {extra_focus}")

    lines.extend(["", "---", "", review_text, "", "---", "", f"## Files Inspected ({len(inspected_files)})", ""])
    if inspected_files:
        lines.extend(f"- `{p}`" for p in sorted(inspected_files))
    else:
        lines.append("None recorded.")

    if call_log:
        lines.extend([
            "",
            "<details>",
            f"<summary>Tool calls executed ({len(call_log)})</summary>",
            "",
            *(f"- `{c}`" for c in call_log),
            "",
            "</details>",
        ])
    if finish_reason == "length":
        lines.extend([
            "",
            "> **Warning**: Model output hit `max_tokens` (`finish_reason=length`) and may be truncated.",
        ])
    lines.append("")
    return "\n".join(lines)


def build_prompts(
    pr: dict,
    files: list[dict],
    diff_text: str,
    skipped_generated: list[str],
    skipped_size: list[str],
    agents_md: str,
    extra_focus: str,
    full_repo_enabled: bool,
) -> tuple[str, str]:
    tool_guidance = (
        "You have read-only tools (`read_file`, `list_dir`, `search_text`, `get_pr_diff`) giving full access "
        "to the ENTIRE checked-out PR repository — NOT just the diff hunks.\n"
        "Before writing your final report:\n"
        "- Inspect full changed files where context matters (not only +/- lines).\n"
        "- Use `search_text` to check callers, callees, SQL schemas, prior migrations, RLS policies, CRDs, Helm charts, and frontend bindings across the whole repo.\n"
        "- Verify claims directly (e.g. compare SQL backfills against Go canonicalization functions, check all callers of modified functions, check test assertions).\n"
        "- Batch independent tool calls together in parallel turns to stay thorough and efficient.\n"
        if full_repo_enabled
        else "Review the provided unified diff thoroughly."
    )

    system_prompt = (
        "You are a senior principal software & security engineer performing a thorough, full-repository pull request review "
        "for the Rampart ASPM repository (Go backend, PostgreSQL with FORCE ROW LEVEL SECURITY, Kubernetes CRDs/Helm, "
        "React/TypeScript frontend).\n\n"
        f"{tool_guidance}\n\n"
        "Be strictly grounded in code you actually read. Never invent bugs, line numbers, APIs, or metrics. "
        "Clearly distinguish confirmed defects from questions or suggestions.\n\n"
        "Output clean, complete Markdown with these exact sections:\n"
        "1. **Verdict** (`APPROVE`, `COMMENT`, or `REQUEST_CHANGES`) with a concise 2-3 sentence summary.\n"
        "2. **Critical & High Issues** (bugs, security flaws, auth/RLS bypasses, data loss, race conditions, broken migrations).\n"
        "3. **Medium & Low Issues** (edge cases, error handling, maintainability, UI/UX or accessibility gaps).\n"
        "4. **Rampart Guardrails Check** (zero-mock honesty, CRD mirror/bundle/compat, RLS & schema version bump, OpenAPI sync, single-flight/rate limits).\n"
        "5. **Test Coverage Assessment** (what is tested vs missing tests worth adding).\n"
        "6. **Actionable Checklist** (concrete next steps ordered by priority).\n\n"
        "Cite exact file paths, line numbers, and symbols for every finding. If a section has no findings, explicitly write 'None found'."
    )
    if agents_md:
        system_prompt += f"\n\n### Project Rules (AGENTS.md)\n{agents_md[:MAX_AGENTS_CHARS]}"

    file_lines = [
        f"- `{f.get('filename')}` ({f.get('status')}, +{f.get('additions', 0)}/-{f.get('deletions', 0)})"
        for f in files
    ]
    notes: list[str] = []
    if skipped_generated:
        notes.append(
            "Generated/lock files omitted from inline diff overview (still accessible via `get_pr_diff`/`read_file`): "
            + ", ".join(f"`{p}`" for p in skipped_generated)
        )
    if skipped_size:
        notes.append(
            "Files omitted from inline diff overview due to size cap — inspect them via `get_pr_diff`/`read_file`: "
            + ", ".join(f"`{p}`" for p in skipped_size)
        )

    user_parts = [
        f"## Pull Request #{pr['number']}: {pr.get('title', '')}",
        f"- Base: `{pr.get('base', {}).get('ref', '')}` <- Head: `{pr.get('head', {}).get('ref', '')}` (`{pr.get('head', {}).get('sha', '')[:12]}`)",
        f"- Author: `{pr.get('user', {}).get('login', '')}`",
        "",
        "### PR Description",
        (pr.get("body") or "(No description provided)").strip(),
        "",
        f"### Changed Files ({len(files)})",
        "\n".join(file_lines) if file_lines else "(None)",
    ]
    if extra_focus:
        user_parts.extend(["", "### Extra Instructions from Reviewer", extra_focus])
    if notes:
        user_parts.extend(["", "### Inline Diff Omissions", "\n".join(f"- {n}" for n in notes)])
    user_parts.extend(["", "### Inline Diff Overview", "```diff", diff_text.strip(), "```"])
    return system_prompt, "\n".join(user_parts)


def build_report_markdown(
    pr: dict,
    model: str,
    run_url: str,
    usage: dict,
    finish_reason: str,
    turns: int,
    files: list[dict],
    skipped_generated: list[str],
    skipped_size: list[str],
    inspected_files: list[str],
    call_log: list[str],
    extra_focus: str,
    review_text: str,
    mode_label: str,
) -> str:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    prompt_toks = usage.get("prompt_tokens", "n/a")
    comp_toks = usage.get("completion_tokens", "n/a")
    reasoning_toks = usage.get("reasoning_tokens", 0)
    total_toks = usage.get("total_tokens", "n/a")
    cost = usage.get("cost")
    cost_str = f"${cost:.5f}" if isinstance(cost, (int, float)) else "n/a"

    gen_set = set(skipped_generated)
    size_set = set(skipped_size)
    inspected_set = set(inspected_files)
    table_rows = []
    for f in files:
        name = f.get("filename", "")
        if name in inspected_set:
            status = "Full file read + diff"
        elif name in gen_set:
            status = "Generated (listed)"
        elif name in size_set:
            status = "Diff via tool / omitted"
        else:
            status = "Inline diff"
        table_rows.append(
            f"| `{name}` | {f.get('status', '')} | +{f.get('additions', 0)} / -{f.get('deletions', 0)} | {status} |"
        )

    lines = [
        f"# AI Code Review — PR #{pr['number']}: {pr.get('title', '')}",
        "",
        f"- **Model**: `{model}` (via OpenRouter)",
        f"- **Mode**: {mode_label} (`{turns}` turn{'s' if turns != 1 else ''}, `{len(call_log)}` tool call{'s' if len(call_log) != 1 else ''})",
        f"- **Generated**: {now}",
        f"- **PR**: {pr.get('html_url', '')}",
        f"- **Head SHA**: `{pr.get('head', {}).get('sha', '')[:12]}`",
        f"- **Tokens**: prompt `{prompt_toks}` / completion `{comp_toks}` (reasoning `{reasoning_toks}`) / total `{total_toks}` (cost: `{cost_str}`)",
        f"- **Finish reason**: `{finish_reason}`",
    ]
    if run_url:
        lines.append(f"- **Workflow run & downloadable `.md` artifact**: {run_url}")
    if extra_focus:
        lines.append(f"- **Focus instructions**: {extra_focus}")

    lines.extend(["", "---", "", review_text, "", "---", "", f"## Changed Files ({len(files)})", ""])
    if table_rows:
        lines.extend(
            [
                "| File | Change | Lines | Coverage |",
                "| --- | --- | --- | --- |",
                *table_rows,
            ]
        )
    else:
        lines.append("No changed files returned.")

    if inspected_files:
        extra_context = [p for p in sorted(inspected_files) if p not in {f.get("filename", "") for f in files}]
        if extra_context:
            lines.extend(["", f"## Additional Repository Files Inspected ({len(extra_context)})", ""])
            lines.extend(f"- `{p}`" for p in extra_context)

    if call_log:
        lines.extend([
            "",
            "<details>",
            f"<summary>Tool calls executed ({len(call_log)})</summary>",
            "",
            *(f"- `{c}`" for c in call_log),
            "",
            "</details>",
        ])

    if finish_reason == "length":
        lines.extend([
            "",
            "> **Warning**: Model output hit `max_tokens` (`finish_reason=length`) and may be truncated.",
        ])
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    event_name = os.environ.get("EVENT_NAME", "")
    allowed_user = os.environ.get("ALLOWED_USER", "taha2samy-3").strip()
    comment_user = os.environ.get("COMMENT_USER", "").strip()
    if comment_user != allowed_user:
        print(f"Refusing to run for user {comment_user!r}; allowed user is {allowed_user!r}.", file=sys.stderr)
        return 1

    mode, extra_focus = parse_command(
        event_name,
        os.environ.get("COMMENT_BODY", ""),
        os.environ.get("FOCUS", ""),
        os.environ.get("REVIEW_MODE", ""),
    )

    api_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("OPENROUTER_API_KEY secret is empty or not configured.")
    gh_token = os.environ.get("GH_TOKEN", "").strip()
    if not gh_token:
        raise RuntimeError("GH_TOKEN is missing.")
    repo = os.environ["GITHUB_REPOSITORY"].strip()
    pr_number = str(os.environ.get("PR_NUMBER", "")).strip()

    model = os.environ.get("OPENROUTER_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL
    reasoning_effort = os.environ.get("REASONING_EFFORT", DEFAULT_REASONING_EFFORT).strip()
    default_turns = DEFAULT_AUDIT_MAX_TURNS if mode == "audit" else DEFAULT_MAX_TOOL_TURNS
    turns_env = "AUDIT_MAX_TURNS" if mode == "audit" else "MAX_TOOL_TURNS"
    max_turns = max(2, int(os.environ.get(turns_env, str(default_turns)).strip() or default_turns))
    run_url = os.environ.get("RUN_URL", "").strip()
    report_path = Path(os.environ.get("REPORT_PATH", "ai-review-report.md"))
    post_comment = os.environ.get("POST_COMMENT", "true").strip().lower() not in ("0", "false", "no")

    repo_root_env = os.environ.get("REPO_ROOT", "").strip()
    repo_root = Path(repo_root_env) if repo_root_env else Path(".")
    full_repo_enabled = repo_root.is_dir()

    agents_md = ""
    agents_file = Path("AGENTS.md")
    if agents_file.is_file():
        agents_md = agents_file.read_text(encoding="utf-8", errors="replace")

    if mode == "audit":
        if not full_repo_enabled:
            raise RuntimeError(f"Audit mode requires an existing REPO_ROOT directory, got {repo_root}")
        ref_label = f"PR #{pr_number}" if pr_number.isdigit() else "main"
        audit_tools = [t for t in TOOLS if t["function"]["name"] != "get_pr_diff"]
        repo_tools = RepoTools(repo_root, {})
        system_prompt, user_prompt = build_audit_prompts(repo, repo_root, agents_md, extra_focus, ref_label)
        print(
            f"Calling OpenRouter model={model} reasoning={reasoning_effort or 'default'} "
            f"mode='audit' max_turns={max_turns} ref={ref_label}",
            flush=True,
        )
        review_text, finish_reason, usage, turns = run_agent_review(
            api_key,
            model,
            repo,
            system_prompt,
            user_prompt,
            repo_tools,
            tools=audit_tools,
            reasoning_effort=reasoning_effort,
            max_turns=max_turns,
        )
        inspected = sorted(repo_tools.inspected_files)
        report_md = build_audit_report_markdown(
            repo=repo,
            ref_label=ref_label,
            model=model,
            run_url=run_url,
            usage=usage,
            finish_reason=finish_reason,
            turns=turns,
            inspected_files=inspected,
            call_log=repo_tools.call_log,
            extra_focus=extra_focus,
            review_text=review_text,
        )
    else:
        if not pr_number.isdigit():
            raise RuntimeError(f"Invalid PR number: {pr_number!r}")

        pr_raw, _ = github_request(f"https://api.github.com/repos/{repo}/pulls/{pr_number}", gh_token)
        pr = json.loads(pr_raw.decode("utf-8"))
        files = fetch_pr_files(repo, pr_number, gh_token)
        diff_raw, _ = github_request(
            f"https://api.github.com/repos/{repo}/pulls/{pr_number}",
            gh_token,
            accept="application/vnd.github.v3.diff",
        )
        diff_text, skipped_gen, skipped_size, diff_by_path = filter_diff(
            diff_raw.decode("utf-8", errors="replace")
        )
        if not diff_by_path:
            raise RuntimeError("PR diff is empty; nothing to review.")

        repo_tools = RepoTools(repo_root, diff_by_path) if full_repo_enabled else None
        system_prompt, user_prompt = build_prompts(
            pr, files, diff_text, skipped_gen, skipped_size, agents_md, extra_focus, full_repo_enabled
        )
        mode_label = "Full-repo read-only tools + diff" if full_repo_enabled else "Diff only"
        print(
            f"Calling OpenRouter model={model} reasoning={reasoning_effort or 'default'} "
            f"mode={mode_label!r} max_turns={max_turns} pr=#{pr_number} files={len(files)}",
            flush=True,
        )
        review_text, finish_reason, usage, turns = run_agent_review(
            api_key,
            model,
            repo,
            system_prompt,
            user_prompt,
            repo_tools,
            reasoning_effort=reasoning_effort,
            max_turns=max_turns,
        )

        inspected = sorted(repo_tools.inspected_files) if repo_tools else []
        call_log = repo_tools.call_log if repo_tools else []
        report_md = build_report_markdown(
            pr=pr,
            model=model,
            run_url=run_url,
            usage=usage,
            finish_reason=finish_reason,
            turns=turns,
            files=files,
            skipped_generated=skipped_gen,
            skipped_size=skipped_size,
            inspected_files=inspected,
            call_log=call_log,
            extra_focus=extra_focus,
            review_text=review_text,
            mode_label=mode_label,
        )

    report_path.write_text(report_md, encoding="utf-8")
    print(f"Saved report to {report_path} ({len(report_md)} chars, finish={finish_reason}, usage={usage})", flush=True)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write(report_md + "\n")

    if post_comment and pr_number.isdigit():
        comment_body = report_md
        if len(comment_body) > MAX_COMMENT_CHARS:
            comment_body = (
                comment_body[:MAX_COMMENT_CHARS].rstrip()
                + f"\n\n---\n\n> **Comment truncated** due to GitHub's comment size limit. "
                f"Download the complete `.md` report artifact from the workflow run: {run_url}\n"
            )
        github_request(
            f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments",
            gh_token,
            method="POST",
            payload={"body": comment_body},
        )
        print(f"Posted review comment to PR #{pr_number}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
