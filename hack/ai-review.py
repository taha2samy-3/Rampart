#!/usr/bin/env python3
"""Pull request reviewer powered by OpenRouter (default: qwen/qwen4-max).

Zero third-party dependencies. Intended to run from .github/workflows/ai-review.yml
on a trusted default-branch checkout so untrusted PR code never executes with secrets.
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
MAX_DIFF_CHARS = 240_000
MAX_COMMENT_CHARS = 60_000
MAX_AGENTS_CHARS = 16_000
MAX_FILES_PAGES = 3

# Large generated files whose raw hunks crowd out hand-written logic.
# They are still listed in the changed-files summary table.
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


def should_skip_diff(path: str) -> bool:
    if path in SKIP_DIFF_PATHS:
        return True
    if path.endswith(".min.js") or path.endswith(".min.css") or path.endswith(".lock"):
        return True
    return False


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
    """Splits a unified git diff into (path, section_text) tuples."""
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
    diff_text: str, max_chars: int = MAX_DIFF_CHARS
) -> tuple[str, list[str], list[str]]:
    """Drops noisy generated files and bounds total diff size while reporting every omitted file."""
    kept: list[str] = []
    skipped_generated: list[str] = []
    skipped_size: list[str] = []
    used = 0
    for path, section in split_diff_sections(diff_text):
        if should_skip_diff(path):
            skipped_generated.append(path)
            continue
        if used + len(section) > max_chars:
            skipped_size.append(path)
            continue
        kept.append(section)
        used += len(section)
    return "".join(kept), skipped_generated, skipped_size


def call_openrouter(
    api_key: str,
    model: str,
    repo: str,
    system_prompt: str,
    user_prompt: str,
) -> dict:
    payload = {
        "model": model,
        "temperature": 0.2,
        "max_tokens": 16384,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    data = json.dumps(payload).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": f"https://github.com/{repo}",
        "X-Title": "Rampart AI PR Reviewer",
    }

    last_err: Exception | None = None
    for attempt in range(3):
        req = urllib.request.Request(
            OPENROUTER_URL, data=data, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")[:500]
            if err.code in (429, 502, 503, 504) and attempt < 2:
                time.sleep(2 ** (attempt + 1))
                last_err = RuntimeError(f"OpenRouter HTTP {err.code}: {body}")
                continue
            raise RuntimeError(f"OpenRouter HTTP {err.code}: {body}") from err
        except (urllib.error.URLError, TimeoutError) as err:
            last_err = err
            if attempt < 2:
                time.sleep(2 ** (attempt + 1))
                continue
            raise RuntimeError(f"OpenRouter network error: {err}") from err
    raise RuntimeError(f"OpenRouter failed after retries: {last_err}")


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
        raise RuntimeError(
            f"OpenRouter returned empty content (finish_reason={finish})."
        )
    return text, finish


def parse_command(event_name: str, body: str, focus_input: str) -> str:
    if event_name == "workflow_dispatch":
        return focus_input.strip()
    stripped = body.strip()
    m = re.match(r"^/test(?:\s+(.*))?$", stripped, flags=re.DOTALL)
    if not m:
        raise SystemExit("Comment does not start with /test; exiting safely.")
    return (m.group(1) or "").strip()


def build_prompts(
    pr: dict,
    files: list[dict],
    diff_text: str,
    skipped_generated: list[str],
    skipped_size: list[str],
    agents_md: str,
    extra_focus: str,
) -> tuple[str, str]:
    system_prompt = (
        "You are a senior principal software & security engineer performing a thorough pull request review "
        "for the Rampart ASPM repository (Go backend, PostgreSQL with FORCE ROW LEVEL SECURITY, Kubernetes CRDs/Helm, "
        "React/TypeScript frontend).\n\n"
        "Be strictly grounded in the provided diff and project rules. Never invent bugs, line numbers, APIs, or metrics "
        "that are not supported by the diff. Clearly distinguish confirmed defects from questions or suggestions.\n\n"
        "Output clean, structured Markdown with these sections:\n"
        "1. **Verdict** (`APPROVE`, `COMMENT`, or `REQUEST_CHANGES`) with a concise 2-3 sentence summary.\n"
        "2. **Critical & High Issues** (bugs, security flaws, auth/RLS bypasses, data loss, race conditions, broken migrations).\n"
        "3. **Medium & Low Issues** (edge cases, error handling, maintainability, UI/UX or accessibility gaps).\n"
        "4. **Rampart Guardrails Check** (zero-mock honesty, CRD mirror/bundle/compat, RLS & schema version bump, OpenAPI sync, single-flight/rate limits).\n"
        "5. **Test Coverage Assessment** (what is tested vs missing tests worth adding).\n"
        "6. **Actionable Checklist** (concrete next steps ordered by priority).\n\n"
        "Cite exact file paths and lines/symbols from the diff for every finding. If a section has no findings, explicitly say 'None found'."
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
            "Generated/lock files omitted from raw diff body (verify presence only): "
            + ", ".join(f"`{p}`" for p in skipped_generated)
        )
    if skipped_size:
        notes.append(
            "Files omitted from raw diff body due to size cap (explicitly note they were NOT reviewed line-by-line): "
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
        user_parts.extend(["", "### Diff Omissions", "\n".join(f"- {n}" for n in notes)])
    user_parts.extend(["", "### Unified Diff", "```diff", diff_text.strip(), "```"])
    return system_prompt, "\n".join(user_parts)


def build_report_markdown(
    pr: dict,
    model: str,
    run_url: str,
    usage: dict,
    finish_reason: str,
    files: list[dict],
    skipped_generated: list[str],
    skipped_size: list[str],
    extra_focus: str,
    review_text: str,
) -> str:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    prompt_toks = usage.get("prompt_tokens", "n/a")
    comp_toks = usage.get("completion_tokens", "n/a")
    total_toks = usage.get("total_tokens", "n/a")
    cost = usage.get("cost")
    cost_str = f"${cost:.5f}" if isinstance(cost, (int, float)) else "n/a"

    gen_set = set(skipped_generated)
    size_set = set(skipped_size)
    table_rows = []
    for f in files:
        name = f.get("filename", "")
        if name in gen_set:
            status = "Skipped (generated)"
        elif name in size_set:
            status = "Skipped (size cap)"
        else:
            status = "Reviewed"
        table_rows.append(
            f"| `{name}` | {f.get('status', '')} | +{f.get('additions', 0)} / -{f.get('deletions', 0)} | {status} |"
        )

    lines = [
        f"# AI Code Review — PR #{pr['number']}: {pr.get('title', '')}",
        "",
        f"- **Model**: `{model}` (via OpenRouter)",
        f"- **Generated**: {now}",
        f"- **PR**: {pr.get('html_url', '')}",
        f"- **Head SHA**: `{pr.get('head', {}).get('sha', '')[:12]}`",
        f"- **Tokens**: prompt `{prompt_toks}` / completion `{comp_toks}` / total `{total_toks}` (cost: `{cost_str}`)",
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
                "| File | Change | Lines | Diff Status |",
                "| --- | --- | --- | --- |",
                *table_rows,
            ]
        )
    else:
        lines.append("No changed files returned.")
    if finish_reason == "length":
        lines.extend(
            [
                "",
                "> **Warning**: Model output hit `max_tokens` (`finish_reason=length`) and may be truncated.",
            ]
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    event_name = os.environ.get("EVENT_NAME", "")
    allowed_user = os.environ.get("ALLOWED_USER", "taha2samy-3").strip()
    comment_user = os.environ.get("COMMENT_USER", "").strip()
    if comment_user != allowed_user:
        print(f"Refusing to run for user {comment_user!r}; allowed user is {allowed_user!r}.", file=sys.stderr)
        return 1

    extra_focus = parse_command(
        event_name,
        os.environ.get("COMMENT_BODY", ""),
        os.environ.get("FOCUS", ""),
    )

    api_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("OPENROUTER_API_KEY secret is empty or not configured.")
    gh_token = os.environ.get("GH_TOKEN", "").strip()
    if not gh_token:
        raise RuntimeError("GH_TOKEN is missing.")
    repo = os.environ["GITHUB_REPOSITORY"].strip()
    pr_number = str(os.environ["PR_NUMBER"]).strip()
    if not pr_number.isdigit():
        raise RuntimeError(f"Invalid PR number: {pr_number!r}")

    model = os.environ.get("OPENROUTER_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL
    run_url = os.environ.get("RUN_URL", "").strip()
    report_path = Path(os.environ.get("REPORT_PATH", "ai-review-report.md"))

    pr_raw, _ = github_request(f"https://api.github.com/repos/{repo}/pulls/{pr_number}", gh_token)
    pr = json.loads(pr_raw.decode("utf-8"))
    files = fetch_pr_files(repo, pr_number, gh_token)
    diff_raw, _ = github_request(
        f"https://api.github.com/repos/{repo}/pulls/{pr_number}",
        gh_token,
        accept="application/vnd.github.v3.diff",
    )
    diff_text, skipped_gen, skipped_size = filter_diff(diff_raw.decode("utf-8", errors="replace"))
    if not diff_text.strip() and not skipped_gen:
        raise RuntimeError("PR diff is empty; nothing to review.")

    agents_md = ""
    agents_file = Path("AGENTS.md")
    if agents_file.is_file():
        agents_md = agents_file.read_text(encoding="utf-8", errors="replace")

    system_prompt, user_prompt = build_prompts(
        pr, files, diff_text, skipped_gen, skipped_size, agents_md, extra_focus
    )
    print(f"Calling OpenRouter model={model} pr=#{pr_number} diff_chars={len(diff_text)} files={len(files)}")
    response = call_openrouter(api_key, model, repo, system_prompt, user_prompt)
    review_text, finish_reason = extract_review_text(response)
    usage = response.get("usage") or {}

    report_md = build_report_markdown(
        pr=pr,
        model=model,
        run_url=run_url,
        usage=usage,
        finish_reason=finish_reason,
        files=files,
        skipped_generated=skipped_gen,
        skipped_size=skipped_size,
        extra_focus=extra_focus,
        review_text=review_text,
    )
    report_path.write_text(report_md, encoding="utf-8")
    print(f"Saved report to {report_path} ({len(report_md)} chars)")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write(report_md + "\n")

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
    print(f"Posted review comment to PR #{pr_number}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
