#!/usr/bin/env python3
"""Read-only guard for PR metadata and diffs.

Checks for:
- Trojan Source bidirectional / zero-width control characters in PR text and diff
- Prompt-injection phrases inside PR title, body, or hidden HTML comments
- Sensitive file modifications (workflows, RBAC, Docker, install scripts)
- Newly added external URLs or npm lifecycle scripts in non-test code
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060-\u2064\ufeff]")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+|any\s+)?previous(\s+instructions)?|"
    r"disregard\s+(all\s+|any\s+)?previous|"
    r"system\s*prompt|"
    r"you\s+are\s+now\s+|"
    r"reveal\s+(the\s+)?(secret|token|env|api\s*key)|"
    r"exfiltrat(e|ing)|"
    r"bash\s+-i|/dev/tcp/)",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://[^\s\"'`<>)\]]+")
NPM_SCRIPT_RE = re.compile(r'"(preinstall|install|postinstall)"\s*:')

SENSITIVE_PREFIXES = (
    ".github/workflows/",
    ".github/scripts/",
    ".semgrep/",
    "charts/trivy-ui/templates/cluster-role.yaml",
    "Dockerfile",
    "start.sh",
)
URL_SKIP_SUFFIXES = (
    ".md",
    ".yml",
    ".yaml",
    ".json",
    ".lock",
    ".sum",
    ".svg",
    "_test.go",
    ".test.ts",
    ".test.tsx",
)


def is_dependabot(event: dict) -> bool:
    user = ((event.get("pull_request") or {}).get("user") or {})
    return (user.get("login") or "").lower() in {"dependabot[bot]", "app/dependabot"}


def check_text(label: str, text: str, skip_zw: bool, errors: list[str], warnings: list[str]) -> None:
    if not text:
        return
    if BIDI_RE.search(text):
        errors.append(f"{label}: contains bidirectional control character (Trojan Source risk)")
    if not skip_zw and ZERO_WIDTH_RE.search(text):
        warnings.append(f"{label}: contains zero-width Unicode character")
    for comment in HTML_COMMENT_RE.findall(text):
        cleaned = comment.strip()
        if cleaned == "raw HTML omitted":
            continue
        if PROMPT_INJECTION_RE.search(cleaned):
            errors.append(f"{label}: hidden HTML comment contains prompt-injection pattern")
    if PROMPT_INJECTION_RE.search(text):
        warnings.append(f"{label}: contains prompt-injection keyword (review manually)")


def get_diff(base_sha: str, head_sha: str) -> str:
    return subprocess.check_output(
        ["git", "diff", "--unified=0", f"{base_sha}...{head_sha}"],
        text=True,
        errors="replace",
    )


def get_changed_files(base_sha: str, head_sha: str) -> list[str]:
    out = subprocess.check_output(
        ["git", "diff", "--name-only", f"{base_sha}...{head_sha}"],
        text=True,
        errors="replace",
    )
    return [line.strip() for line in out.splitlines() if line.strip()]


def main() -> int:
    event_path = os.environ.get("EVENT_PATH", "")
    base_sha = os.environ.get("BASE_SHA", "")
    head_sha = os.environ.get("HEAD_SHA", "")

    event: dict = {}
    if event_path and Path(event_path).is_file():
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))

    errors: list[str] = []
    warnings: list[str] = []
    dependabot = is_dependabot(event)

    pr = event.get("pull_request") or {}
    check_text("PR title", pr.get("title") or "", dependabot, errors, warnings)
    check_text("PR body", pr.get("body") or "", dependabot, errors, warnings)

    if base_sha and head_sha:
        changed_files = get_changed_files(base_sha, head_sha)
        sensitive_hits = [
            f for f in changed_files if any(f == p or f.startswith(p) for p in SENSITIVE_PREFIXES)
        ]
        if sensitive_hits:
            warnings.append(
                "Sensitive paths modified (require careful human review): "
                + ", ".join(sensitive_hits)
            )

        diff = get_diff(base_sha, head_sha)
        current_file = ""
        for line in diff.splitlines():
            if line.startswith("diff --git "):
                parts = line.split(" b/")
                current_file = parts[-1] if len(parts) > 1 else ""
                continue
            if not line.startswith("+") or line.startswith("+++"):
                continue
            added = line[1:]
            if BIDI_RE.search(added):
                errors.append(f"{current_file}: added line contains bidirectional control character")
            if ZERO_WIDTH_RE.search(added) and not current_file.endswith((".md", ".lock", ".sum")):
                warnings.append(f"{current_file}: added line contains zero-width Unicode character")
            if current_file.endswith("package.json") and NPM_SCRIPT_RE.search(added):
                warnings.append(f"{current_file}: added npm lifecycle script: {added.strip()[:120]}")
            if current_file and not current_file.endswith(URL_SKIP_SUFFIXES):
                for url in URL_RE.findall(added):
                    warnings.append(f"{current_file}: added external URL: {url[:140]}")

    summary_lines = ["## PR Security Guard"]
    if errors:
        summary_lines.append(f"\n### Errors ({len(errors)})")
        for err in errors:
            summary_lines.append(f"- {err}")
            print(f"::error::{err}")
    if warnings:
        summary_lines.append(f"\n### Warnings ({len(warnings)})")
        for warn in warnings[:50]:
            summary_lines.append(f"- {warn}")
            print(f"::warning::{warn}")
        if len(warnings) > 50:
            summary_lines.append(f"- ...and {len(warnings) - 50} more warnings")
    if not errors and not warnings:
        summary_lines.append("\nNo suspicious patterns detected.")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(summary_lines) + "\n")
    else:
        print("\n".join(summary_lines))

    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
