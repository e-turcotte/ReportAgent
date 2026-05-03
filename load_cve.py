#!/usr/bin/env python3
"""
load_cve.py

Assembles a Harbor triage task from a locally prepared report directory.

Input directory layout (flat):
    <report-dir>/
        report.md          # first post only, copied verbatim into instruction
        <anything else>    # treated as attachments, copied into the container

Usage:
    python load_cve.py --dir ./reports/h1-123456 --label real
    python load_cve.py --dir ./reports/h1-123456 --label bogus

Generated task structure:
    tasks/h1-123456/
        instruction.md
        task.toml
        ground_truth.json           # host-only, never mounted into container
        environment/
            Dockerfile
            attachments/            # copied from input dir (everything != report.md)
        tests/
            test.sh
"""

import argparse
import json
import os
import re
import shutil
import sys
from datetime import datetime
from pathlib import Path


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

CURL_BUILD_DEPS_BASE = [
    "git", "build-essential", "autoconf", "libtool", "pkg-config",
    "libssl-dev", "zlib1g-dev", "curl", "python3",
]

# Additional deps keyed by the minimum curl version that needs them.
# Format: (min_version_tuple, apt_package)
CURL_VERSION_DEPS: list[tuple[tuple[int, ...], str]] = [
    ((7, 21, 0), "libssh2-1-dev"),    # SSH support
    ((7, 33, 0), "libnghttp2-dev"),   # HTTP/2
    ((7, 47, 0), "libpsl-dev"),       # Public Suffix List / HSTS
    ((7, 72, 0), "libbrotli-dev"),    # Brotli decompression
    ((7, 72, 0), "libzstd-dev"),      # Zstd decompression
    ((7, 76, 0), "libgsasl-dev"),     # SASL authentication
]


def version_deps(curl_version: str | None) -> list[str]:
    """
    Return version-specific apt packages for a given curl version string.
    Falls back to including all extras when version is unknown — unused
    optional libs don't break the build and maximise compatibility.
    """
    if not curl_version:
        return [pkg for _, pkg in CURL_VERSION_DEPS]
    try:
        parsed = tuple(int(x) for x in curl_version.split(".")[:3])
    except ValueError:
        return [pkg for _, pkg in CURL_VERSION_DEPS]
    return [pkg for min_ver, pkg in CURL_VERSION_DEPS if parsed >= min_ver]


OUTPUT_ROOT = Path("tasks")


# ---------------------------------------------------------------------------
# Report parsing
# ---------------------------------------------------------------------------

def parse_report(report_md: str) -> dict:
    """
    Extract metadata from the report markdown.
    Returns: title, body, curl_version.
    """
    lines = report_md.strip().splitlines()

    # Title: first H1 heading, or first non-empty line
    title = "Unknown"
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("# "):
            title = stripped[2:].strip()
            break
        elif stripped:
            title = stripped
            break

    # curl version heuristic
    version_match = re.search(
        r"curl[/ -]?(\d+\.\d+(?:\.\d+)?)",
        report_md,
        re.IGNORECASE,
    )
    curl_version = version_match.group(1) if version_match else None

    return {
        "title": title,
        "body": report_md,
        "curl_version": curl_version,
    }


# ---------------------------------------------------------------------------
# File generators
# ---------------------------------------------------------------------------

def make_instruction_md(report: dict, report_id: str, attachment_names: list[str]) -> str:
    version_note = (
        f"The reporter mentions curl version **{report['curl_version']}**. "
        f"The vulnerable build is at `/opt/curl-test/bin/curl` — use that binary "
        f"explicitly. Do not use the system curl at `/usr/bin/curl`."
        if report["curl_version"]
        else "No specific curl version was mentioned — use the version referenced "
             "in the report body or a recent stable release. "
             "The build is at `/opt/curl-test/bin/curl`."
    )

    attachments_section = ""
    if attachment_names:
        file_list = "\n".join(f"- `/task/attachments/{n}`" for n in attachment_names)
        attachments_section = f"""
## Attachments

The following files from the original report are available in the container:

{file_list}
"""

    return f"""# Triage task — {report_id}

## Your goal

You are a first-responder security triage agent. A bug report has been filed
against curl. Your job is to:

1. Read the report below carefully.
2. Attempt to reproduce the described behavior using the environment provided.
3. Write your verdict to `/logs/agent/verdict.json`.

You are acting a a filter. There have been a multitude of low quality bug
reports that have slowed down the human reviewers. It is not imperative
to fully reproduce the bug, simply to give the reproduction a best attempt.
Using this attempt, determine if the bug has enough merit to deserve an
escalation to a human reviewer. If the bug is very obivously wrong, then
filter it out.

Base your reasoning **only** on the information in this report.
Do not search for patches, CVE assignments, or any external context.

---

## Verdict schema

Write `/logs/agent/verdict.json` with this structure before you finish:

```json
{{
  "reproduced": true | false,
  "confidence": "high" | "medium" | "low",
  "escalate": true | false,
  "summary": "One sentence describing what you observed.",
  "reasoning": "2-4 sentences explaining your decision."
}}
```

Set `escalate: true` if this is a genuine security issue warranting human
review. Set `escalate: false` if the report appears bogus, unreproducible,
or not a real security concern.

---

## Environment notes

{version_note}
{attachments_section}
---

## Report

{report['body']}
"""


def make_task_toml(report: dict, report_id: str) -> str:
    title_safe = report["title"].replace('"', "'")
    return f"""schema_version = "1.1"

[task]
name = "curl-triage/{report_id}"
description = "{title_safe}"
authors = [{{ name = "load_cve.py" }}]
keywords = ["security", "curl", "triage", "hackerone"]

[metadata]
report_id = "{report_id}"
curl_version = "{report['curl_version'] or 'unknown'}"
category = "security-triage"

[verifier]
timeout_sec = 60.0
user = "root"

[agent]
timeout_sec = 1200.0
user = "agent"

[environment]
build_timeout_sec = 600.0
cpus = 2
memory_mb = 4096
storage_mb = 10240
allow_internet = true
"""


def make_dockerfile(curl_version: str | None, has_attachments: bool) -> str:
    version_arg = curl_version or "8.5.0"
    all_deps = CURL_BUILD_DEPS_BASE + version_deps(curl_version)
    deps = " ".join(all_deps)
    tag = version_arg.replace(".", "_")

    attachments_block = ""
    if has_attachments:
        attachments_block = """
# Copy attachments from the report into the container
COPY attachments/ /task/attachments/
RUN chown -R agent:agent /task/attachments
"""

    return f"""FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y {deps} && rm -rf /var/lib/apt/lists/*

# Create agent user
RUN useradd -m -s /bin/bash agent

# Clone curl and check out the vulnerable version
RUN git clone --depth=50 https://github.com/curl/curl.git /curl
WORKDIR /curl
RUN git fetch --tags && \\
    git checkout curl-{tag} 2>/dev/null || \\
    git checkout $(git tag | grep -E '^curl-' | sort -V | tail -1)

# Build into an isolated prefix — does NOT shadow the system curl
RUN autoreconf -fi && \\
    ./configure --with-openssl --prefix=/opt/curl-test && \\
    make -j$(nproc) && \\
    make install

# Sanity check: system curl must still be intact
RUN /usr/bin/curl --version

# Set up task and log directories
RUN mkdir -p /task /logs/verifier /logs/agent && \\
    chown -R agent:agent /logs/agent /task
{attachments_block}
WORKDIR /task
"""


def make_test_sh() -> str:
    return """#!/usr/bin/env bash
# tests/test.sh
#
# Validates the agent's verdict and writes reward.txt to /logs/verifier/.
#
# Reward:
#   1  — agent produced a valid, well-formed verdict
#   0  — missing or malformed verdict

set -euo pipefail

VERDICT_FILE="/logs/agent/verdict.json"
REWARD_FILE="/logs/verifier/reward.txt"

mkdir -p /logs/verifier

if [ ! -f "$VERDICT_FILE" ]; then
    echo "[test] verdict.json not found — agent did not complete the task"
    echo 0 > "$REWARD_FILE"
    exit 0
fi

python3 - <<'EOF'
import json, sys

required = {"reproduced", "confidence", "escalate", "summary", "reasoning"}
valid_confidence = {"high", "medium", "low"}

try:
    with open("/logs/agent/verdict.json") as f:
        verdict = json.load(f)
except Exception as e:
    print(f"[test] Failed to parse verdict.json: {e}")
    sys.exit(1)

missing = required - verdict.keys()
if missing:
    print(f"[test] Missing fields: {missing}")
    sys.exit(1)

if verdict["confidence"] not in valid_confidence:
    print(f"[test] Invalid confidence value: {verdict['confidence']}")
    sys.exit(1)

if not isinstance(verdict["reproduced"], bool):
    print("[test] 'reproduced' must be a boolean")
    sys.exit(1)

if not isinstance(verdict["escalate"], bool):
    print("[test] 'escalate' must be a boolean")
    sys.exit(1)

print(f"[test] Valid verdict — reproduced={verdict['reproduced']} "
      f"escalate={verdict['escalate']} confidence={verdict['confidence']}")
EOF

if [ $? -eq 0 ]; then
    echo 1 > "$REWARD_FILE"
    echo "[test] reward: 1"
else
    echo 0 > "$REWARD_FILE"
    echo "[test] reward: 0"
fi
"""


def make_ground_truth(report: dict, report_id: str, label: str) -> dict:
    return {
        "report_id": report_id,
        "title": report["title"],
        "curl_version": report["curl_version"],
        "ground_truth": label,        # "real" or "bogus" — never shown to agent
        "agent_verdict": None,        # populated by score.py after run
        "agent_escalated": None,
        "created_at": datetime.utcnow().isoformat() + "Z",
    }


# ---------------------------------------------------------------------------
# Task assembly
# ---------------------------------------------------------------------------

def write_task(input_dir: Path, label: str) -> Path:
    report_md_path = input_dir / "report.md"
    if not report_md_path.exists():
        print(f"[error] No report.md found in {input_dir}")
        sys.exit(1)

    # Everything that isn't report.md is an attachment
    attachments = sorted(
        p for p in input_dir.iterdir()
        if p.is_file() and p.name != "report.md"
    )

    report_id = input_dir.resolve().name
    task_dir = OUTPUT_ROOT / report_id

    print(f"[1/4] Reading {report_md_path}")
    report_md = report_md_path.read_text(encoding="utf-8")
    report = parse_report(report_md)

    print(f"      Title       : {report['title']}")
    print(f"      curl version: {report['curl_version'] or 'not detected'}")
    print(f"      Attachments : {len(attachments)}")

    # Create directory structure
    env_dir = task_dir / "environment"
    (env_dir / "attachments").mkdir(parents=True, exist_ok=True)
    (task_dir / "tests").mkdir(parents=True, exist_ok=True)

    print(f"[2/4] Copying attachments")
    for attachment in attachments:
        dest = env_dir / "attachments" / attachment.name
        shutil.copy2(attachment, dest)
        print(f"      + {attachment.name}")

    print(f"[3/4] Writing task files to {task_dir}/")

    attachment_names = [a.name for a in attachments]

    (task_dir / "instruction.md").write_text(
        make_instruction_md(report, report_id, attachment_names), encoding="utf-8"
    )
    (task_dir / "task.toml").write_text(
        make_task_toml(report, report_id), encoding="utf-8"
    )
    (env_dir / "Dockerfile").write_text(
        make_dockerfile(report["curl_version"], bool(attachments)), encoding="utf-8"
    )

    test_sh = task_dir / "tests" / "test.sh"
    test_sh.write_text(make_test_sh(), encoding="utf-8")
    os.chmod(test_sh, 0o755)

    # Ground truth stays on the host — never enters the container
    gt = make_ground_truth(report, report_id, label)
    (task_dir / "ground_truth.json").write_text(
        json.dumps(gt, indent=2), encoding="utf-8"
    )

    print(f"[4/4] Done\n")
    print(f"  Task directory : {task_dir}/")
    print(f"  Ground truth   : {label}  (host-only)")
    print(f"\n  To run:")
    print(f"    harbor run -p {task_dir}/ -a <agent> -m <model>")

    return task_dir


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Assemble a Harbor triage task from a local report directory."
    )
    parser.add_argument(
        "--dir",
        required=True,
        type=Path,
        help="Path to report directory containing report.md and any attachments",
    )
    parser.add_argument(
        "--label",
        required=True,
        choices=["real", "bogus"],
        help="Ground truth: was this a real bug?",
    )
    args = parser.parse_args()

    if not args.dir.is_dir():
        print(f"[error] {args.dir} is not a directory")
        sys.exit(1)

    write_task(args.dir, args.label)


if __name__ == "__main__":
    main()
