#!/usr/bin/env python3
"""
show_verdicts.py

Pretty prints a single agent verdict.json.

Usage:
    python show_verdicts.py verdict.json
    python show_verdicts.py tasks/h1-123456/verdict.json
"""

import argparse
import json
import sys
from pathlib import Path

RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"


def main():
    parser = argparse.ArgumentParser(description="Pretty print a verdict.json file.")
    parser.add_argument("verdict", type=Path, help="Path to verdict.json")
    args = parser.parse_args()

    if not args.verdict.exists():
        print(f"{RED}[error] File not found: {args.verdict}{RESET}")
        sys.exit(1)

    try:
        verdict = json.loads(args.verdict.read_text())
    except json.JSONDecodeError as e:
        print(f"{RED}[error] Could not parse JSON: {e}{RESET}")
        sys.exit(1)

    reproduced = verdict.get("reproduced")
    escalate   = verdict.get("escalate")
    confidence = verdict.get("confidence", "?")
    summary    = verdict.get("summary", "")
    reasoning  = verdict.get("reasoning", "")

    reproduced_str = f"{GREEN}True{RESET}"  if reproduced else f"{RED}False{RESET}"
    escalate_str   = f"{YELLOW}True{RESET}" if escalate   else f"{GREEN}False{RESET}"
    confidence_str = {
        "high":   f"{GREEN}high{RESET}",
        "medium": f"{YELLOW}medium{RESET}",
        "low":    f"{RED}low{RESET}",
    }.get(confidence, confidence)

    print(f"\n{BOLD}{CYAN}{'─' * 50}{RESET}")
    print(f"  {BOLD}{'Reproduced':<14}{RESET} {reproduced_str}")
    print(f"  {BOLD}{'Escalate':<14}{RESET} {escalate_str}")
    print(f"  {BOLD}{'Confidence':<14}{RESET} {confidence_str}")

    if summary:
        print(f"\n  {BOLD}Summary{RESET}")
        print(f"  {summary}")

    if reasoning:
        print(f"\n  {BOLD}Reasoning{RESET}")
        for line in reasoning.splitlines():
            print(f"  {line}")

    print(f"{BOLD}{CYAN}{'─' * 50}{RESET}\n")


if __name__ == "__main__":
    main()
