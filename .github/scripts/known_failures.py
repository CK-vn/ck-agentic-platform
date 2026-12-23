#!/usr/bin/env python3
"""Hold a test suite to its recorded baseline: exactly the known failures, nothing else.

    known_failures.py --suite backend --junit report.xml --exit-code "$status"

The whole suite always runs. This reads the JUnit report and fails when:
  * a test fails that is not listed in .github/ci/known-failures.json;
  * a listed test fails for a different reason than the recorded one;
  * a listed test now passes or no longer exists (delete its entry);
  * a listed entry is past its expiry date;
  * the runner crashed, or reported nothing.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DEFAULT_LIST = Path(__file__).resolve().parents[1] / "ci" / "known-failures.json"
FIELDS = {"suite", "test", "message_contains", "reason", "fix", "owner", "since", "expires"}


def read_junit(path: Path) -> tuple[set[str], dict[str, str]]:
    """Return (ids that ran, {failed id: failure text})."""
    ran: set[str] = set()
    failed: dict[str, str] = {}
    for case in ET.parse(path).getroot().iter("testcase"):
        test = "::".join(filter(None, (case.get("classname"), case.get("name"))))
        ran.add(test)
        for kind in ("failure", "error"):
            for node in case.findall(kind):
                text = f"{node.get('message', '')}\n{node.text or ''}"
                failed[test] = failed.get(test, "") + text
    return ran, failed


def evaluate(
    entries: list[dict], ran: set[str], failed: dict[str, str], exit_code: int, today: dt.date
) -> tuple[list[str], list[str]]:
    """Return (problems, tolerated)."""
    problems, tolerated = [], []
    if not ran:
        problems.append("the report contains no tests")
    # 0 = passed, 1 = tests failed. Anything else is a crash, an interrupt or a usage error.
    if exit_code not in (0, 1):
        problems.append(f"the test runner exited {exit_code}, which is not a test result")
    if exit_code == 1 and not failed:
        problems.append("the test runner failed but reported no failing test")
    if exit_code == 0 and failed:
        problems.append("the test runner reported success alongside failing tests")
    known = {e["test"]: e for e in entries}
    for test in sorted(set(failed) - set(known)):
        lines = failed[test].strip().splitlines()
        problems.append(f"FAILED {test}: {lines[0] if lines else 'no message'}")
    for test, entry in known.items():
        if test not in failed:
            state = "now passes" if test in ran else "no longer exists"
            problems.append(f"{test} {state}: delete its known-failures.json entry")
        elif entry["message_contains"] not in failed[test]:
            problems.append(f"FAILED {test}: not the recorded failure ({entry['reason']})")
        elif today > dt.date.fromisoformat(entry["expires"]):
            problems.append(f"FAILED {test}: known failure expired {entry['expires']}; {entry['fix']}")
        else:
            tolerated.append(f"{test} (until {entry['expires']}, {entry['owner']}): {entry['reason']}")
    return problems, tolerated


def load(path: Path, suite: str) -> list[dict]:
    entries = json.loads(path.read_text(encoding="utf-8"))
    for entry in entries:
        if set(entry) != FIELDS or not all(isinstance(v, str) and v for v in entry.values()):
            raise SystemExit(f"known-failures entry needs exactly {sorted(FIELDS)}: {entry}")
    return [e for e in entries if e["suite"] == suite]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", required=True)
    parser.add_argument("--junit", required=True, type=Path)
    parser.add_argument("--exit-code", required=True, type=int)
    parser.add_argument("--log", type=Path, help="runner output to scan for --forbid")
    parser.add_argument("--forbid", help="text that fails the run even if every test is accounted for")
    parser.add_argument("--list", type=Path, default=DEFAULT_LIST)
    args = parser.parse_args()

    entries = load(args.list, args.suite)
    if not args.junit.is_file():
        print(f"::error::{args.suite}: no test report; the runner exited {args.exit_code}")
        return 1
    ran, failed = read_junit(args.junit)
    problems, tolerated = evaluate(
        entries, ran, failed, args.exit_code, dt.datetime.now(dt.timezone.utc).date()
    )
    if args.forbid and args.log and args.forbid in args.log.read_text(encoding="utf-8", errors="replace"):
        problems.append(f"the runner output contains '{args.forbid}'")

    for line in problems:
        print(f"::error title={args.suite} tests::{line}")
    for line in tolerated:
        print(f"::warning title=Known {args.suite} failure::{line}")
    print(f"{args.suite}: {len(ran)} tests, {len(failed)} failed, {len(tolerated)} known, {len(problems)} problems")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"### {args.suite}: {len(ran)} tests, {len(failed)} failed\n\n")
            fh.writelines(f"- ❌ {p}\n" for p in problems)
            fh.writelines(f"- ⚠️ known failure: {t}\n" for t in tolerated)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
