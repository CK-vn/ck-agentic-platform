#!/usr/bin/env python3
"""Invoke a handler through the Lambda runtime interface emulator of the container it runs in (docker exec). No network leaves it.

Modes (what the handler must answer on a closed network with dummy credentials, so a swallowed failure is visible):
  jobs         empty batch -> no failures; a real-looking record -> a batch item failure (the store is unreachable), never a crash
  maintenance  the exact schedule event -> each duty reported `failed`; any other event (one marker, a record batch) -> refused
Exit 0 pass, 1 fail.
"""
import json
import sys
import time
import urllib.error
import urllib.request

URL = "http://127.0.0.1:8080/2015-03-31/functions/function/invocations"
JOB = "job-" + "a" * 24


def invoke(event, tries=300):
    last = None
    for _ in range(tries):  # the emulator needs a moment to listen (minutes under amd64 emulation on a busy VM)
        try:
            req = urllib.request.Request(URL, data=json.dumps(event).encode(), method="POST")
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.loads(resp.read().decode() or "null")
        except urllib.error.URLError as exc:  # not listening yet
            last = exc
            time.sleep(1)
    raise SystemExit(f"FAILED: the emulator never answered: {last}")


def expect(label, got, want):
    ok = got == want
    print(("ok   " if ok else "FAIL ") + label + ("" if ok else f": got {got!r}, want {want!r}"))
    return ok


def main(mode):
    ok = True
    if mode == "jobs":
        ok &= expect("empty batch", invoke({"Records": []}), {"batchItemFailures": []})
        got = invoke({"Records": [{"messageId": "m1", "body": json.dumps({"v": 1, "job_id": JOB})}]})
        ok &= expect("unreachable store is a batch item failure", got, {"batchItemFailures": [{"itemIdentifier": "m1"}]})
        ok &= expect("a malformed body is dropped, not retried", invoke({"Records": [{"messageId": "m2", "body": "{}"}]}), {"batchItemFailures": []})
    else:
        out = invoke({"source": "aws.events", "detail-type": "Scheduled Event"})
        parts = (out or {}).get("reconcile") or {}
        ok &= expect("every duty is reported", sorted(parts), ["dead_letters", "jobs", "key_references", "temp_drafts"])
        ok &= expect("each duty failed visibly against a closed network", sorted({(p or {}).get("state") for p in parts.values()}), ["failed"])
        for bad in ({"source": "aws.events"}, {"detail-type": "Scheduled Event"}, {"Records": []}):
            ok &= expect(f"refuses {sorted(bad)}", invoke(bad), {"error": "not_a_schedule_event"})
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "jobs")
