"""Revoke the LLM gateway keys of deployments that no longer need them.

    python -m cli.gateway_key_cleanup                          # one sweep; the schedule runs this
    python -m cli.gateway_key_cleanup --retry DEPLOYMENT_ID    # try an `unresolved` key again

Prints one JSON object of counts, never a key. Exit 0: the sweep completed (keys may still be
waiting for their next attempt). Exit 1: it could not read the table, a row failed, or `--retry`
found nothing to retry or could not first write the key's last ending to the audit log. See
docs/llm-gateway-key-ownership.md.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import List, Optional

from services import gateway_key_cleanup as cleanup


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m cli.gateway_key_cleanup", description=__doc__.split("\n")[0])
    parser.add_argument("--retry", metavar="DEPLOYMENT_ID", help="give one key that ended `unresolved` new attempts")
    args = parser.parse_args(argv)
    try:
        if args.retry:
            answer = cleanup.retry(args.retry)
            if answer != cleanup.REOPENED:
                print(json.dumps({"event": "gateway_key_cleanup", "ok": False, "error": answer}))
                return 1
        summary = cleanup.sweep()
    except Exception as exc:  # noqa: BLE001 - the type only: AWS messages carry ARNs
        print(json.dumps({"event": "gateway_key_cleanup", "ok": False, "error": type(exc).__name__}))
        return 1
    ok = not summary.get("errors")
    # `event`, `ok` and `attention` are what the alarms in modules/ecs/key_cleanup.tf read.
    attention = sum(summary.get(k, 0) for k in (cleanup.UNRESOLVED, "kept", "held_without_evidence"))
    print(json.dumps({"event": "gateway_key_cleanup", "ok": ok, "attention": attention, "keys": summary}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s %(message)s")
    logging.getLogger("botocore").setLevel(logging.WARNING)
    sys.exit(main())
