"""Launch an installed TUI with a single synthetic enrollment kept in process memory."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

CONNECTOR = Path(__file__).resolve().parents[2] / "scripts" / "coding-connector"
sys.path.append(str(CONNECTOR))

from ckcoding import cli  # noqa: E402


class MemoryKeychain:
    """Store the demo's synthetic device credential for this process only."""

    def __init__(self):
        self.items: dict = {}

    def get(self, account):
        return self.items.get(account)

    def set(self, account, secret):
        self.items[account] = secret

    def delete(self, account):
        self.items.pop(account, None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", choices=("claude", "codex"))
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--repo", type=Path, required=True)
    args = parser.parse_args()
    api_url = f"http://127.0.0.1:{args.port}"
    keychain = MemoryKeychain()
    os.chdir(args.repo)
    with TemporaryDirectory(prefix="ck-coding-client-") as state:
        os.environ["CK_CODING_STATE_DIR"] = state
        status = cli.main(["enroll", "--api-url", api_url], keychain)
        if status:
            return status
        return cli.main(["run", args.client], keychain)


if __name__ == "__main__":
    sys.exit(main())
