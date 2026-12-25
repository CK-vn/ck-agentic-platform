"""Run a client with session files that are removed when it exits."""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _remove(home: Path) -> None:
    try:
        manifest = json.loads((home / "owner.json").read_text())
    except (OSError, ValueError):
        manifest = {}
    for name in manifest.get("files", []):
        try:
            os.unlink(name)
        except OSError:
            pass
    shutil.rmtree(home, ignore_errors=True)


def sweep(root: Path) -> None:
    """Remove files left by launches that were killed before they could clean up."""
    if not root.is_dir():
        return
    for home in root.iterdir():
        try:
            pid = int(json.loads((home / "owner.json").read_text())["pid"])
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if not _alive(pid):
            _remove(home)


def new_home(root: Path) -> Path:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="s-", dir=root))


_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


@contextlib.contextmanager
def interruptible_close(close):
    """Yield a function that issues a session, and run `close(session_id)` however the block ends.

    Signals that arrive while the session is being issued are held until its id is known, and
    signals during the close are ignored. Nothing can run after SIGKILL.
    """
    held, state = [], {"id": None, "holding": False}

    def handler(signum, _frame):
        if state["holding"]:
            held.append(signum)
        else:
            raise SystemExit(128 + signum)

    def issue(request):
        state["holding"] = True
        try:
            reply, state["id"] = request()
        finally:
            state["holding"] = False
            if held:
                raise SystemExit(128 + held[0])
        return reply

    previous = {signum: signal.signal(signum, handler) for signum in _SIGNALS}
    try:
        yield issue
    finally:
        for signum in _SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        try:
            if state["id"]:
                close(state["id"])
        finally:
            for signum, old in previous.items():
                signal.signal(signum, old)


def run(plan, home: Path) -> int:
    """Write the plan's files, run the client, then delete them. Returns the client's exit status."""
    previous = {}
    child = None

    def forward(signum, _frame):
        if child is None:
            raise SystemExit(128 + signum)
        child.send_signal(signum)

    try:
        for signum in (signal.SIGTERM, signal.SIGHUP):
            previous[signum] = signal.signal(signum, forward)
        manifest = {"pid": os.getpid(), "files": [str(path) for path in plan.files]}
        (home / "owner.json").write_text(json.dumps(manifest))
        for path, text in plan.files.items():
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
                handle.write(text)
        child = subprocess.Popen(plan.argv, env=plan.env)
        # Ctrl-C reaches the client through the terminal; the parent waits so it can clean up.
        for signum in (signal.SIGINT, signal.SIGQUIT):
            previous[signum] = signal.signal(signum, signal.SIG_IGN)
        status = child.wait()
        return status if status >= 0 else 128 - status
    finally:
        _remove(home)
        for signum, handler in previous.items():
            signal.signal(signum, handler)
