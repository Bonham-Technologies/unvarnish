"""Running another program together with every process it starts."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from collections.abc import Callable, Sequence

# How often a running command is looked at: `check` stops it within about this long.
POLL_SECONDS = 0.25
# After a kill the output closes at once, unless a child left the group and still holds it.
DRAIN_SECONDS = 2


def run_group(command: Sequence[str], *, timeout: float,
              check: Callable[[], None] | None = None, capture_output: bool = True,
              **popen) -> subprocess.CompletedProcess:
    """`subprocess.run` for a program that starts programs of its own. It runs in a session,
    so a process group, of its own, and whatever ends the wait early (the time limit, or `check`)
    ends the whole group. `subprocess.run` stops the program alone and leaves its children
    running.

    A terminal's Ctrl-C no longer reaches the program, so `check` is called before it starts
    and while it runs: whatever it raises stops the program and is raised here.

    Raises `subprocess.TimeoutExpired` at the limit."""
    if check is not None:
        check()
    deadline = time.monotonic() + timeout
    pipe = subprocess.PIPE if capture_output else None
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=pipe, stderr=pipe,
                          start_new_session=True, **popen) as proc:
        try:
            while True:
                left = deadline - time.monotonic()
                try:
                    # Output read before a wait ends is kept for the next one.
                    out, err = proc.communicate(timeout=max(0, min(POLL_SECONDS, left)))
                    return subprocess.CompletedProcess(command, proc.returncode, out, err)
                except subprocess.TimeoutExpired:
                    if left <= POLL_SECONDS:
                        raise subprocess.TimeoutExpired(command, timeout) from None
                if check is not None:
                    check()
        except BaseException:
            _end_group(proc)
            raise


def _end_group(proc: subprocess.Popen) -> None:
    """Kill the group and collect the program, never waiting for long."""
    if proc.returncode is None:  # not collected yet, so its id is still the group's
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):  # macOS says EPERM of a dead group
            pass
    try:
        proc.communicate(timeout=DRAIN_SECONDS)
    except (subprocess.TimeoutExpired, ValueError, OSError):
        pass
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            stream.close()
