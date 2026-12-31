"""
rexdr - Shared Core
collector.py - Keeps an engine's collector running, and says when it is not

Author  : Rayyan Umair
Date    : 2026-12-30
Purpose : The Windows, identity and DNS engines each start a Go program that
          writes one JSON record per line, and the flow engine sniffs on a
          thread. If that collector stops - the capture interface went down,
          no server is configured yet - the engine itself keeps answering,
          so nothing looked wrong while no data arrived. supervise() starts
          it again after a pause that grows from 5 seconds to 5 minutes, and
          CollectorState carries the reason into the engine's /health.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"A silent sensor is worse than a broken one."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import json
import logging
import subprocess
import threading
import time
from collections.abc import Callable

# ============================================================================

logger = logging.getLogger(__name__)

FIRST_PAUSE_S = 5
LONGEST_PAUSE_S = 300
STABLE_AFTER_S = 60          # ran this long: the next stop starts from the short pause again


class CollectorState:
    """What the collector is doing now, for /health."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.running = False
        self.restarts = 0
        self.last_error: str | None = None

    def as_dict(self) -> dict:
        return {"name": self.name, "running": self.running, "restarts": self.restarts,
                "last_error": None if self.running else self.last_error}


def supervise(state: CollectorState, run: Callable[[], str]) -> None:
    """Call run() for ever. It blocks while collecting and returns (or raises) why it stopped."""
    pause = FIRST_PAUSE_S
    while True:
        started = time.monotonic()
        state.running = True
        try:
            reason = run()
        except Exception as e:  # noqa: BLE001 - whatever it was, report it and try again
            reason = str(e) or type(e).__name__
        state.running, state.last_error = False, reason
        if time.monotonic() - started >= STABLE_AFTER_S:
            pause = FIRST_PAUSE_S
        logger.warning("Collector stopped - name=%s reason=%s retry_in=%ds", state.name, reason, pause)
        time.sleep(pause)
        state.restarts += 1
        pause = min(pause * 2, LONGEST_PAUSE_S)


def read_json_lines(command: list[str], on_record: Callable[[dict], None], name: str) -> str:
    """Run a collector program, passing on each JSON line it prints. Returns why it ended."""
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    last_message = [""]

    def follow_stderr() -> None:
        for line in process.stderr:
            last_message[0] = line.rstrip()
            logger.info("[%s] %s", name, last_message[0])

    reader = threading.Thread(target=follow_stderr, daemon=True)
    reader.start()
    for line in process.stdout:
        line = line.strip()
        if not line:
            continue
        try:
            on_record(json.loads(line))
        except json.JSONDecodeError:
            logger.warning("%s printed a line that is not JSON - line=%s", name, line[:200])
        except Exception as e:  # noqa: BLE001 - one bad record must not stop collection
            logger.error("%s record could not be stored - error=%s", name, str(e))
    code = process.wait()
    reader.join(timeout=2)
    return last_message[0] or f"exited with code {code}"
