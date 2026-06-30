"""Agent bootstrap -- runs as the unprivileged 'agent' user, holds NO trading key.

The supervisor spawns this in the agent process (separate UID from the harness). It waits for
the harness to provision the agent source + bring up the trading API, unpacks the participant's
own AGENT_ENV (API keys etc.), installs the bundle's `requirements.txt` (pip, into the agent's
user site), and execs the participant's required `entry.py`. That program reaches the trading
account ONLY through the harness's loopback HTTP API (GREEVILS_AGENT_URL); it cannot read the key.
"""
import base64
import binascii
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone

AGENT_SRC_DIR = os.environ.get("AGENT_SRC_DIR", "/agent-src")
READY_FILE = os.environ.get("GREEVILS_READY_FILE", "/run/greevils/ready")
ENTRY_FILE = "entry.py"               # the required, fixed entrypoint (no manifest)
REQUIREMENTS_FILE = "requirements.txt"  # optional; pip-installed at startup if present
READY_TIMEOUT_SECONDS = 180.0

# Names the harness/supervisor own -- the participant's AGENT_ENV must not shadow them (e.g.
# redirect the trading API URL). AGENT_KEY / MASTER_ACCOUNT are not even present in this
# process's env (the supervisor withholds them), but reserve them anyway.
_RESERVED_ENV = frozenset({
    "AGENT_ENV", "AGENT_KEY", "MASTER_ACCOUNT", "AGENT_SRC_DIR",
    "GREEVILS_AGENT_URL", "GREEVILS_AGENT_PORT", "GREEVILS_READY_FILE",
})


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def wait_for_harness(timeout: float = READY_TIMEOUT_SECONDS) -> None:
    """Block until the harness has provisioned the source and brought up the trading API
    (signalled by the ready file the harness writes last)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(READY_FILE):
            return
        time.sleep(0.5)
    raise SystemExit(f"[agent] timed out after {timeout}s waiting for the harness ({READY_FILE})")


def load_agent_env() -> None:
    """Unpack the participant's AGENT_ENV blob (base64(JSON {name: value})) into os.environ,
    skipping reserved names. Logs only the NAMES it set -- never the values."""
    raw = os.environ.get("AGENT_ENV")
    if not raw:
        return
    try:
        env = json.loads(base64.b64decode(raw, validate=True))
    except (binascii.Error, ValueError) as e:
        raise SystemExit(f"[agent] AGENT_ENV is not valid base64(JSON): {type(e).__name__}: {e}")
    if not isinstance(env, dict):
        raise SystemExit("[agent] AGENT_ENV must decode to a JSON object of {name: value}")
    applied, skipped = [], []
    for k, v in env.items():
        if k in _RESERVED_ENV:
            skipped.append(k)
            continue
        os.environ[str(k)] = str(v)
        applied.append(str(k))
    print(f"{_ts()} [agent] loaded {len(applied)} env var(s) from AGENT_ENV: {sorted(applied)}",
          flush=True)
    if skipped:
        print(f"{_ts()} [agent] ignored reserved name(s) in AGENT_ENV: {sorted(skipped)}",
              flush=True)


def install_requirements() -> None:
    """If the bundle ships a requirements.txt, pip-install it into the agent's USER site.

    Runs as the unprivileged agent user (so `--user` writes to ~/.local, importable by entry.py;
    no root, no write to the read-only source dir). The agent has network egress for PyPI. NOTE:
    these packages are fetched at RUNTIME and are NOT part of digest D -- only the requirements.txt
    text is (it's in the bundle, so it's covered by the agent hash). Pin hashes if you need the
    installed bytes to be reproducible.
    """
    req = os.path.join(AGENT_SRC_DIR, REQUIREMENTS_FILE)
    if not os.path.exists(req):
        print(f"{_ts()} [agent] no {REQUIREMENTS_FILE} in bundle -- skipping dependency install",
              flush=True)
        return
    print(f"{_ts()} [agent] installing {REQUIREMENTS_FILE} (pip --user) ...", flush=True)
    rc = subprocess.run([sys.executable, "-m", "pip", "install", "--user",
                         "--no-warn-script-location", "-r", req], cwd=AGENT_SRC_DIR).returncode
    if rc != 0:
        raise SystemExit(f"[agent] pip install of {REQUIREMENTS_FILE} failed (exit {rc})")
    print(f"{_ts()} [agent] dependencies installed", flush=True)


def main() -> None:
    wait_for_harness()
    load_agent_env()

    entry = os.path.join(AGENT_SRC_DIR, ENTRY_FILE)
    if not os.path.exists(entry):
        raise SystemExit(f"[agent] bundle has no {ENTRY_FILE} -- it is the required entrypoint")

    install_requirements()

    print(f"{_ts()} [agent] starting: python {ENTRY_FILE} (cwd={AGENT_SRC_DIR})", flush=True)
    env = dict(os.environ)
    env.setdefault("HOME", os.path.expanduser("~"))
    # The source dir is read-only to the agent, so don't try to write .pyc next to it.
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    env.setdefault("PYTHONUNBUFFERED", "1")

    rc = subprocess.run([sys.executable, ENTRY_FILE], cwd=AGENT_SRC_DIR, env=env).returncode
    print(f"{_ts()} [agent] {ENTRY_FILE} exited code={rc}", flush=True)
    sys.exit(rc)


if __name__ == "__main__":
    main()
