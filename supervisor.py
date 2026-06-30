"""Confidential Space workload supervisor (runs INSIDE the CS VM, as root).

Three jobs:
  1. Spawn the HARNESS (signer) as the `harness` user -- it holds the trading key.
  2. Spawn the AGENT bootstrap as a DIFFERENT, lower-privileged `agent` user -- it runs the
     participant's code and can only reach the account through the harness's loopback HTTP API.
  3. Serve the CS attestation token on :8443 so a remote machine can verify the image. This public
     port mints ONLY the verify audience.
  4. (deterministic-account feature) Mint the privileged HARNESS_AUDIENCE token ONLY over a
     harness-UID-restricted Unix socket, and lock the launcher socket to root -- so the trading
     key's persistence store/KMS is reachable by the harness alone, not the agent or anyone outside.
     See the repo-root ARCHITECTURE.md ("Deterministic trading account").

The two processes are isolated by UID so the agent cannot `ptrace`/read the harness's memory
(see ARCHITECTURE.md). The supervisor withholds AGENT_KEY/MASTER_ACCOUNT from the agent and
withholds the participant's AGENT_ENV from the harness, and injects a shared one-time token so
the harness can authenticate the agent on the trading socket.

The token itself is minted by the CS *launcher* (Google's measured, shell-less image); this
supervisor only relays it and cannot change its claims.
"""

import collections
import ctypes
import grp
import http.client
import json
import os
import pwd
import resource
import socket
import socketserver
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# =============================================================================
# Configuration
# =============================================================================

LISTEN = ("0.0.0.0", 8443)

BACKEND = os.environ.get("CS_TOKEN_BACKEND", "google")
DEFAULT_AUDIENCE = os.environ.get("CS_TOKEN_AUDIENCE", "workload-attestation")

LAUNCHER_SOCKET = "/run/container_launcher/teeserver.sock"

# --- Deterministic-account token segregation (see the repo-root ARCHITECTURE.md) ---
# The trading-key persistence (store/fetch ciphertext + KMS) must be reachable ONLY by the harness.
# We enforce that by controlling WHICH attestation-token audience each caller can mint:
#   * The public :8443 endpoint mints ONLY VERIFY_AUDIENCE -- fine for external verifiers, useless
#     to the key-store API (which requires HARNESS_AUDIENCE). So the agent and the outside
#     participant, who can only reach :8443, can never get a token the key-store/KMS will accept.
#   * HARNESS_AUDIENCE is minted ONLY over HARNESS_TOKEN_SOCKET -- a Unix socket the supervisor
#     restricts to the harness UID (mode 0600), so the lower-privileged agent UID can't connect.
# The launcher socket itself is locked to root at startup so the agent can't mint directly either.
VERIFY_AUDIENCE = os.environ.get("GREEVILS_VERIFY_AUDIENCE", "greevils-verify")
HARNESS_AUDIENCE = os.environ.get("GREEVILS_HARNESS_AUDIENCE", "greevils-harness")
HARNESS_TOKEN_SOCKET = "/run/greevils/harness-token.sock"

# Users (created in the Dockerfile). Both share the `greevils` group so the agent can reach the
# harness-owned source dir + trading socket via group perms, but they have distinct UIDs.
HARNESS_USER = "harness"
AGENT_USER = "agent"
SHARED_GROUP = "greevils"

WORKLOAD_CWD = "/app"

# Runtime paths the harness provisions and the agent consumes.
RUNTIME_DIR = "/run/greevils"
AGENT_SRC_DIR = "/agent-src"
READY_FILE = f"{RUNTIME_DIR}/ready"
AGENT_BUNDLE_ENC = "/app/agent-bundle.enc"

# The AGENT process's logs: we capture the agent (participant) process's stdout/stderr into this
# shared file so the harness can serve it at GET /logs. The file is hard-bounded: we keep at most
# AGENT_LOG_LINES lines, each at most AGENT_LOG_LINE_MAX_CHARS chars (a participant printing one
# giant newline-less blob can't balloon the file or our memory), so it never exceeds roughly
# AGENT_LOG_LINES * AGENT_LOG_LINE_MAX_CHARS bytes (~8 MB) regardless of how much the agent prints.
AGENT_LOG_FILE = f"{RUNTIME_DIR}/agent.log"
AGENT_LOG_LINES = 1000
AGENT_LOG_LINE_MAX_CHARS = 8192

# The harness's trading API: loopback-only, deliberately NOT EXPOSE'd in the Dockerfile, so it's
# reachable only from inside the VM (the only in-VM caller is the agent). No auth token -- the
# loopback bind is the gate; see ARCHITECTURE.md.
AGENT_API_PORT = 8081
AGENT_API_URL = f"http://127.0.0.1:{AGENT_API_PORT}"

PR_SET_NO_NEW_PRIVS = 38


# =============================================================================
# Process isolation + launch
# =============================================================================

def _ids(user: str, group: str) -> tuple[int, int]:
    return pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid


def _preexec(uid: int, gid: int, *, no_core: bool = False, no_new_privs: bool = False):
    """Build a preexec_fn that drops to (uid, gid) and applies optional hardening.

    Order matters: setgroups + setgid before setuid (all need root, which we drop last).
    """
    def fn():
        os.setgroups([gid])
        os.setgid(gid)
        os.setuid(uid)
        if no_core:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))   # no key-bearing core dumps
        if no_new_privs:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                err = ctypes.get_errno()
                raise OSError(err, f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(err)}")
    return fn


def _provision_dirs() -> None:
    """As root, create the runtime dirs the harness writes and the agent reads, with ownership
    that lets the harness write and the (group-shared) agent read but not write."""
    h_uid, g_gid = _ids(HARNESS_USER, SHARED_GROUP)
    # RUNTIME_DIR is setgid (02770) so every file created in it -- including the supervisor's
    # atomic rewrites of the agent log -- inherits the `greevils` group, keeping it readable by
    # the harness across rewrites.
    for path, mode in ((RUNTIME_DIR, 0o2770), (AGENT_SRC_DIR, 0o750)):
        os.makedirs(path, exist_ok=True)
        os.chown(path, h_uid, g_gid)
        os.chmod(path, mode)
    # Pre-create the agent log file root:greevils 0640 so GET /logs has something to read before
    # the agent prints anything; the harness reads it via the shared group.
    fd = os.open(AGENT_LOG_FILE, os.O_CREAT | os.O_WRONLY, 0o640)
    os.close(fd)
    os.chown(AGENT_LOG_FILE, -1, g_gid)
    os.chmod(AGENT_LOG_FILE, 0o640)


def _split_env() -> tuple[dict, dict]:
    """Return (harness_env, agent_env) from the inherited environment.

    The harness gets AGENT_KEY + MASTER_ACCOUNT but NOT the participant's AGENT_ENV; the agent
    gets AGENT_ENV but NOT AGENT_KEY/MASTER_ACCOUNT. Both learn the loopback trading API location.
    """
    base = dict(os.environ)
    common = {
        "GREEVILS_AGENT_URL": AGENT_API_URL,           # the agent connects here
        "GREEVILS_AGENT_PORT": str(AGENT_API_PORT),    # the harness binds 127.0.0.1:this
        "GREEVILS_READY_FILE": READY_FILE,
        "GREEVILS_AGENT_LOG_FILE": AGENT_LOG_FILE,     # the harness serves this at GET /logs
        "AGENT_SRC_DIR": AGENT_SRC_DIR,
    }

    harness_env = dict(base, **common,
                       AGENT_BUNDLE_ENC=AGENT_BUNDLE_ENC,
                       # Where the harness mints its privileged (HARNESS_AUDIENCE) attestation token.
                       # Only the harness UID can open this socket; never given to the agent.
                       GREEVILS_HARNESS_TOKEN_SOCK=HARNESS_TOKEN_SOCKET,
                       HOME=pwd.getpwnam(HARNESS_USER).pw_dir, USER=HARNESS_USER)
    harness_env.pop("AGENT_ENV", None)  # the participant's env is the agent's, not the signer's

    agent_env = dict(base, **common,
                     HOME=pwd.getpwnam(AGENT_USER).pw_dir, USER=AGENT_USER)
    agent_env.pop("AGENT_KEY", None)        # the agent must never hold the bundle key
    agent_env.pop("MASTER_ACCOUNT", None)

    return harness_env, agent_env


def start_harness(env: dict) -> subprocess.Popen:
    uid, gid = _ids(HARNESS_USER, SHARED_GROUP)
    return subprocess.Popen(["python", "harness.py"], cwd=WORKLOAD_CWD, env=env,
                            preexec_fn=_preexec(uid, gid, no_core=True))


def start_agent(env: dict) -> subprocess.Popen:
    uid, gid = _ids(AGENT_USER, SHARED_GROUP)
    # Capture the agent's combined stdout/stderr through a pipe so _pump_agent_logs can both echo
    # it to Cloud Logging and persist it for GET /logs. Line-buffered text; bad bytes are replaced.
    return subprocess.Popen(["python", "agent_runner.py"], cwd=WORKLOAD_CWD, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors="replace", bufsize=1,
                            preexec_fn=_preexec(uid, gid, no_new_privs=True))


# =============================================================================
# Agent log capture -- the agent process's stdout/stderr, served by the harness at GET /logs
# =============================================================================

_AGENT_LOG_TMP = AGENT_LOG_FILE + ".tmp"


def _write_agent_log(lines) -> None:
    """Atomically replace the agent log file with `lines` (newest last).

    The harness reads the file by path, so the write-tmp-then-os.replace makes it impossible to
    observe a half-written file. The setgid RUNTIME_DIR keeps the new inode in the `greevils`
    group and chmod 0640 keeps it readable by the harness.
    """
    with open(_AGENT_LOG_TMP, "w") as f:
        f.write("\n".join(lines))
        if lines:
            f.write("\n")
    os.chmod(_AGENT_LOG_TMP, 0o640)
    os.replace(_AGENT_LOG_TMP, AGENT_LOG_FILE)


def _pump_agent_logs(stream) -> None:
    """Drain the agent process's combined output: echo each line to our stdout (so it still
    reaches Cloud Logging) and keep the last AGENT_LOG_LINES lines in the file the harness serves.

    readline() is given a max size so a single newline-less blob is read (and stored) in bounded
    chunks rather than buffering the whole thing -- this keeps both the file and our memory bounded
    no matter what the agent prints. Flushes to disk at most ~4x/s (so a chatty agent can't thrash
    tmpfs) and once more at EOF.
    """
    buf = collections.deque(maxlen=AGENT_LOG_LINES)
    last_flush = 0.0
    try:
        while True:
            raw = stream.readline(AGENT_LOG_LINE_MAX_CHARS)
            if raw == "":
                break  # EOF (agent process exited)
            sys.stdout.write(raw)
            sys.stdout.flush()
            buf.append(raw.rstrip("\n"))
            now = time.monotonic()
            if now - last_flush >= 0.25:
                _write_agent_log(buf)
                last_flush = now
    finally:
        _write_agent_log(buf)


# =============================================================================
# Attestation token -- client for the CS launcher's local socket
# =============================================================================

class _UnixHTTPConnection(http.client.HTTPConnection):
    """http.client over an AF_UNIX socket (for the Google launcher socket)."""

    def __init__(self, path):
        super().__init__("localhost")
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self._path)
        self.sock = s


def _post_json(conn, path, payload):
    body = json.dumps(payload)
    conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    data = resp.read()
    if resp.status != 200:
        raise RuntimeError(f"token endpoint {path} -> {resp.status}: {data[:300]!r}")
    return data.decode().strip()


def fetch_token(audience: str, nonce: str) -> str:
    """Ask the CS launcher for an attestation token bound to `nonce`."""
    path = "/v1/intel/token" if BACKEND == "ita" else "/v1/token"
    conn = _UnixHTTPConnection(LAUNCHER_SOCKET)
    return _post_json(conn, path, {
        "audience": audience,
        "token_type": "OIDC",
        "nonces": [nonce],
    })


# =============================================================================
# Harness-only token socket -- mints HARNESS_AUDIENCE tokens for the harness ALONE
# =============================================================================
# A tiny line protocol over a Unix socket the supervisor restricts to the harness UID: the client
# (the harness) writes one line `<nonce>\n`; we mint a HARNESS_AUDIENCE attestation token bound to
# that nonce and write `<token>\n` (or `ERR <msg>\n`). The harness uses this token for BOTH the
# key-store API gate and the KMS Workload-Identity exchange (see signer/account_store.py). The
# agent runs as a different UID and cannot open this socket (mode 0600, owner harness).

class _HarnessTokenHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            nonce = self.rfile.readline(256).decode(errors="replace").strip()
            if not nonce:
                self.wfile.write(b"ERR missing nonce\n")
                return
            token = fetch_token(HARNESS_AUDIENCE, nonce)
            self.wfile.write((token + "\n").encode())
        except Exception as e:  # noqa: BLE001 -- relay the failure to the harness, don't crash
            self.wfile.write(f"ERR {type(e).__name__}: {e}\n".encode())


class _ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def serve_harness_token_socket() -> None:
    """Bring up the harness-only token socket, locked to the harness UID (mode 0600).

    Must be running BEFORE the harness starts (it mints its token at boot). Bound under the setgid
    RUNTIME_DIR the harness owns."""
    try:
        os.unlink(HARNESS_TOKEN_SOCKET)
    except FileNotFoundError:
        pass
    srv = _ThreadingUnixServer(HARNESS_TOKEN_SOCKET, _HarnessTokenHandler)
    h_uid, _ = _ids(HARNESS_USER, SHARED_GROUP)
    # Owner = harness, mode 0600 -> ONLY the harness UID (and root) can connect; the agent UID,
    # though in the shared group, gets no access. This is the whole gate on HARNESS_AUDIENCE.
    os.chown(HARNESS_TOKEN_SOCKET, h_uid, 0)
    os.chmod(HARNESS_TOKEN_SOCKET, 0o600)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[supervisor] harness token socket on {HARNESS_TOKEN_SOCKET} "
          f"(audience={HARNESS_AUDIENCE}, harness-UID only)", flush=True)


def lock_launcher_socket() -> None:
    """Restrict the CS launcher token socket to root, so the non-root agent can't mint tokens
    DIRECTLY (bypassing the supervisor's audience segregation).

    Best-effort + logged: on the current CS image the socket is already root-only (confirmed the
    agent UID can't reach it), so this is a confirming no-op; the chmod is belt-and-suspenders for
    future images. If a future image exposes it and the chmod can't be applied, the agent-isolation
    assumption is unmet and MUST be closed another way (e.g. a mount namespace for the agent -- see
    the repo-root ARCHITECTURE.md). Locking it does not affect the launcher (the listener) or the
    supervisor's own root access."""
    try:
        st = os.stat(LAUNCHER_SOCKET)
        os.chmod(LAUNCHER_SOCKET, 0o600)
        try:
            os.chown(LAUNCHER_SOCKET, 0, 0)
        except OSError:
            pass  # chmod alone already drops non-owner access; chown is best-effort
        print(f"[supervisor] locked launcher socket {LAUNCHER_SOCKET} to root "
              f"(was mode {st.st_mode & 0o777:o})", flush=True)
    except FileNotFoundError:
        print(f"[supervisor] WARNING: launcher socket {LAUNCHER_SOCKET} not found to lock", flush=True)
    except OSError as e:
        print(f"[supervisor] WARNING: could not lock launcher socket {LAUNCHER_SOCKET} ({e}); "
              f"the agent may be able to mint tokens directly -- isolate it (mount namespace)",
              flush=True)


# =============================================================================
# Token HTTP server -- the public :8443 endpoint a remote verifier calls
# =============================================================================

class Handler(BaseHTTPRequestHandler):
    """Serves GET /token?nonce=...&audience=... (the attestation token) and GET /healthz."""

    def _send(self, code, body, ctype="text/plain"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/healthz":
            return self._send(200, "ok")
        if u.path != "/token":
            return self._send(404, "not found")

        qs = parse_qs(u.query)
        nonce = (qs.get("nonce") or [""])[0]
        if not nonce:
            return self._send(400, "missing nonce")
        # SECURITY: this public port mints ONLY the verify audience, regardless of any `audience`
        # query param. That is what stops the agent / outside participant -- who can only reach
        # here -- from obtaining a HARNESS_AUDIENCE token the key-store API / KMS would accept. Do
        # NOT honor a caller-supplied audience here. (The harness mints HARNESS_AUDIENCE over its
        # own UID-restricted socket; see serve_harness_token_socket.)
        try:
            token = fetch_token(VERIFY_AUDIENCE, nonce)
        except Exception as e:
            return self._send(502, f"token fetch failed: {e}")
        return self._send(200, token)

    def log_message(self, *a):
        pass


# =============================================================================
# Entry point
# =============================================================================

def main():
    # No egress restriction: the workload has unrestricted network access.
    _provision_dirs()

    # Deterministic-account token control (see the repo-root ARCHITECTURE.md): lock the launcher
    # socket to root so the agent can't mint tokens directly, and bring up the harness-only token
    # socket BEFORE the harness boots (it mints its token there during provision_account()).
    lock_launcher_socket()
    serve_harness_token_socket()

    harness_env, agent_env = _split_env()

    print(f"[supervisor] starting harness as {HARNESS_USER} ...", flush=True)
    harness = start_harness(harness_env)
    print(f"[supervisor] harness pid={harness.pid}; starting agent as {AGENT_USER} ...",
          flush=True)
    agent = start_agent(agent_env)
    # Capture the agent process's logs (for the harness's GET /logs) on a background thread.
    threading.Thread(target=_pump_agent_logs, args=(agent.stdout,),
                     name="agent-log-pump", daemon=True).start()
    print(f"[supervisor] agent pid={agent.pid}; serving token on :{LISTEN[1]} "
          f"(backend={BACKEND})", flush=True)

    server = ThreadingHTTPServer(LISTEN, Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    # The harness is the critical process (it holds the key + custody). If it exits, we tear the
    # whole workload down so CS marks it complete. If the AGENT exits (e.g. a participant bug or
    # a clean finish), we keep the harness alive so the participant can still /giveup and
    # withdraw -- we just note it once.
    agent_noted = False
    try:
        while harness.poll() is None:
            if agent.poll() is not None and not agent_noted:
                print(f"[supervisor] agent exited code={agent.returncode} "
                      f"(harness stays up for withdrawal)", flush=True)
                agent_noted = True
            time.sleep(2)
    finally:
        server.shutdown()
        if agent.poll() is None:
            agent.terminate()
        if harness.poll() is None:
            harness.terminate()
    print(f"[supervisor] harness exited code={harness.returncode}", flush=True)
    sys.exit(harness.returncode or 1)


if __name__ == "__main__":
    main()
