# The Confidential Space workload image.
#
# We own the workload: a normal Python base + our own harness.py (+ agent.py, lib.py) +
# the token supervisor. The whole image's bytes form THIS image's digest, which the CS
# launcher reports as the `submods.container.image_digest` token claim -- unforgeable by
# the operator. (Pin the base by digest -- FROM python:3.12-slim@sha256:... -- if you
# want the build reproducible for third parties.)
FROM python:3.12-slim

# Unbuffered stdout/stderr. Confidential Space pipes the container's output to Cloud Logging,
# and Python block-buffers stdout when it's not a TTY -- so any print() WITHOUT flush=True
# (e.g. the participant agent's) would sit in the buffer and never show up in the logs until
# the buffer fills or the process exits. This makes every print() appear immediately.
ENV PYTHONUNBUFFERED=1

# Run the supervisor as root so it can reach the CS launcher's token socket; it drops to
# the unprivileged 'appuser' when it spawns heartbeat (see supervisor.py).
USER root

# Confidential Space refuses to inject any `tee-env-*` VM-metadata variable unless the
# image explicitly allow-lists it here. The runner passes tee-env-CS_TOKEN_BACKEND to
# pick the token backend at deploy time; without this label the launcher rejects that
# env, fails the workload before the container starts, and powers the VM off.
# AGENT_ENV carries the participant's own env vars (e.g. API keys) as one opaque,
# base64(JSON) blob. CS only injects an allow-listed name, but here a SINGLE allow-listed name
# lets the participant pass ARBITRARY env vars without registering their names with the
# organizer -- the harness unpacks the blob into os.environ inside the TEE (see harness.py).
# Names + values live only in the participant's own VM metadata; the organizer never sees them.
LABEL "tee.launch_policy.allow_env_override"="CS_TOKEN_BACKEND,CS_TOKEN_AUDIENCE,AGENT_KEY,MASTER_ACCOUNT,AGENT_ENV"

# On a hardened (production) CS image the launcher's default log_redirect policy is
# "debugonly", so `tee-container-log-redirect=true` is refused and the workload fails to
# start. Opt in to redirect on production too. (Container stdout then goes to Cloud
# Logging, readable by the operator -- fine here; the TEE still proves which image runs.)
LABEL "tee.launch_policy.log_redirect"="always"

# Confidential Space blocks ALL inbound ports by default; the GCP firewall rule is not
# enough. The CS launcher (image >= 230600) only opens an inbound port if the image
# declares it with EXPOSE. Without this, packets to :8443 reach the VM but are dropped by
# the CS guest firewall (ICMP works, TCP times out) and the token server is unreachable.
EXPOSE 8443/tcp

# harness.py runs a FastAPI server that serves the TEE-generated account address. Same CS
# rule as above: the launcher only opens this inbound port because it's declared here.
EXPOSE 8080/tcp

# NOTE: the harness's agent trading API (127.0.0.1:8081) is INTENTIONALLY NOT exposed. That
# loopback binding + the absence of an EXPOSE here is the entire access control for a port that
# PLACES TRADES -- only in-VM processes (i.e. the agent) can reach it. Do NOT add EXPOSE 8081.

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# (Participant agent dependencies are NOT installed at build time. The agent's requirements.txt
# travels INSIDE the encrypted bundle -- which the organizer never sees -- and the agent process
# pip-installs it at runtime, inside the TEE, into its own user site. See agent/agent_runner.py.)

# Strip setuid/setgid bits from every binary: the unprivileged agent must have NO way to
# regain privileges. General hardening for the unprivileged-workload model.
RUN find / -xdev -perm -4000 -o -perm -2000 -type f -exec chmod -s {} + 2>/dev/null || true

# Two distinct unprivileged users in a shared group (see ARCHITECTURE.md): `harness` holds the
# trading key; `agent` runs the participant's code with NO key. Different UIDs is what stops the
# agent from ptrace-reading the harness's memory; the shared `greevils` group lets the agent
# reach the harness-owned source dir + trading socket (group-rw) but not write the harness's files.
RUN groupadd --gid 10003 greevils \
 && useradd --uid 10001 --gid greevils --create-home --home-dir /home/harness harness \
 && useradd --uid 10002 --gid greevils --create-home --home-dir /home/agent agent

WORKDIR /app
# The workload, flattened into /app at runtime (the source repo groups it by trust role under
# signer/ and agent/ -- see ARCHITECTURE.md). The SIGNER (harness + exchange lib + participant
# UI), the agent bootstrap, and the participant's ENCRYPTED agent BUNDLE. Only the ciphertext
# (agent-bundle.enc) ships -- never plaintext; the harness decrypts + hashes + unpacks it at
# runtime inside the TEE, and the separate agent process runs it.
COPY signer/harness.py signer/lib.py signer/account_store.py agent/agent_runner.py \
     signer/index.html signer/greevils-logo.ico agent-bundle.enc /app/

# (No agent SDK: the participant's code reaches the trading API with a plain HTTP call to
# $GREEVILS_AGENT_URL = http://127.0.0.1:8081 -- no organizer module to import.)

# CS runs the supervisor as the container's main process (root): it spawns harness.py as `harness`
# and agent_runner.py as `agent`, and serves the token on :8443.
COPY supervisor.py /
ENTRYPOINT ["python", "/supervisor.py"]
