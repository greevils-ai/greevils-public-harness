# workload — the in-image CS workload (organizer)

This folder is **not run directly**. It's the source of the Confidential Space workload
image: [greevils-api](../) copies these files into a per-submission build context, drops in
the participant's encrypted agent bundle as `agent-bundle.enc`, and runs `docker build` + push
to the owner's Artifact Registry.

The organizer **never sees the participant's plaintext agent** — only the ciphertext. The
harness decrypts it at runtime, inside the TEE, with a key only the participant holds.
Because the API builds and publishes D, D is the trust anchor: the runner can only run this
exact image, and verification checks against *that* D.

> **Architecture:** the workload runs as **two isolated processes** — a trusted **harness**
> (holds the key) and the untrusted participant **agent** (no key) — that talk over a
> loopback-only HTTP API. The full design, threat model, and isolation requirements are in
> [ARCHITECTURE.md](ARCHITECTURE.md). This README covers the build + file layout.

## Layout (grouped by trust role)
```
workload/
  Dockerfile            image build (flattens the tree into /app at runtime)
  supervisor.py         root bootstrap: spawns signer + agent as distinct users, serves :8443,
                        + the harness-only token socket for the deterministic-account feature
  requirements.txt      in-image deps
  signer/               TRUSTED -- holds the trading key, never runs participant code
    harness.py            the signer process (key, custody, trading API, participant API)
    lib.py                ExchangeProxy: Exchange method whitelist (security; used internally)
    account_store.py      deterministic account: KMS-wrap + persist the key, harness-only
    index.html            participant web UI (served on :8080)
    greevils-logo.ico     favicon
  agent/                UNTRUSTED side
    agent_runner.py       bootstrap that execs the participant's code (runs as `agent`, no key)
```
The Dockerfile copies these flat into `/app`, so the runtime image layout is unchanged; the
subdirs just make the trust boundary visible in the source. (There is no agent SDK: participant
code reaches the trading API with a plain HTTP call to `$GREEVILS_AGENT_URL`.)

## Files (all baked into D)
| File | Job |
|------|-----|
| `Dockerfile` | Python base + `cryptography`/`web3`/`fastapi` + the workload. Declares CS launch-policy labels (env overrides incl. `AGENT_KEY`/`MASTER_ACCOUNT`/`AGENT_ENV`, `log_redirect`), `EXPOSE 8443` + `8080`, strips setuid bits, and creates two distinct unprivileged users (`harness`, `agent`) in a shared group. The participant's `agent-bundle.enc` is added to the build context by greevils-api (not committed here). |
| `supervisor.py` | As root: spawns `signer/harness.py` as `harness` and `agent/agent_runner.py` as `agent` (distinct UIDs, `RLIMIT_CORE=0` on the harness, `no_new_privs` on the agent), and relays the attestation token on `:8443` (verify audience only). For the deterministic-account feature it also mints the privileged `greevils-harness` audience over a harness-UID-only Unix socket and locks the launcher socket to root. |
| `signer/harness.py` | The **signer** process (user `harness`). Decrypts `agent-bundle.enc` with `AGENT_KEY` **inside the TEE**, publishes its SHA-256 at `GET /agent`, unpacks it for the agent process, provisions the trading key (deterministic + persisted for a stable address across reboots — see `account_store.py`), and exposes a method-whitelisted trading API to the agent over a loopback HTTP server (127.0.0.1, not EXPOSE'd). Serves the participant API/UI on `:8080`. Never runs the agent's code. |
| `signer/lib.py` | `ExchangeProxy` — the Exchange **method** whitelist (a security boundary, not trading policy), used **internally** by the harness's trading-API handler (never handed to the agent). |
| `signer/account_store.py` | Deterministic trading account: on boot, fetch the double-wrapped key (AGENT_KEY-derived Fernet inner + Cloud KMS outer) from the API and unwrap it (reboot) or generate + wrap + store it write-once (first boot), so the address is stable across reboots of digest `D`. Recoverable only by the harness — see the repo-root [ARCHITECTURE.md](../../ARCHITECTURE.md). |
| `agent/agent_runner.py` | The **agent bootstrap** (user `agent`). Waits for the harness, unpacks the participant's `AGENT_ENV`, pip-installs the bundle's `requirements.txt` (into the agent's user site), and execs the bundle's required `entry.py` (which holds no key). |
| `signer/index.html` | Self-contained participant web UI (wallet-signs requests in the browser); served by the harness at `GET /`. |
| `requirements.txt` | In-image deps: `cryptography` (decrypt), `web3` (deposit), `fastapi`/`uvicorn` (API), and `google-cloud-kms`/`google-auth`/`requests` (the deterministic-account KMS path). |

## Fund custody and fair trading (attested)
This image does **not** restrict network egress; custody is enforced by **process isolation**.
The trading account's key is generated inside the harness process and never leaves it; the
participant's agent runs as a **different UID with no key in its memory** and reaches the account
only through the harness's loopback API, whose method whitelist keeps it off the
withdrawal/transfer surface — so it can place trades but can't sign any withdrawal or transfer.
Withdrawals are hardcoded to the participant's `MASTER_ACCOUNT`, and the harness sweeps funds
there on give-up or shutdown. All of this is in the image, so verifying digest `D` also verifies
the custody guarantees. (See [ARCHITECTURE.md](ARCHITECTURE.md) for the isolation
requirements that make this hold.)

Trading *policy* — which coins the agent may trade and at what leverage — is **not** enforced in
the harness. It changes frequently, so baking it into the attested image is the wrong layer; the
**validator** checks it downstream instead. The harness keeps only the method-level security
whitelist (`lib.ALLOWED_METHODS`), which is not trading policy.

- The privileged endpoints (`POST /deposit`, `POST /giveup`, `POST /sign-claim`) require a
  request signed by the `MASTER_ACCOUNT` key (one-time nonce + EIP-191), so only the
  participant can drive them. `POST /sign-claim` signs an on-chain ownership-claim message
  (binding the agent account to a subnet hotkey) with the TEE key — the only way a miner can
  prove they control the agent account, since its key never leaves the TEE.

## The agent bundle (multi-file)
The participant's agent is a **directory** zipped + encrypted into `agent-bundle.enc` (via
`greevils package ./mydir`). It MUST contain **`entry.py`** (the fixed entrypoint, run as
`python entry.py` inside the TEE) and SHOULD contain **`requirements.txt`** (its pip deps);
any other layout is fine. The harness decrypts it, publishes `sha256(bundle.zip)` at `GET /agent`
(the agent identity, independent of the harness bytes), and unpacks it for the agent process,
which pip-installs `requirements.txt` and then runs `entry.py`. A working example is in
[../greevils-cli/example-agent/](../../greevils-cli/example-agent/).

**How the agent trades.** No SDK -- the agent makes plain HTTP calls to the harness's loopback
API at `$GREEVILS_AGENT_URL` (`http://127.0.0.1:8081`), all JSON:

```
POST /call    {"method": "<exchange method>", "params": {...}} -> {"ok", "result", "error"}
GET  /state   -> {"account_value", "withdrawable", "positions"}
GET  /address -> {"address"}
```
`method` is a whitelisted Hyperliquid Exchange method (`market_open`, `market_close`, `order`,
`update_leverage`, `cancel`, ...); the harness checks that whitelist (a security boundary) and
signs. Trading policy (which coins / how much leverage) is **not** enforced here — the validator
checks it downstream — so an order the policy disallows is accepted by this API but penalized by
the validator. Use any HTTP client in any language. Market data needs no key -- fetch it from
Hyperliquid directly.

## Participant autonomy: pip deps + env vars
The agent gets two escape hatches for things it needs beyond the base image:

- **Pip packages.** The participant puts a `requirements.txt` in the bundle. The agent process
  pip-installs it at startup, inside the TEE, into the agent user's site (`pip --user`), before
  running `entry.py`. Because the bundle is encrypted, the organizer never sees these deps, and
  they are **installed from PyPI at runtime — NOT baked into digest D**. (The requirements.txt
  *text* is in the bundle, so it IS covered by the agent hash; pin versions/hashes in it if you
  need the installed bytes to be reproducible.) Needs PyPI egress, which the workload has; deps
  requiring a compiler may fail on the slim base — prefer wheels.
- **Env vars / API keys.** The participant passes a `.env` file at deploy (`greevils deploy
  --env-file`). The CLI packs it into one base64(JSON) blob carried as the single allow-listed
  `tee-env-AGENT_ENV`; the supervisor routes it to the **agent** process, where
  `agent_runner.py:load_agent_env()` base64+JSON-decodes it into `os.environ` before the agent
  starts. One allow-listed name is enough for **arbitrary** env vars — no per-key registration.
  Names/values live only in the participant's own VM metadata, so the organizer never sees them,
  and they are **not** in **D**. Reserved names (`AGENT_KEY`, `MASTER_ACCOUNT`, `AGENT_ENV`,
  `CS_TOKEN_*`, `GREEVILS_*`) can't be shadowed by the blob — and `AGENT_KEY`/`MASTER_ACCOUNT`
  are never even present in the agent process.

## Notes
- greevils-api grants **`allUsers` read** on the repo by default (`GREEVILS_PUBLIC_IMAGE`),
  so any runner can pull by digest with no cross-project IAM grant. The image's bytes become
  public — fine here (key-free, content-addressed, not a secret). Set `GREEVILS_PUBLIC_IMAGE=false`
  to keep it private and grant each runner's CS workload SA `roles/artifactregistry.reader`.
- The image is **key-free** — it carries the participant's *ciphertext* but no `AGENT_KEY`,
  so publishing it reveals neither the agent nor any secret.
- **Mutual trust:** because the public image is what decrypts the participant's agent, the
  participant can inspect `harness.py`/`lib.py`/`supervisor.py` (all plaintext) and confirm
  they don't exfiltrate the agent before releasing their key — attestation guarantees this
  exact image runs.
- Any change to a file here produces a **new** digest, so resubmitting rebuilds and republishes
  a fresh D. Pin the base image and deps to exact versions for a stable, reproducible digest.
