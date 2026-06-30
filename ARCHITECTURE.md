# Workload Architecture

> **Status:** the implemented architecture for the in-TEE workload. The source is organized by
> trust role: [supervisor.py](supervisor.py) (root bootstrap), [signer/](signer/) (trusted --
> holds the key), and [agent/](agent/) (untrusted -- runs the participant's code). See also
> [README.md](README.md) for the build + file layout.

## Summary

The workload runs as **two isolated OS processes** inside one Confidential Space TDX VM, under
one attested image digest **D**:

- **Harness** (trusted, organizer code) — generates the trading account, holds its signer/key,
  owns the Hyperliquid `Exchange` + custody, and exposes a **method-whitelisted trading API**. It
  never executes participant code.
- **Agent** (untrusted, participant code) — runs as a **separate, lower-privileged user** in a
  separate process, with **no key in its memory**. It can do whatever it wants internally
  (multiple files, threads, sub-processes) and reaches the account **only** by calling the
  harness over HTTP.

Digest **D contains both** the harness and the participant's encrypted agent bundle, so
attestation of D binds *exactly which code* — harness and agent — is running. The harness also
decrypts the agent bundle, computes its hash, and **publishes that hash over HTTP**, so the team
and the outside world can see which agent is running, independent of the harness version.

```
Confidential Space TDX VM  —  one attested image, digest D = harness + agent-bundle.enc
┌─────────────────────────────────────────────────────────────────────────┐
│ supervisor.py  (root: spawns both as distinct users, then serves token) │
│                                                                         │
│  ┌─ HARNESS  (user: harness — holds the secret) ───────────────────┐    │
│  │  • generates trading account; key in memory only                │    │
│  │  • owns Hyperliquid Exchange + deposit/withdraw/custody         │    │
│  │  • decrypts agent-bundle.enc, computes H(bundle), provisions    │    │
│  │    the plaintext to the agent's dir (never execs it)            │    │
│  │  • trading API on 127.0.0.1 (loopback) — METHOD-WHITELISTED     │    │
│  │  • participant API/UI on :8080 (MASTER_ACCOUNT-signed)          │    │
│  │      + public GET /agent  → H(bundle)                           │    │
│  └───────────────────────▲─────────────────────────────────────────┘    │
│                          │ 127.0.0.1 HTTP: {method, params} → result    │
│  ┌───────────────────────┴── AGENT  (user: agent — no secret) ──────┐   │
│  │  • runs the participant's decrypted bundle (any layout/language) │   │
│  │  • can ONLY request trades through the loopback API              │   │
│  │  • cannot read harness memory, files, or the key                 │   │
│  └──────────────────────────────────────────────────────────────────┘   │
│                                                                         │
│  attestation token server on :8443  (supervisor)                        │
└─────────────────────────────────────────────────────────────────────────┘
```

## Why two processes

The participant **writes the agent**, and it runs **inside the TEE**. Confidential Space
protects the workload from the *host* and the *organizer* — but **not** from code running inside
it, so the agent is the threat. In a single Python process there is no way to keep the key from
the agent: `__name` is mere name-mangling (`proxy._ExchangeProxy__hl_exchange.wallet.key`), and
`gc.get_objects()` reaches every object on the heap regardless. The in-process `ExchangeProxy`
only constrains an agent that *chooses* to cooperate — it is cosmetic.

The only real boundary is an **OS process boundary**: put the key in a different-UID process the
agent cannot trace, and give the agent nothing but an API. Then the agent's only power over the
account is the method-whitelisted trading call.

## Trust and threat model

- **Protected — safety:** the trading key's secrecy, and therefore "the agent cannot extract the
  key or move funds off the account." A malicious agent can act on the account only through the
  method-whitelisted API, which excludes withdrawal/transfer.
- **Enforced by the validator, not the harness:** trading *policy* (which coins, how much
  leverage). It changes frequently, so it is kept out of the attested image and scored downstream;
  the harness's API accepts in-policy and out-of-policy trades alike.
- **Protected — provenance:** "this account was traded by *exactly this* committed agent code."
  Provided by D (which contains the agent) plus the published agent hash (below). Note this is a
  *separate* property from safety — safety holds for any agent; provenance requires the agent to
  be measured, which is why it lives in D.
- **Handled by CS:** host/operator and organizer cannot read TEE memory; the attested digest D
  fixes the harness code (and thus the security boundary).

## Image digest D and the agent hash

Two complementary identifiers, for two audiences:

1. **Digest D — the immutable, attested binding.** D is content-addressed over the whole image:
   harness code **and** `agent-bundle.enc` (the participant's encrypted zip). Attestation of D
   proves the VM runs this exact harness + this exact (encrypted) agent. Any change to either
   produces a new D. This is what the validator/approval flow commits and checks. Because Fernet
   is authenticated, the ciphertext in D decrypts to exactly one plaintext under the
   participant's key, so the binding to the running code is unambiguous even though the code is
   encrypted.

2. **Agent hash — the human-readable, harness-independent identifier.** Inside the TEE the
   harness decrypts the bundle and computes `H = SHA-256(decrypted bundle bytes)`, then serves it
   at **`GET /agent`** (public). Because D pins the harness and attestation proves the audited
   harness is running, the published `H` is trustworthy. This lets anyone see *which agent code*
   is running **without** having to reason about the harness bytes (D changes when the harness is
   updated even if the agent is identical; `H` does not). The participant can prove `H` is their
   code by revealing the preimage; everyone else just sees a stable agent fingerprint. The hash
   leaks nothing about the code's contents.

**To verify which agent ran:** attest the VM against an approved D, then read `GET /agent` for the
agent-level hash. The participant matches `H` against `sha256(their bundle.zip)` locally.

## The two processes

### Harness (trusted)
Small, organizer-authored, auditable. It:
- provisions the trading account; the private key lives **only** in its memory (never on disk,
  in logs, in env, or in argv). It is persisted as ciphertext for a **stable address across
  reboots** — double-wrapped (an AGENT_KEY-derived layer + Cloud KMS) and stored in the API, recoverable only by the harness, which alone can
  mint the privileged attestation token the key-store + KMS require. See the "Deterministic trading
  account" section of the repo-root [ARCHITECTURE.md](../../ARCHITECTURE.md);
- owns the Hyperliquid `Exchange`, the deposit/withdraw paths, and custody;
- decrypts `agent-bundle.enc` with the participant's `AGENT_KEY`, computes `H(bundle)`, serves it
  at `GET /agent`, and **provisions the plaintext into the agent user's working dir** — it never
  imports or `exec`s the agent itself (that alone removes the entire in-process attack surface);
- exposes the **trading API** to the agent over a loopback HTTP server on `127.0.0.1` (method-whitelisted, below);
- serves the **participant API/UI** on `:8080`: `GET /agent` (hash, public), `GET /address`,
  `GET /balances`, and the `MASTER_ACCOUNT`-signed `POST /deposit` / `POST /giveup` /
  `POST /sign-claim` — the agent never gets these.

### Agent (untrusted)
- runs as a **distinct, lower-privileged UID** with no key in its address space;
- runs the participant's entrypoint — **any layout, any language**; threads/sub-processes are
  fine;
- its only capability over the account is the harness trading API;
- cannot read the harness's memory, files, or key (see isolation requirements).

The harness injects the agent's runtime config via env: `GREEVILS_AGENT_URL` (the loopback
trading API, e.g. `http://127.0.0.1:8081`); the account address is read from that API
(`GET /address`). The participant's own `AGENT_ENV` (API keys etc.) is unpacked into the agent
process too.

## The trading API (the boundary)

`ExchangeProxy`-as-an-object disappears; its *method whitelist* moves into the harness's
trading-API handler, where it becomes a real boundary. There is **no SDK** — the agent makes a
plain HTTP `POST /call {method, params}` to `$GREEVILS_AGENT_URL` (`http://127.0.0.1:8081`), any
language/client. The harness:

1. rejects any `method` not on the whitelist — checked **before** any `getattr`, so no
   dunder/attribute escapes. This is a **security** boundary (keeping the agent off the
   withdrawal/transfer surface), not trading policy;
2. forces the organizer's `builder` fee onto order-placing calls, overriding any the agent passed;
3. calls `getattr(exchange, method)(**params)` and returns `{ok, result, error}`.

It does **not** check trading *policy* (which coins, how much leverage). That changes frequently,
so the harness leaves it out of the attested image; the **validator** enforces it downstream.

`GET /state`, `/address` round it out. Market data needs no key, so the agent reads Hyperliquid's
info endpoint directly, keeping the trading API minimal.

## Isolation requirements

The HTTP API is only the channel; the security is the OS isolation. The first group is
load-bearing; the rest close side channels that bypass it.

**A. Memory isolation (core)**
1. Harness and agent run as **different UIDs** (same UID ⇒ `ptrace` works ⇒ key is readable).
2. Agent has **no `CAP_SYS_PTRACE`** (drop all caps).
3. Agent **cannot escalate**: `no_new_privs`, no reachable setuid/setgid binaries (the Dockerfile
   already strips setuid bits).

→ Different UID + no ptrace cap blocks `ptrace` and `/proc/<harness>/{mem,environ}` reads.

**B. Channel restriction**
4. Trading API bound to **`127.0.0.1`, never `EXPOSE`d** — reachable only by in-VM processes
   (the participant has no shell and can't reach a non-exposed port; the only in-VM caller is the
   agent). No auth token: the loopback bind is the gate. **Never bind `0.0.0.0` or `EXPOSE` it.**
5. Agent cannot reach the launcher socket or any privileged endpoint. For the deterministic-account
   feature this is **load-bearing**: the agent must not be able to mint a `greevils-harness`
   attestation token. That audience is minted only over a harness-UID-restricted socket; the
   launcher socket is locked to root; the public `:8443` mints only the verify audience. **Verified
   on a real CS VM:** the agent UID can reach neither the harness token socket nor the launcher
   socket (re-confirm if the CS base image changes; else isolate it per E10). See the "Deterministic
   trading account" section of the repo-root [ARCHITECTURE.md](../../ARCHITECTURE.md).

**C. No-leak side channels (bypass ptrace)**
6. Key **never** written to disk, logs, env, or argv — in-memory only (the agent can read
   `GET /logs`; one stray line is fatal).
7. **Core dumps disabled** for the harness (`RLIMIT_CORE=0`).
8. The API only performs trades / signed claims; it never returns the key.

**D. No code injection via the shared filesystem**
9. The agent **cannot write anything the harness reads or executes**: harness code/deps/config on
   root-owned, agent-unwritable paths (`/app` ✓), and the agent's writable scratch off the
   harness's import path. The plaintext bundle the harness provisions is written into the **agent
   user's** dir, which the harness never executes.

**E. Hardening (defense-in-depth)**
10. Run the agent in its own namespaces (PID/mount/net) or a separate container.
11. cgroup CPU/memory limits so the agent can't DoS the harness.

**Minimal sufficient subset:** A + B4 + C6 + C7 + D9.

## Submission & deploy flow

1. **Author** — the participant writes a multi-file agent with a required `entry.py` entrypoint
   and (optionally) a `requirements.txt` for its pip deps. No manifest.
2. **Package + encrypt** — `greevils package ./myagent` zips it and encrypts the zip with a fresh
   `AGENT_KEY` (Fernet) → `agent-bundle.enc`. The participant can record `sha256(bundle.zip)`
   locally — it will equal the harness's published `H`.
3. **Submit** — upload the ciphertext to greevils-api; it bakes `agent-bundle.enc` into a
   per-submission image and builds/publishes it, recording digest **D**.
4. **Deploy** — launch the CS VM on image `@D`, passing `AGENT_KEY` and `MASTER_ACCOUNT` as
   tee-env. Verification attests **D**.
5. **In the TEE** — the harness decrypts the bundle, computes + serves `H` at `GET /agent`,
   provisions the plaintext to the agent user, and starts the agent process; the agent
   pip-installs `requirements.txt`, runs `entry.py`, and trades only through the loopback API.
6. **Iterate** — change the agent → re-package → resubmit → rebuild (new D) → redeploy.

Pip deps travel **inside** the bundle (`requirements.txt`) and are installed at runtime in the
TEE (`pip --user`). They are therefore **not** part of digest D — only the requirements.txt text
is (it's in the bundle, hence in `H`). Pin versions/hashes for reproducible installs.

## Invariants that do not change

- **Encrypt-before-submit** — the organizer only ever holds ciphertext; the agent is decrypted
  only inside the attested TEE.
- **Attested harness** — D is the trust anchor; verifying D verifies the whole custody +
  method-whitelist boundary (trading policy is the validator's, not baked into D).
- **Reserved config** — `AGENT_KEY`, `MASTER_ACCOUNT`, the harness URLs, `CS_TOKEN_*`, `GREEVILS_*`
  cannot be shadowed by the participant's `AGENT_ENV` blob, and the deterministic-account config /
  harness token socket are never injected into the agent process at all.
- **Withdrawals go only to `MASTER_ACCOUNT`**, signed by the TEE key the agent can't reach.
