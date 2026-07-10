"""Organizer's workload harness -- the SIGNER process (see ARCHITECTURE.md).

This process holds the secret and never runs participant code. It:
  * Decrypts the participant's ENCRYPTED agent BUNDLE (agent-bundle.enc, a zip) with the
    participant's AGENT_KEY -- inside the TEE, isolated from operator and organizer -- computes
    its SHA-256 (the agent identity, published at GET /agent), and unpacks the plaintext into the
    agent source dir for the SEPARATE, lower-privileged agent process to run.
  * Provisions a trading account INSIDE the TEE -- its private key never leaves this process's
    memory. The key is double-wrapped (an AGENT_KEY-derived layer + Cloud KMS) and persisted in the
    API (see account_store.py / the repo-root ARCHITECTURE.md) so the address is stable across
    reboots, recoverable only by this harness (it
    alone can mint the privileged attestation token the key-store + KMS require). Falls back to a
    fresh key only if the deterministic-account config isn't present (e.g. local dev).
  * Exposes a trading API to the agent over a loopback HTTP server (127.0.0.1, never EXPOSE'd).
    Calls go through lib.ExchangeProxy (used INTERNALLY here -- never handed to the agent), which
    whitelists which Exchange METHODS the agent may call (a security boundary keeping it off the
    withdrawal/transfer surface). Trading policy -- which coins, how much leverage -- is NOT
    enforced here; it changes frequently and is checked downstream by the validator. The agent has
    no key, so this API is its only path to the account.
  * Serves the participant API/UI on :8080 (deposit / withdraw / give-up / sign-claim, MASTER_ACCOUNT-signed)
    plus the public GET /agent (agent hash) and GET /address/balances.
  * On give-up or shutdown, closes positions and sweeps the balance to MASTER_ACCOUNT.
"""
import hashlib
import io
import json
import os
import secrets
import signal
import sys
import threading
import time
import zipfile
from datetime import datetime, timezone
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

import eth_account
import uvicorn
from cryptography.fernet import Fernet
from eth_account.messages import encode_defunct
from fastapi import Body, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from web3 import Web3

from hyperliquid.exchange import Exchange
from hyperliquid.utils import constants

import account_store
from lib import BUILDER_INFO, ExchangeProxy, builder_max_fee_rate, hl_response_error

# =============================================================================
# Configuration -- all baked into the attested image.
# =============================================================================

# NOTE: trading policy (which coins, how much leverage) is intentionally NOT defined or enforced
# here. It changes frequently, so baking it into the attested image is the wrong layer -- the
# validator enforces it downstream. The harness only keeps the method-level security whitelist
# (see lib.ALLOWED_METHODS), which has nothing to do with trading policy.

# Where the encrypted agent bundle is baked into the image, and where its plaintext is unpacked
# for the agent process to run. AGENT_SRC_DIR is owned by the harness and only readable (not
# writable) by the agent -- the harness provisions it; the agent runs from it.
AGENT_BUNDLE_ENC = os.environ.get("AGENT_BUNDLE_ENC", "/app/agent-bundle.enc")
AGENT_SRC_DIR = os.environ.get("AGENT_SRC_DIR", "/agent-src")

# The trading API the agent process calls. Bound to LOOPBACK ONLY (127.0.0.1) and deliberately
# NOT EXPOSE'd in the Dockerfile, so it is reachable only from inside the VM. That loopback bind
# is the whole access guarantee -- with no shell, the participant can only reach EXPOSE'd ports,
# and the only in-VM caller is the agent process (the intended one). DO NOT bind 0.0.0.0 or
# EXPOSE this port: it places trades.
AGENT_API_HOST = "127.0.0.1"
AGENT_API_PORT = int(os.environ.get("GREEVILS_AGENT_PORT", "8081"))
READY_FILE = os.environ.get("GREEVILS_READY_FILE", "/run/greevils/ready")
# The AGENT process's log file -- the supervisor captures the agent (participant) process's
# stdout/stderr here, and GET /logs serves it. The harness's own output goes to Cloud Logging.
AGENT_LOG_FILE = os.environ.get("GREEVILS_AGENT_LOG_FILE", "/run/greevils/agent.log")

# --- Deterministic trading account (see account_store.py + the repo-root ARCHITECTURE.md) ---
# builder.py bakes ALL of these into every image per-submission, so the harness loads or creates a
# trading key persisted (double-wrapped: AGENT_KEY-derived + Cloud KMS) in the organizer's API -- giving a STABLE address across
# reboots of this image. If any is unset (e.g. local dev, or a build without KMS wired), the harness
# falls back to a fresh key each boot.
GREEVILS_API_URL = os.environ.get("GREEVILS_API_URL")            # organizer API base, e.g. https://api...
GREEVILS_SUBMISSION_ID = os.environ.get("GREEVILS_SUBMISSION_ID")  # this submission's id
GREEVILS_KMS_KEY = os.environ.get("GREEVILS_KMS_KEY")            # full KMS cryptoKey resource name
GREEVILS_WIF_AUDIENCE = os.environ.get("GREEVILS_WIF_AUDIENCE")  # WIF provider resource (STS audience)
# The harness-only Unix socket where the supervisor mints the privileged HARNESS_AUDIENCE token the
# key-store API + KMS require. Set by the supervisor in the harness env (the agent never gets it);
# being the only minter of that audience is what keeps the key recoverable by the harness alone.
GREEVILS_HARNESS_TOKEN_SOCK = os.environ.get("GREEVILS_HARNESS_TOKEN_SOCK")

# --- Arbitrum / Hyperliquid bridge (mainnet), used by the participant-triggered deposit ---
ARBITRUM_RPC_URL = "https://arb1.arbitrum.io/rpc"
ARBITRUM_CHAIN_ID = 42161
USDC_ADDRESS = Web3.to_checksum_address("0xaf88d065e77c8cc2239327c5edb3a432268e5831")
HL_BRIDGE_ADDRESS = Web3.to_checksum_address("0x2df1c51e09aecf9cacb7bc98cb1742757f163df7")
USDC_DECIMALS = 6
MIN_DEPOSIT_USDC = 5.0
# Gas units for a native-ETH value transfer (empty calldata). estimate_gas is used at send time;
# this is only the fallback if that RPC call fails. When sweeping the WHOLE ETH balance we hold
# back this multiple of the computed fee, so Arbitrum's fluctuating L1-data surcharge can't push
# the real cost past what we reserved and strand the tx for insufficient funds (dust is left behind).
ETH_TRANSFER_GAS = 21000
ETH_SWEEP_FEE_BUFFER = 2.0
# Arbitrum's base fee drifts between sampling gas_price and the tx landing; a sampled price can end
# up just under the block base fee and get rejected ("max fee per gas less than block base fee").
# We submit at this multiple of the sampled price for headroom -- overpaying is free on Arbitrum,
# which charges the actual base fee regardless of the ceiling we set.
GAS_PRICE_BUFFER = 2.0
# ETH always left behind in the agent account on a max/give-up sweep -- a safety cushion on top of
# the gas reserve so the account is never fully drained.
MIN_ETH_RESERVE_ETH = "0.00001"
# Minimal ERC-20 ABI: just balanceOf + transfer, which is all the deposit path needs.
ERC20_ABI = [
    {"name": "balanceOf", "type": "function", "stateMutability": "view",
     "inputs": [{"name": "owner", "type": "address"}],
     "outputs": [{"name": "", "type": "uint256"}]},
    {"name": "transfer", "type": "function", "stateMutability": "nonpayable",
     "inputs": [{"name": "to", "type": "address"}, {"name": "value", "type": "uint256"}],
     "outputs": [{"name": "", "type": "bool"}]},
]

# --- Auth for the participant POST endpoints (signed by the MASTER_ACCOUNT key) ---
AUTH_MESSAGE_PREFIX = "hl-tee-harness"
NONCE_TTL_SECONDS = 120.0


# =============================================================================
# Small utilities
# =============================================================================

def _ts() -> str:
    """UTC timestamp prefix for log lines."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _to_usdc(raw: int) -> float:
    """Convert a raw on-chain USDC amount (6 decimals) to a human USDC float."""
    return raw / 10 ** USDC_DECIMALS


def _to_raw(usdc: float) -> int:
    """Convert a human USDC float to a raw on-chain USDC amount (6 decimals)."""
    return int(round(usdc * 10 ** USDC_DECIMALS))


def canonical_claim_message(hotkey_ss58: str, hl_address: str) -> str:
    """The message a miner signs to prove on-chain ownership of this TEE agent account.

    Construction MUST stay byte-for-byte identical to greevils-cli's
    `greevils_cli/commit.py:canonical_message` (and the validator's check), or the validator
    will reject the claim.
    """
    return (
        "Greevils Hyperliquid ownership claim\n"
        f"hotkey: {hotkey_ss58}\n"
        f"hyperliquid: {hl_address.lower()}"
    )


# =============================================================================
# Agent bundle -- decrypt, hash, and provision the participant's code (never run here)
# =============================================================================

def _safe_extract(zf: zipfile.ZipFile, dest: str) -> None:
    """Extract `zf` into `dest`, refusing any member whose resolved path escapes `dest`
    (zip-slip). The harness writes this dir; only the agent process reads/runs it."""
    dest_real = os.path.realpath(dest)
    for member in zf.namelist():
        target = os.path.realpath(os.path.join(dest_real, member))
        if target != dest_real and not target.startswith(dest_real + os.sep):
            raise SystemExit(f"unsafe path in agent bundle: {member!r}")
    zf.extractall(dest_real)


def decrypt_and_provision_bundle() -> str:
    """Decrypt agent-bundle.enc with AGENT_KEY, compute its SHA-256 (the agent identity), and
    unpack the plaintext zip into AGENT_SRC_DIR for the agent process to run.

    Returns the hex SHA-256 of the DECRYPTED bundle bytes -- the same value the participant can
    compute locally as `sha256(bundle.zip)`, published at GET /agent. The harness hashes the
    bundle bytes (not the unpacked tree) and never executes the contents.
    """
    key = os.environ.get("AGENT_KEY")
    if not key:
        raise SystemExit("AGENT_KEY not set -- pass your bundle key via tee-env-AGENT_KEY.")
    with open(AGENT_BUNDLE_ENC, "rb") as f:
        ciphertext = f.read()
    try:
        bundle = Fernet(key.encode()).decrypt(ciphertext)
    except Exception as e:  # bad key, tampered ciphertext, etc.
        raise SystemExit(f"agent bundle decryption failed ({type(e).__name__}): "
                         "wrong AGENT_KEY or corrupt agent-bundle.enc")

    agent_hash = hashlib.sha256(bundle).hexdigest()
    try:
        with zipfile.ZipFile(io.BytesIO(bundle)) as zf:
            _safe_extract(zf, AGENT_SRC_DIR)
    except zipfile.BadZipFile as e:
        raise SystemExit(f"agent bundle is not a valid zip: {e}")

    print(f"{_ts()} provisioned agent bundle ({len(bundle)} bytes, sha256={agent_hash}) "
          f"to {AGENT_SRC_DIR}", flush=True)
    return agent_hash


def compute_harness_hash() -> str:
    """SHA-256 over the organizer-shipped harness files -- every greevils-authored file baked
    into the image EXCEPT the participant's agent bundle. Published at GET /harness so anyone
    can match a running VM against a known-good harness release. image_digest already pins these
    bytes (plus the base image + installed deps); this is the agent-independent hash on its own.

    Stable by construction: a sorted manifest of `name:sha256(content)` lines, then hashed. The
    file set mirrors the organizer's COPY into the image (see workload/Dockerfile / builder.py's
    BUILDER_FILES), minus agent-bundle.enc and the Dockerfile (not present at runtime).
    """
    files = {
        "supervisor.py": "/supervisor.py",
        "harness.py": os.path.join(_HERE, "harness.py"),
        "lib.py": os.path.join(_HERE, "lib.py"),
        "account_store.py": os.path.join(_HERE, "account_store.py"),
        "agent_runner.py": os.path.join(_HERE, "agent_runner.py"),
        "index.html": os.path.join(_HERE, "index.html"),
        "greevils-logo.ico": os.path.join(_HERE, "greevils-logo.ico"),
        "requirements.txt": "/app/requirements.txt",
    }
    manifest = []
    for name in sorted(files):
        with open(files[name], "rb") as f:
            manifest.append(f"{name}:{hashlib.sha256(f.read()).hexdigest()}")
    return hashlib.sha256(("\n".join(manifest) + "\n").encode()).hexdigest()


# =============================================================================
# Account operations -- Hyperliquid (perp) + Arbitrum (deposit)
# =============================================================================

def arbitrum_balances(address: str) -> dict:
    """Read an address's Arbitrum USDC + native ETH balance via the Arbitrum RPC."""
    addr = Web3.to_checksum_address(address)
    w3 = Web3(Web3.HTTPProvider(ARBITRUM_RPC_URL))
    usdc = w3.eth.contract(address=USDC_ADDRESS, abi=ERC20_ABI)
    usdc_raw = usdc.functions.balanceOf(addr).call()
    eth_wei = w3.eth.get_balance(addr)
    return {"usdc": _to_usdc(usdc_raw), "eth": float(Web3.from_wei(eth_wei, "ether"))}


def deposit_to_bridge(account, amount_usdc: Optional[float] = None) -> dict:
    """Transfer the TEE account's Arbitrum USDC to the Hyperliquid bridge, crediting this
    account's Hyperliquid perp balance. `amount_usdc=None` deposits the entire USDC balance."""
    w3 = Web3(Web3.HTTPProvider(ARBITRUM_RPC_URL))
    usdc = w3.eth.contract(address=USDC_ADDRESS, abi=ERC20_ABI)

    balance_raw = usdc.functions.balanceOf(account.address).call()
    amount_raw = balance_raw if amount_usdc is None else _to_raw(amount_usdc)

    if amount_raw <= 0 or amount_raw > balance_raw:
        raise ValueError(f"amount ({_to_usdc(amount_raw)} USDC) exceeds account USDC "
                         f"balance ({_to_usdc(balance_raw)} USDC)")
    if amount_raw < _to_raw(MIN_DEPOSIT_USDC):
        raise ValueError(f"deposit below Hyperliquid minimum of {MIN_DEPOSIT_USDC} USDC")

    tx = usdc.functions.transfer(HL_BRIDGE_ADDRESS, amount_raw).build_transaction({
        "from": account.address,
        "nonce": w3.eth.get_transaction_count(account.address),
        "chainId": ARBITRUM_CHAIN_ID,
    })
    signed = account.sign_transaction(tx)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    amount = _to_usdc(amount_raw)
    print(f"{_ts()} deposit: sent {amount} USDC to HL bridge, tx={tx_hash.hex()}", flush=True)
    return {"tx_hash": tx_hash.hex(), "amount_usdc": amount}


def withdraw_amount(exchange, account, master_account: str, amount_usdc: float) -> dict:
    """Withdraw a SPECIFIC amount of the withdrawable balance to master_account (Arbitrum).

    Unlike give-up, this leaves open positions and the running agent alone -- it just moves part of
    the free balance out. The destination is ALWAYS master_account (the authorized signer), never a
    caller-supplied address, so a partial withdrawal can no more redirect funds than give-up can; the
    amount is the only participant-controlled field. Hyperliquid deducts its own withdrawal fee and
    enforces its own minimum -- a rejection (HTTP 200 with an error body) surfaces via hl_response_error.
    """
    if not isinstance(amount_usdc, (int, float)) or isinstance(amount_usdc, bool) or amount_usdc <= 0:
        raise ValueError("amount must be a positive number of USDC")
    try:
        withdrawable = float(exchange.info.user_state(account.address).get("withdrawable", 0) or 0)
    except Exception as e:
        raise ValueError(f"could not read the withdrawable balance: {e}")
    amount = round(float(amount_usdc), USDC_DECIMALS)
    if amount > withdrawable:
        raise ValueError(f"amount ({amount} USDC) exceeds the withdrawable balance "
                         f"({withdrawable} USDC)")

    result = exchange.withdraw_from_bridge(amount, master_account)
    err = hl_response_error(result)
    if err:
        raise ValueError(f"Hyperliquid rejected the withdrawal: {err}")
    print(f"{_ts()} withdrew {amount} USDC to {master_account} (Arbitrum)", flush=True)
    return {"status": "withdrawn", "amount_usdc": amount, "destination": master_account}


def withdraw_eth_amount(account, master_account: str, amount_eth: Optional[float]) -> dict:
    """Send native Arbitrum ETH from the TEE account to master_account.

    This is a plain on-chain value transfer (the ETH is the agent's gas balance sitting on
    Arbitrum), NOT a Hyperliquid bridge withdrawal like the USDC path. `amount_eth=None` sweeps the
    whole balance minus a gas reserve and a small safety cushion (MIN_ETH_RESERVE_ETH is always left
    behind); a number sends exactly that much. The destination is ALWAYS master_account (the
    authorized signer), never a caller-supplied address -- exactly like give-up and the USDC
    withdraw, so the amount is the only participant-controlled field. Gas is deducted from the agent
    account, so a partial withdraw needs `amount + fee` to fit inside the balance.
    """
    dest = Web3.to_checksum_address(master_account)
    w3 = Web3(Web3.HTTPProvider(ARBITRUM_RPC_URL))
    balance_wei = w3.eth.get_balance(account.address)
    # Bump above the sampled price so a base-fee tick between here and inclusion can't reject the tx.
    gas_price = int(w3.eth.gas_price * GAS_PRICE_BUFFER)
    try:
        # The actual gas for this send, including Arbitrum's L1-data surcharge folded into gas units.
        gas_limit = w3.eth.estimate_gas({"from": account.address, "to": dest, "value": 1})
    except Exception:
        gas_limit = ETH_TRANSFER_GAS
    fee_wei = gas_price * gas_limit

    if amount_eth is None:
        # Sweep everything, holding back a buffered fee (so L1-cost drift can't overrun the reserve)
        # plus a fixed safety cushion that always stays in the account.
        reserve_wei = int(fee_wei * ETH_SWEEP_FEE_BUFFER) + Web3.to_wei(
            Decimal(MIN_ETH_RESERVE_ETH), "ether")
        value_wei = balance_wei - reserve_wei
        if value_wei <= 0:
            raise ValueError(f"ETH balance ({float(Web3.from_wei(balance_wei, 'ether'))} ETH) does "
                             f"not cover the gas fee plus the {MIN_ETH_RESERVE_ETH} ETH reserve")
    else:
        if not isinstance(amount_eth, (int, float)) or isinstance(amount_eth, bool) or amount_eth <= 0:
            raise ValueError("amount must be a positive number of ETH")
        value_wei = int(Web3.to_wei(Decimal(str(amount_eth)), "ether"))
        if value_wei + fee_wei > balance_wei:
            raise ValueError(f"amount ({amount_eth} ETH) plus gas exceeds the ETH balance "
                             f"({float(Web3.from_wei(balance_wei, 'ether'))} ETH)")

    tx = {
        "from": account.address,
        "to": dest,
        "value": value_wei,
        "nonce": w3.eth.get_transaction_count(account.address),
        "chainId": ARBITRUM_CHAIN_ID,
        "gas": gas_limit,
        "gasPrice": gas_price,
    }
    signed = account.sign_transaction(tx)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    amount = float(Web3.from_wei(value_wei, "ether"))
    print(f"{_ts()} withdrew {amount} ETH to {dest} (Arbitrum), tx={tx_hash.hex()}", flush=True)
    return {"status": "withdrawn", "amount_eth": amount, "destination": dest,
            "tx_hash": tx_hash.hex()}


# Wind-down may be triggered from the API thread (POST /giveup) or the main thread (shutdown).
# This lock + flag make it run its work at most once.
_wind_down_lock = threading.Lock()
_wound_down = False


def emergency_exit(exchange, account, master_account: str) -> dict:
    """Close every open position, then withdraw the entire balance to `master_account`.

    Runs on give-up or shutdown. Idempotent and best-effort: every step is wrapped so one
    failure still lets the withdrawal attempt run.
    """
    global _wound_down
    with _wind_down_lock:
        if _wound_down:
            return {"status": "already_wound_down"}
        _wound_down = True

    info = exchange.info
    print(f"{_ts()} wind-down: closing positions, withdrawing to {master_account}", flush=True)

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGINT, signal.SIG_DFL)

    closed = []
    try:
        positions = info.user_state(account.address).get("assetPositions", [])
    except Exception as e:
        positions = []
        print(f"{_ts()} could not fetch positions to close: {e}", flush=True)
    for ap in positions:
        pos = ap.get("position", {})
        coin = pos.get("coin")
        szi = float(pos.get("szi", 0) or 0)
        if not coin or szi == 0:
            continue
        try:
            exchange.market_close(coin)
            closed.append(coin)
            print(f"{_ts()} closed position {coin} (szi={szi})", flush=True)
        except Exception as e:
            print(f"{_ts()} failed to close {coin}: {e}", flush=True)

    withdrawn = 0.0
    try:
        withdrawn = float(info.user_state(account.address)["withdrawable"])
        if withdrawn > 0:
            exchange.withdraw_from_bridge(withdrawn, master_account)
            print(f"{_ts()} withdrew {withdrawn} USDC to {master_account} (Arbitrum)", flush=True)
        else:
            print(f"{_ts()} nothing to withdraw (withdrawable=0)", flush=True)
    except Exception as e:
        print(f"{_ts()} withdrawal failed: {e}", flush=True)

    # Sweep the agent's native Arbitrum ETH (its leftover gas balance) to master_account too.
    # Independent of the USDC sweep above -- the ETH is already on Arbitrum, so it settles now
    # rather than after the bridge delay. Best-effort: a failure here doesn't undo the USDC sweep.
    eth_withdrawn = 0.0
    try:
        result = withdraw_eth_amount(account, master_account, None)
        eth_withdrawn = result["amount_eth"]
    except Exception as e:
        print(f"{_ts()} ETH sweep failed: {e}", flush=True)

    return {"status": "wound_down", "closed": closed, "withdrawn_usdc": withdrawn,
            "withdrawn_eth": eth_withdrawn}


# =============================================================================
# Agent trading API -- a LOOPBACK-ONLY HTTP server the agent process calls
# =============================================================================

class _TradingServer(ThreadingHTTPServer):
    """The harness's trading endpoint for the agent process. Bound to 127.0.0.1 and never
    EXPOSE'd, so only in-VM processes can reach it -- and the only in-VM caller is the agent.
    No auth token: loopback isolation is the gate (the participant has no shell to reach it from,
    and reading any token wouldn't help them -- they already hold agent-level access)."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, *, proxy, account, exchange, trade_lock, given_up):
        super().__init__(addr, handler)
        self.proxy = proxy
        self.account = account
        self.exchange = exchange
        self.trade_lock = trade_lock
        self.given_up = given_up


class _AgentTradingHandler(BaseHTTPRequestHandler):
    """POST /call {method, params} -> whitelisted exchange call; GET /state|/address."""

    def _json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        srv = self.server
        if self.path == "/address":
            return self._json(200, {"address": srv.account.address})
        if self.path == "/state":
            try:
                state = srv.exchange.info.user_state(srv.account.address)
                return self._json(200, {
                    "account_value": float(state["marginSummary"]["accountValue"]),
                    "withdrawable": float(state.get("withdrawable", 0) or 0),
                    "positions": state.get("assetPositions", []),
                })
            except Exception as e:
                return self._json(502, {"error": str(e)})
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/call":
            return self._json(404, {"error": "not found"})
        srv = self.server
        if srv.given_up.is_set():
            return self._json(409, {"ok": False, "result": None,
                                    "error": "agent has given up; trading is closed"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, TypeError):
            return self._json(400, {"ok": False, "result": None, "error": "invalid JSON body"})
        method = body.get("method")
        params = body.get("params") or {}
        if not isinstance(method, str) or not isinstance(params, dict):
            return self._json(400, {"ok": False, "result": None,
                                    "error": "body must be {method, params}"})
        # ExchangeProxy enforces the method whitelist (a security boundary); the agent never holds
        # the key. Trading policy (coins/leverage) is the validator's job, not enforced here.
        with srv.trade_lock:
            ok, result, error = srv.proxy.call(method, params)
        return self._json(200, {"ok": ok, "result": result, "error": error})

    def log_message(self, *a):
        pass


def serve_trading_api(proxy, account, exchange, trade_lock, given_up, host: str, port: int) -> None:
    """Start the agent trading API on a background daemon thread, bound to `host:port`.

    `host` MUST be a loopback address (127.0.0.1) and `port` MUST NOT be EXPOSE'd in the
    Dockerfile -- that loopback binding is the entire access control for this trade-placing API.
    """
    srv = _TradingServer((host, port), _AgentTradingHandler, proxy=proxy, account=account,
                         exchange=exchange, trade_lock=trade_lock, given_up=given_up)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"{_ts()} serving agent trading API on http://{host}:{port} "
          f"(POST /call, GET /state, GET /address)", flush=True)


# =============================================================================
# Participant HTTP API (+ web UI) -- public :8080
# =============================================================================

class NonceStore:
    """One-time, expiring nonces for signature auth. Issued by GET /challenge, consumed on use."""

    def __init__(self, ttl_seconds: float = NONCE_TTL_SECONDS):
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._nonces: dict[str, float] = {}

    def issue(self) -> str:
        nonce = secrets.token_hex(16)
        with self._lock:
            self._prune()
            self._nonces[nonce] = time.monotonic() + self._ttl
        return nonce

    def consume(self, nonce: str) -> bool:
        with self._lock:
            expiry = self._nonces.pop(nonce, None)
        return expiry is not None and expiry >= time.monotonic()

    def _prune(self) -> None:
        now = time.monotonic()
        for n in [n for n, e in self._nonces.items() if e < now]:
            del self._nonces[n]


_HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_HERE, "index.html"), encoding="utf-8") as _f:
    INDEX_HTML = _f.read()
with open(os.path.join(_HERE, "greevils-logo.ico"), "rb") as _f:
    FAVICON_BYTES = _f.read()


def build_app(account, exchange, master_account: str, agent_hash: str, harness_hash: str,
              trade_lock: threading.Lock, given_up: threading.Event) -> FastAPI:
    """Build the participant HTTP API (public :8080).

    Endpoints:
      GET  /           -- participant web UI
      GET  /agent      -- the running agent's SHA-256 identity (public, harness-independent)
      GET  /harness    -- the harness files' SHA-256 (public, agent-independent)
      GET  /address    -- the TEE account + master account; public
      GET  /balances   -- agent Arbitrum + Hyperliquid balances; public
      GET  /challenge  -- issue a one-time auth nonce; public
      POST /deposit    -- move the account's Arbitrum USDC into Hyperliquid; authenticated
      POST /withdraw     -- withdraw a specific USDC amount to MASTER_ACCOUNT (agent keeps running); authenticated
      POST /withdraw-eth -- withdraw native ETH (specific amount, or all) to MASTER_ACCOUNT; authenticated
      POST /giveup       -- close positions, withdraw USDC + ETH to MASTER_ACCOUNT, stop; authenticated
      POST /sign-claim -- sign an on-chain ownership claim for a hotkey; authenticated
    """
    app = FastAPI()
    nonces = NonceStore()
    auth_address = master_account

    def authorize(action: str, nonce: Optional[str], signature: Optional[str]) -> None:
        if not nonce or not signature:
            raise HTTPException(status_code=401, detail="missing X-Auth-Nonce/X-Auth-Signature")
        if not nonces.consume(nonce):
            raise HTTPException(status_code=401, detail="unknown or expired nonce")
        message = f"{AUTH_MESSAGE_PREFIX}:{action}:{nonce}"
        try:
            signer = eth_account.Account.recover_message(
                encode_defunct(text=message), signature=signature)
        except Exception:
            raise HTTPException(status_code=401, detail="malformed signature")
        if signer.lower() != auth_address.lower():
            raise HTTPException(status_code=401, detail="signer is not the authorized address")

    @app.get("/", response_class=HTMLResponse)
    def index():
        return INDEX_HTML

    @app.get("/greevils-logo.ico")
    def favicon():
        return Response(content=FAVICON_BYTES, media_type="image/x-icon")

    @app.get("/agent")
    def agent():
        # Public: the SHA-256 of the decrypted agent bundle running in this VM. Lets anyone see
        # WHICH agent code runs, independent of the harness bytes (digest D pins both; this hash
        # pins just the agent). The participant matches it against sha256(their bundle.zip).
        return {"sha256": agent_hash, "algo": "sha256"}

    @app.get("/harness")
    def harness():
        # Public: the SHA-256 of the organizer-shipped harness files (everything in the image
        # except the agent bundle). Lets anyone see WHICH harness runs, independent of the agent
        # code (digest D pins both; this hash pins just the harness). See compute_harness_hash.
        return {"sha256": harness_hash, "algo": "sha256"}

    @app.get("/address")
    def get_address():
        return {"address": account.address, "master_account": master_account}

    @app.get("/balances")
    def balances(wallet: Optional[str] = None):
        out: dict = {"address": account.address}
        try:
            out["agent_arbitrum"] = arbitrum_balances(account.address)
        except Exception as e:
            out["agent_arbitrum"] = {"error": str(e)}
        try:
            state = exchange.info.user_state(account.address)
            out["hyperliquid"] = {
                "account_value": float(state["marginSummary"]["accountValue"]),
                "withdrawable": float(state.get("withdrawable", 0) or 0),
            }
        except Exception as e:
            out["hyperliquid"] = {"error": str(e)}
        if wallet:
            try:
                out["wallet_arbitrum"] = arbitrum_balances(wallet)
            except Exception as e:
                out["wallet_arbitrum"] = {"error": str(e)}
        return out

    @app.get("/challenge")
    def challenge():
        return {"nonce": nonces.issue(),
                "message_format": f"{AUTH_MESSAGE_PREFIX}:<action>:<nonce>"}

    @app.get("/logs", response_class=PlainTextResponse)
    def logs(n: int = 200,
             x_auth_nonce: Optional[str] = Header(default=None),
             x_auth_signature: Optional[str] = Header(default=None)):
        # The AGENT process's logs -- the participant's own code (entry.py) plus the agent
        # bootstrap, captured by the supervisor into the shared log file. The harness's own
        # output is NOT included here; it goes only to Cloud Logging.
        authorize("logs", x_auth_nonce, x_auth_signature)
        try:
            with open(AGENT_LOG_FILE, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except FileNotFoundError:
            lines = []  # agent hasn't produced any output yet
        return "\n".join(lines[-n:] if n > 0 else lines)

    @app.post("/deposit")
    def deposit(body: Optional[dict] = Body(default=None),
                x_auth_nonce: Optional[str] = Header(default=None),
                x_auth_signature: Optional[str] = Header(default=None)):
        authorize("deposit", x_auth_nonce, x_auth_signature)
        amount = (body or {}).get("amount")
        with trade_lock:
            try:
                return deposit_to_bridge(account, amount)
            except Exception as e:
                raise HTTPException(status_code=400, detail=str(e))

    @app.post("/withdraw")
    def withdraw(body: Optional[dict] = Body(default=None),
                 x_auth_nonce: Optional[str] = Header(default=None),
                 x_auth_signature: Optional[str] = Header(default=None)):
        # Partial withdrawal: move a specific amount of the withdrawable balance to MASTER_ACCOUNT
        # WITHOUT giving up -- positions stay open and the agent keeps running. Same fixed destination
        # as give-up (master_account); the amount is the only participant-controlled field.
        authorize("withdraw", x_auth_nonce, x_auth_signature)
        if given_up.is_set():
            raise HTTPException(status_code=409,
                                detail="agent has given up; wind-down already sweeps the balance")
        amount = (body or {}).get("amount")
        with trade_lock:
            try:
                return withdraw_amount(exchange, account, master_account, amount)
            except Exception as e:
                raise HTTPException(status_code=400, detail=str(e))

    @app.post("/withdraw-eth")
    def withdraw_eth(body: Optional[dict] = Body(default=None),
                     x_auth_nonce: Optional[str] = Header(default=None),
                     x_auth_signature: Optional[str] = Header(default=None)):
        # Partial native-ETH withdrawal: move the agent's Arbitrum ETH to MASTER_ACCOUNT WITHOUT
        # giving up -- positions stay open and the agent keeps running. A null/blank amount sweeps
        # the whole ETH balance minus gas. Same fixed destination as give-up (master_account); the
        # amount is the only participant-controlled field. Held under trade_lock so this Arbitrum
        # send doesn't collide with a deposit on the account nonce.
        authorize("withdraw-eth", x_auth_nonce, x_auth_signature)
        if given_up.is_set():
            raise HTTPException(status_code=409,
                                detail="agent has given up; wind-down already sweeps the balance")
        amount = (body or {}).get("amount")
        with trade_lock:
            try:
                return withdraw_eth_amount(account, master_account, amount)
            except Exception as e:
                raise HTTPException(status_code=400, detail=str(e))

    @app.post("/giveup")
    def giveup(x_auth_nonce: Optional[str] = Header(default=None),
               x_auth_signature: Optional[str] = Header(default=None)):
        # Signal wind-down. Setting `given_up` also makes the trading socket reject further agent
        # calls (so the agent can't re-open positions we're about to close). The actual close +
        # withdraw runs on the MAIN thread (see main()), not this uvicorn daemon thread.
        authorize("giveup", x_auth_nonce, x_auth_signature)
        already = given_up.is_set()
        given_up.set()
        return {"status": "already_given_up" if already else "given_up", "accepted": True}

    @app.post("/sign-claim")
    def sign_claim(body: Optional[dict] = Body(default=None),
                   x_auth_nonce: Optional[str] = Header(default=None),
                   x_auth_signature: Optional[str] = Header(default=None)):
        authorize("sign-claim", x_auth_nonce, x_auth_signature)
        hotkey_ss58 = ((body or {}).get("hotkey_ss58") or "").strip()
        if not hotkey_ss58:
            raise HTTPException(status_code=400, detail="missing hotkey_ss58")
        message = canonical_claim_message(hotkey_ss58, account.address)
        signed = account.sign_message(encode_defunct(text=message))
        return {
            "hl_address": account.address,
            "message": message,
            "signature": "0x" + bytes(signed.signature).hex(),
        }

    return app


def serve_api(account, exchange, master_account: str, agent_hash: str, harness_hash: str,
              trade_lock: threading.Lock, given_up: threading.Event, port: int) -> None:
    """Start the participant HTTP API on a background daemon thread (port EXPOSE'd in Dockerfile)."""
    app = build_app(account, exchange, master_account, agent_hash, harness_hash, trade_lock,
                    given_up)
    config = uvicorn.Config(app, host="0.0.0.0", port=port, log_level="info")
    server = uvicorn.Server(config)
    threading.Thread(target=server.run, daemon=True).start()
    print(f"{_ts()} serving participant API on :{port} "
          f"(GET /, /agent, /harness, /address, /balances, /challenge, /logs, "
          f"POST /deposit, /withdraw, /withdraw-eth, /giveup, /sign-claim)", flush=True)


# =============================================================================
# Entry point
# =============================================================================

def _install_shutdown_signals() -> None:
    """Translate SIGTERM/SIGINT into SystemExit so main()'s `finally` runs the wind-down."""
    def handler(signum, _frame):
        raise SystemExit(f"received signal {signum}")
    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)


def _signal_ready() -> None:
    """Mark the harness ready so the agent process can start (source provisioned + socket up)."""
    os.makedirs(os.path.dirname(READY_FILE), exist_ok=True)
    with open(READY_FILE, "w") as f:
        f.write(_ts())


# How long to wait between builder-fee approval attempts while the account is still unfunded.
BUILDER_APPROVAL_RETRY_SECONDS = 15.0


def _approve_builder_fee(exchange, trade_lock: threading.Lock, given_up: threading.Event) -> None:
    """Approve the organizer's builder fee, retrying until it lands (then stop).

    Hyperliquid rejects the approval until the account exists on the L1 (has been funded), so a
    single boot-time attempt fails on a fresh, empty account and every later order would then be
    rejected for an unapproved builder. Retrying closes that gap: once the account is funded the
    next attempt succeeds and orders go through. Serialized with order placement under trade_lock
    so the approval action and the agent's orders don't collide on the wallet nonce.
    """
    rate = builder_max_fee_rate()
    while not given_up.is_set():
        try:
            with trade_lock:
                result = exchange.approve_builder_fee(BUILDER_INFO["b"], rate)
            err = hl_response_error(result)
            if err is None:
                print(f"{_ts()} approved builder fee {rate} for {BUILDER_INFO['b']}", flush=True)
                return
            print(f"{_ts()} builder-fee approval not yet accepted ({err}); "
                  f"retrying in {BUILDER_APPROVAL_RETRY_SECONDS:.0f}s", flush=True)
        except Exception as e:  # noqa: BLE001 -- network/SDK hiccup; keep trying
            print(f"{_ts()} builder-fee approval failed ({type(e).__name__}: {e}); "
                  f"retrying in {BUILDER_APPROVAL_RETRY_SECONDS:.0f}s", flush=True)
        given_up.wait(BUILDER_APPROVAL_RETRY_SECONDS)


def provision_account():
    """Obtain the trading account, persisted+deterministic when the image is configured for it.

    Either way the private key lives ONLY in this process's memory. With the deterministic config
    set (GREEVILS_* above), the key is double-wrapped (AGENT_KEY-derived + KMS) and stored in the organizer's
    API, recoverable solely inside this attested TEE -- only the harness can mint the privileged
    attestation token both the key-store API and KMS require (see account_store.py / supervisor.py).
    So the address is stable across reboots. Without it, a fresh ephemeral key each boot.

    Called before _signal_ready() so the agent (which only starts after the ready file) can never
    race the write-once store of the wrapped key.
    """
    agent_key = os.environ.get("AGENT_KEY")
    configured = all((GREEVILS_API_URL, GREEVILS_SUBMISSION_ID, GREEVILS_KMS_KEY,
                      GREEVILS_WIF_AUDIENCE, GREEVILS_HARNESS_TOKEN_SOCK, agent_key))
    if not configured:
        account = eth_account.Account.create()
        print(f"{_ts()} created EPHEMERAL eth account {account.address} "
              f"(deterministic-account config not set; address changes each boot)", flush=True)
        return account
    account = account_store.load_or_create_persisted_account(
        agent_key=agent_key, api_base=GREEVILS_API_URL.rstrip("/"),
        submission_id=GREEVILS_SUBMISSION_ID, kms_key=GREEVILS_KMS_KEY,
        wif_audience=GREEVILS_WIF_AUDIENCE, harness_token_sock=GREEVILS_HARNESS_TOKEN_SOCK)
    print(f"{_ts()} loaded DETERMINISTIC eth account {account.address} "
          f"(persisted for submission {GREEVILS_SUBMISSION_ID})", flush=True)
    return account


def main() -> None:
    master_account = os.environ.get("MASTER_ACCOUNT")
    if not master_account:
        raise SystemExit("MASTER_ACCOUNT not set -- pass it via tee-env-MASTER_ACCOUNT.")

    # Decrypt + hash + unpack the participant's agent bundle for the agent process to run. The
    # harness never imports or executes the agent -- it only provisions and measures it.
    agent_hash = decrypt_and_provision_bundle()

    # Measure the harness itself (all organizer files except the agent bundle) -- published at
    # GET /harness alongside the agent hash, so a verifier can pin both halves independently.
    harness_hash = compute_harness_hash()
    print(f"{_ts()} harness hash sha256={harness_hash}", flush=True)

    # Trading account; the private key lives ONLY in this process's memory. Deterministic across
    # reboots when the image is configured for it, else a fresh ephemeral key (see provision_account).
    account = provision_account()

    exchange = Exchange(account, constants.MAINNET_API_URL, account_address=account.address)
    # ExchangeProxy is used INTERNALLY by the trading socket -- never handed to the agent. It
    # whitelists Exchange methods (security only); trading policy is enforced by the validator.
    exchange_proxy = ExchangeProxy(hl_exchange=exchange)

    trade_lock = threading.Lock()
    given_up = threading.Event()

    # Approve the organizer's builder fee so builder-tagged orders are accepted. Hyperliquid rejects
    # both the approval AND the orders until the account exists on the L1 (i.e. has been funded), so
    # we retry in the background until it lands rather than once at boot when the account is empty.
    threading.Thread(target=_approve_builder_fee, args=(exchange, trade_lock, given_up),
                     name="builder-fee-approval", daemon=True).start()

    serve_api(account, exchange, master_account, agent_hash, harness_hash, trade_lock, given_up,
              port=int(os.environ.get("ADDRESS_PORT", "8080")))
    serve_trading_api(exchange_proxy, account, exchange, trade_lock, given_up,
                      AGENT_API_HOST, AGENT_API_PORT)
    _signal_ready()
    _install_shutdown_signals()

    # Block until give-up (or a shutdown signal raises SystemExit). The agent process drives all
    # trading via the socket; this process just guards the key and serves the APIs. On exit the
    # `finally` closes positions and sweeps the balance to MASTER_ACCOUNT.
    try:
        while not given_up.wait(1.0):
            pass
    finally:
        emergency_exit(exchange, account, master_account)


if __name__ == "__main__":
    main()
