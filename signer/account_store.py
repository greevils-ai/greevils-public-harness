"""Deterministic trading account: persist the in-TEE key so the address is stable across reboots.

See the repo-root ARCHITECTURE.md ("Deterministic trading account") for the full design. In one
paragraph: the harness generates its trading key once (inside the TEE) and DOUBLE-WRAPS it -- first
with a key derived from the participant's AGENT_KEY (Fernet), then with a per-submission Cloud KMS
key -- and stores the ciphertext in the organizer's API DB keyed by submission. On every later boot
of the same image it fetches that ciphertext and unwraps both layers, reproducing the exact same
key -> the same address.

What stops the participant or their agent from getting the key: BOTH the key-store API and the KMS
decrypt are gated on an attestation token with the privileged HARNESS_AUDIENCE, minted ONLY over the
supervisor's harness-UID-restricted Unix socket -- so the blob is unfetchable and undecryptable by
anyone but the harness. The inner AGENT_KEY layer adds defense against a malicious ORGANIZER (who
could dump the DB + backdoor KMS but still lacks the participant's key); it does not weaken anything,
since the blob is already ungettable. (See supervisor.py for the minting side.)
"""
import base64
import secrets
import socket
from typing import Optional

import eth_account
import requests
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_HTTP_TIMEOUT = 30.0
_SOCK_TIMEOUT = 30.0

# Domain-separation label for deriving the inner-layer key from AGENT_KEY. Bumping it changes every
# persisted address, so don't.
_P_HKDF_INFO = b"greevils-account-encryption-v1"


def derive_account_key(agent_key: str) -> bytes:
    """Derive the inner-layer Fernet key from the participant's AGENT_KEY via HKDF-SHA256.

    Returns a urlsafe-base64 32-byte key for `Fernet(...)`. Deriving (rather than reusing AGENT_KEY
    directly) keeps the bundle-decryption key and the account-encryption key cryptographically
    separated while the participant still manages a single secret. Lives only in harness memory;
    never written, logged, or given to the agent."""
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_P_HKDF_INFO)
    return base64.urlsafe_b64encode(hkdf.derive(agent_key.encode()))


# =============================================================================
# Attestation token -- minted ONLY over the harness-only Unix socket (HARNESS_AUDIENCE)
# =============================================================================

def _fetch_harness_token(sock_path: str, nonce: str) -> str:
    """Mint a HARNESS_AUDIENCE attestation token over the supervisor's harness-only socket.

    Line protocol: write `<nonce>\\n`, read back `<token>\\n` (or `ERR <msg>\\n`). Only the harness
    UID can open this socket; that restriction is the entire gate on the privileged audience."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(_SOCK_TIMEOUT)
    try:
        s.connect(sock_path)
        s.sendall((nonce + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    line = buf.decode(errors="replace").strip()
    if not line:
        raise RuntimeError("empty response from harness token socket")
    if line.startswith("ERR "):
        raise RuntimeError(f"harness token mint failed: {line[4:]}")
    return line


class _CSTokenSupplier:
    """google-auth subject-token supplier: hands STS a fresh HARNESS_AUDIENCE token on each refresh.

    The token's audience (set by the supervisor when minting) must be in the WIF provider's
    allowed-audiences list. A fresh random nonce is used per fetch (WIF doesn't check it)."""

    def __init__(self, sock_path: str):
        self._sock_path = sock_path

    def get_subject_token(self, context, request):  # signature required by google-auth
        return _fetch_harness_token(self._sock_path, secrets.token_hex(16))


def _kms_client(wif_audience: str, sock_path: str):
    """Build a Cloud KMS client authenticated by WIF over the harness attestation token.

    Imports google.* lazily so this module imports even where those libs aren't installed (they are
    in the TEE image; see workload/requirements.txt)."""
    from google.auth import identity_pool
    from google.cloud import kms

    creds = identity_pool.Credentials(
        audience=wif_audience,
        subject_token_type="urn:ietf:params:oauth:token-type:jwt",
        token_url="https://sts.googleapis.com/v1/token",
        subject_token_supplier=_CSTokenSupplier(sock_path),
    )
    return kms.KeyManagementServiceClient(credentials=creds)


def _kms_encrypt(client, key_name: str, plaintext: bytes, aad: bytes) -> bytes:
    resp = client.encrypt(request={"name": key_name, "plaintext": plaintext,
                                   "additional_authenticated_data": aad})
    return resp.ciphertext


def _kms_decrypt(client, key_name: str, ciphertext: bytes, aad: bytes) -> bytes:
    resp = client.decrypt(request={"name": key_name, "ciphertext": ciphertext,
                                   "additional_authenticated_data": aad})
    return resp.plaintext


# =============================================================================
# API: store / fetch the wrapped key (harness-audience-gated endpoints)
# =============================================================================

def _attested_headers(api_base: str, submission_id: str, sock_path: str) -> dict:
    """Get a one-time nonce from the API and a HARNESS_AUDIENCE token bound to it -- the gate's auth."""
    r = requests.get(f"{api_base}/submissions/{submission_id}/agent-key/challenge", timeout=_HTTP_TIMEOUT)
    if r.status_code != 200:
        raise RuntimeError(f"agent-key challenge failed ({r.status_code}): {r.text[:200]}")
    nonce = r.json()["nonce"]
    token = _fetch_harness_token(sock_path, nonce)
    return {"X-Attestation-Token": token, "X-Attestation-Nonce": nonce}


def _api_get_wrapped_key(api_base: str, submission_id: str, sock_path: str) -> Optional[bytes]:
    """Fetch the stored wrapped key, or None if none is stored yet (first boot)."""
    headers = _attested_headers(api_base, submission_id, sock_path)
    r = requests.get(f"{api_base}/submissions/{submission_id}/agent-key",
                     headers=headers, timeout=_HTTP_TIMEOUT)
    if r.status_code != 200:
        raise RuntimeError(f"agent-key fetch failed ({r.status_code}): {r.text[:200]}")
    blob_b64 = r.json().get("wrapped_agent_key")
    return base64.b64decode(blob_b64) if blob_b64 else None


def _api_store_wrapped_key(api_base: str, submission_id: str, blob: bytes, sock_path: str) -> bool:
    """Store the wrapped key (write-once). Returns True if stored, False if one already existed (409)."""
    headers = _attested_headers(api_base, submission_id, sock_path)
    r = requests.post(f"{api_base}/submissions/{submission_id}/agent-key",
                      headers=headers, timeout=_HTTP_TIMEOUT,
                      json={"wrapped_agent_key": base64.b64encode(blob).decode()})
    if r.status_code == 409:
        return False  # already stored -- a concurrent writer won; caller should re-fetch
    if r.status_code != 200:
        raise RuntimeError(f"agent-key store failed ({r.status_code}): {r.text[:200]}")
    return True


# =============================================================================
# Orchestration -- the one call the harness makes
# =============================================================================

class PersistedAccountError(SystemExit):
    """Fatal: the deterministic account could not be loaded or created. Carries a clear message."""


def load_or_create_persisted_account(*, agent_key: str, api_base: str, submission_id: str,
                                     kms_key: str, wif_audience: str, harness_token_sock: str):
    """Return the deterministic trading account for this submission's image.

    The key is DOUBLE-WRAPPED: inner = Fernet(P).encrypt(priv) with P derived from AGENT_KEY, outer
    = KMS.encrypt(kek, inner, aad). First boot: generate a key in-TEE, wrap both layers, store the
    ciphertext write-once. Later boots: fetch -> KMS.decrypt -> Fernet.decrypt. Same image yields the
    same address. AAD is the submission id (the harness can't know its own image digest D, and the
    KEK is already per-submission, so the id binds the ciphertext to its row).

    MUST be called before the harness signals readiness (so the agent, which only starts after the
    ready file, can never race the write-once store with a poison blob).
    """
    try:
        fernet = Fernet(derive_account_key(agent_key))
    except Exception as e:  # malformed AGENT_KEY etc.
        raise PersistedAccountError(f"could not derive the account key from AGENT_KEY: {e}")

    aad = submission_id.encode()
    client = _kms_client(wif_audience, harness_token_sock)

    def _unwrap(blob: bytes):
        try:
            inner = _kms_decrypt(client, kms_key, blob, aad)
        except Exception as e:  # noqa: BLE001 -- KMS denial / wrong key / AAD mismatch
            raise PersistedAccountError(
                f"could not KMS-decrypt the stored trading key ({type(e).__name__}: {e}); "
                "the KMS key or its attestation grant may be misconfigured for this digest")
        try:
            priv = fernet.decrypt(inner)
        except InvalidToken:
            raise PersistedAccountError(
                "stored trading key does not match this AGENT_KEY -- it was wrapped under a "
                "different AGENT_KEY. Redeploy this image with the original AGENT_KEY.")
        return eth_account.Account.from_key(priv)

    existing = _api_get_wrapped_key(api_base, submission_id, harness_token_sock)
    if existing is not None:
        return _unwrap(existing)

    # First boot: mint a fresh key inside the TEE and persist it (Fernet inner, then KMS outer).
    account = eth_account.Account.create()
    blob = _kms_encrypt(client, kms_key, fernet.encrypt(account.key), aad)
    if _api_store_wrapped_key(api_base, submission_id, blob, harness_token_sock):
        return account
    # Lost a write-once race (another boot of this image stored first) -- adopt the stored key.
    raced = _api_get_wrapped_key(api_base, submission_id, harness_token_sock)
    if raced is None:
        raise PersistedAccountError("agent-key store reported a conflict but none is readable")
    return _unwrap(raced)
