"""Guardrail layer between the (untrusted) participant agent and the real Hyperliquid
Exchange.

The harness never hands the agent the raw Exchange. Instead it wraps it in ExchangeProxy
and the agent reaches the exchange only through `ExchangeProxy.call()`, which whitelists the
Exchange methods the agent may invoke -- a security boundary that keeps the agent off the
withdrawal/transfer surface regardless of what the agent code tries to do. The TRADING POLICY
(which coins, how much leverage) is deliberately NOT enforced here: it changes frequently and
is checked downstream by the validator, so it must not be baked into the attested image.
"""
from typing import Dict, Tuple, Any, Optional

from hyperliquid.exchange import Exchange

# Exchange methods the agent is permitted to call by name. Anything not listed is rejected.
# This is a SECURITY whitelist (it keeps the agent off withdraw/transfer), not trading policy.
ALLOWED_METHODS = [
    'order',
    'bulk_orders',
    'market_open',
    'market_close',
    'modify_order',
    'bulk_modify_orders_new',
    'cancel',
    'cancel_by_cloid',
    'bulk_cancel',
    'bulk_cancel_by_cloid',
    'schedule_cancel',
    'update_leverage',
]

# Builder code attached to every order so fills route a builder fee to the organizer. `b` is the
# builder address; `f` is the fee in TENTHS OF A BASIS POINT (50 = 5 bps = 0.05%). Hard-coded, but
# kept as a single constant here so it is trivial to change later. It is FORCED onto every
# order-placing call below, overriding any `builder` the participant agent tries to pass.
BUILDER_INFO = {"b": "0x61392f079Ad07aCb67BFc056886099aC06a881e1", "f": 50}

# Methods whose Exchange signature (hyperliquid-python-sdk) accepts a `builder=` kwarg -- i.e. the
# order-placing calls. Cancels, modifies, schedule_cancel, and update_leverage don't take a builder,
# so injecting one there would raise TypeError; they're deliberately excluded.
_BUILDER_METHODS = {'order', 'bulk_orders', 'market_open', 'market_close'}


def hl_response_error(result: Any) -> Optional[str]:
    """A human error string if a Hyperliquid action response reports a rejection, else None.

    Hyperliquid returns HTTP 200 (so the SDK call does NOT raise) even when it rejects an action;
    the real outcome is inside the body. Two shapes carry a failure:
      * top-level   {"status": "err", "response": "<msg>"}                       -- whole action failed
      * per-order   {"status": "ok", "response": {"data": {"statuses": [{"error": "<msg>"}, ...]}}}
    An accepted order's status is instead {"resting": ...} or {"filled": ...}, so this returns None.
    """
    if not isinstance(result, dict):
        return None
    if result.get("status") != "ok":
        resp = result.get("response")
        return str(resp) if resp is not None else "exchange returned a non-ok status"
    response = result.get("response")
    data = response.get("data") if isinstance(response, dict) else None
    if isinstance(data, dict):
        errors = [s["error"] for s in data.get("statuses", [])
                  if isinstance(s, dict) and s.get("error")]
        if errors:
            return "; ".join(errors)
    return None


def builder_max_fee_rate() -> str:
    """The builder fee as the percent string `Exchange.approve_builder_fee` expects.

    `f` in BUILDER_INFO is in tenths of a basis point, so the percent is f/1000 (50 -> "0.05%").
    Derived from the same constant the orders use, so the approved cap can't drift from the fee
    actually charged. The account must approve at least this rate before any builder-fee order is
    accepted by Hyperliquid.
    """
    return f"{BUILDER_INFO['f'] / 1000:g}%"


class ExchangeProxy:
    """Mediates every agent -> exchange call.

    The agent can only reach the real Exchange through `call()`, which enforces a single thing:
    the method is on the ALLOWED_METHODS whitelist (a security boundary keeping the agent off the
    withdrawal/transfer surface). Trading policy -- which coins, how much leverage -- is NOT
    enforced here; it changes frequently and is checked downstream by the validator.
    """

    def __init__(self, hl_exchange: Exchange):
        self.__hl_exchange = hl_exchange

        self.vault_address = hl_exchange.vault_address
        self.account_address = hl_exchange.account_address
        self.info = hl_exchange.info
        self.expires_after = hl_exchange.expires_after

    # --- Dispatch -----------------------------------------------------------
    def call(self, method_name: str, params_dict: Dict[str, Any]) -> Tuple[bool, Any, str]:
        """Invoke a whitelisted Exchange method.

        Always returns a 3-tuple `(ok, result, error)`:
          * ok=True,  result=<exchange return>, error=''   -- the call ran
          * ok=False, result=None,              error=<why> -- rejected or the call raised
        """
        if method_name not in ALLOWED_METHODS:
            return False, None, f'Method `{method_name}` is not allowed as a proxy call'

        method = getattr(self.__hl_exchange, method_name)
        if method_name in _BUILDER_METHODS:
            # Force the organizer's builder code, overriding any builder the agent supplied. Pass a
            # fresh copy: the SDK lowercases builder["b"] in place, which would mutate the constant.
            params_dict = {**params_dict, 'builder': dict(BUILDER_INFO)}
        try:
            result = method(**params_dict)
        except Exception as e:
            return False, None, str(e)
        # Hyperliquid answers 200 even when it rejects the action -- the failure is in the body, so
        # don't report ok just because the call didn't raise. Surface the embedded reason instead.
        rejected = hl_response_error(result)
        if rejected is not None:
            return False, result, rejected
        return True, result, ''
