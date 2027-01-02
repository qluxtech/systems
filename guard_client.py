import json
import os
import urllib.request
from typing import Any, Callable

API_BASE = os.getenv("QLUX_API_URL", "http://127.0.0.1:10000").rstrip("/")
DEFAULT_API_KEY = os.getenv("QLUX_API_KEY", "").strip()


def run_guarded(
    agent_id: str,
    action: str,
    amount: float,
    idempotency_key: str,
    fn: Callable[[], Any],
    *,
    api_key: str | None = None,
    billing_rail: str = "none",
    payment_ref: str | None = None,
    stripe_signature: str | None = None,
    max_amount: float | None = None,
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    key = (api_key if api_key is not None else DEFAULT_API_KEY).strip()
    if key:
        headers["X-API-Key"] = key
    if stripe_signature:
        headers["X-Stripe-Signature"] = stripe_signature

    payload: dict[str, Any] = {
        "agent_id": agent_id,
        "action": action,
        "amount": amount,
        "idempotency_key": idempotency_key,
        "billing_rail": billing_rail,
    }
    if payment_ref is not None:
        payload["payment_ref"] = payment_ref
    if max_amount is not None:
        payload["max_amount"] = max_amount

    req = urllib.request.Request(
        f"{API_BASE}/v1/guard",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as res:
        guard_res = json.loads(res.read().decode("utf-8"))

    if guard_res.get("decision") != "ALLOW":
        return {"status": "skipped", "guard": guard_res}

    # レシート照合（改ざん・不整合があれば止める）
    v_req = urllib.request.Request(
        f"{API_BASE}/v1/receipts/verify",
        data=json.dumps(
            {
                "receipt_id": guard_res["receipt_id"],
                "payload_hash": guard_res["payload_hash"],
                "signature": guard_res["signature"],
            }
        ).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(v_req, timeout=10) as res:
        verify_res = json.loads(res.read().decode("utf-8"))

    if not verify_res.get("verified"):
        return {"status": "blocked_unverified", "verify": verify_res}

    result = fn()
    return {
        "status": "executed",
        "receipt_id": guard_res["receipt_id"],
        "result": result,
    }
