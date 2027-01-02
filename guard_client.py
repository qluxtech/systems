import os
import urllib.request
import json

API_BASE = os.getenv("QLUX_API_URL", "http://127.0.0.1:10000").rstrip("/")


def run_guarded(agent_id: str, action: str, amount: float, idempotency_key: str, fn):
    req = urllib.request.Request(
        f"{API_BASE}/v1/guard",
        data=json.dumps({
            "agent_id": agent_id,
            "action": action,
            "amount": amount,
            "idempotency_key": idempotency_key,
        }).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as res:
        guard_res = json.loads(res.read().decode("utf-8"))

    if guard_res.get("decision") != "ALLOW":
        return {"status": "skipped", "guard": guard_res}

    # レシート照合（改ざん・不整合があれば止める）
    v_req = urllib.request.Request(
        f"{API_BASE}/v1/receipts/verify",
        data=json.dumps({
            "receipt_id": guard_res["receipt_id"],
            "payload_hash": guard_res["payload_hash"],
            "signature": guard_res["signature"],
        }).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(v_req, timeout=10) as res:
        verify_res = json.loads(res.read().decode("utf-8"))

    if not verify_res.get("verified"):
        return {"status": "blocked_unverified", "verify": verify_res}

    result = fn()
    return {"status": "executed", "receipt_id": guard_res["receipt_id"], "result": result}
