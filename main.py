from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from fastapi.responses import FileResponse

@app.get("/")
def serve_index():
    return FileResponse("index.html")

app = FastAPI(title="QLUX SYSTEMS Clearing API", version="1.1.0")


class GuardRequest(BaseModel):
    agent_id: str
    action: str
    amount: float = 0.0
    currency: str = "USD"
    idempotency_key: str


class ReceiptVerifyRequest(BaseModel):
    receipt_id: str
    payload_hash: str
    signature: str | None = None


@app.get("/")
def serve_index():
    return FileResponse("index.html")


@app.get("/health")
def health():
    return {"status": "ok", "service": "qlux-systems"}


@app.get("/.well-known/agent.json")
def agent_manifest():
    return JSONResponse(
        {
            "schema_version": "1.0",
            "system": "QLUX SYSTEMS",
            "mode": "autonomous-clearing-os",
            "thesis": "Verify before you settle.",
            "custody": "non-custodial",
            "gates": ["pre-execution-gate", "verify-then-pay", "multi-rail-netting"],
            "endpoints": {
                "manifest": "/.well-known/agent.json",
                "guard": "/v1/guard",
                "receipts_verify": "/v1/receipts/verify",
                "health": "/health",
            },
        }
    )


@app.post("/v1/guard")
def guard(req: GuardRequest):
    # v1.1 骨格: 上限・冪等キーの最小チェック（本番は署名・台帳照合へ置換）
    allowed = req.amount <= 1000.0
    return {
        "decision": "ALLOW" if allowed else "HOLD",
        "idempotency_key": req.idempotency_key,
        "reason": "within_dry_run_limit" if allowed else "exceeds_dry_run_limit",
    }


@app.post("/v1/receipts/verify")
def verify_receipt(req: ReceiptVerifyRequest):
    # v1.1 骨格: ハッシュ形式の最小検証（本番は HMAC/公開鍵検証へ置換）
    valid = len(req.payload_hash.strip()) >= 8
    return {
        "receipt_id": req.receipt_id,
        "verified": valid,
        "mode": "skeleton",
    }
