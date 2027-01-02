import hashlib
import hmac
import json
import os
import time
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from auth_billing import resolve_tenant, verify_billing_proof
from db import get_conn, is_postgres, sqlite_path

SIGNING_SECRET = os.getenv("QLUX_SIGNING_SECRET", "dev-secret-change-in-prod").encode("utf-8")
MAX_AMOUNT_DEFAULT = float(os.getenv("QLUX_MAX_AMOUNT", "1000.0"))
ALLOWED_ORIGINS = [
    o.strip()
    for o in os.getenv("QLUX_CORS_ORIGINS", "*").split(",")
    if o.strip()
]

app = FastAPI(title="QLUX SYSTEMS Clearing API", version="1.3.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def _ph(n: int) -> str:
    token = "%s" if is_postgres() else "?"
    return ", ".join([token] * n)


def _row_to_dict(cursor, row) -> dict[str, Any]:
    if row is None:
        return {}
    if isinstance(row, dict):
        return row
    if hasattr(row, "keys"):
        return {k: row[k] for k in row.keys()}
    cols = [d[0] for d in cursor.description]
    return dict(zip(cols, row))


def _init_db() -> None:
    if not is_postgres():
        path = sqlite_path()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    with get_conn() as conn:
        cur = conn.cursor()
        if is_postgres():
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS guard_decisions (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    amount DOUBLE PRECISION NOT NULL,
                    request_hash TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    billing_rail TEXT NOT NULL DEFAULT 'none',
                    payment_ref TEXT,
                    billing_proof_hash TEXT,
                    receipt_id TEXT NOT NULL,
                    receipt_payload_json TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    created_at BIGINT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS receipts (
                    receipt_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    payload_hash TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    created_at BIGINT NOT NULL
                )
                """
            )
        else:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS guard_decisions (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    idempotency_key TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    amount REAL NOT NULL,
                    request_hash TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    billing_rail TEXT NOT NULL DEFAULT 'none',
                    payment_ref TEXT,
                    billing_proof_hash TEXT,
                    receipt_id TEXT NOT NULL,
                    receipt_payload_json TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS receipts (
                    receipt_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    payload_hash TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )
                """
            )
        if hasattr(conn, "commit"):
            conn.commit()


@app.on_event("startup")
def on_startup() -> None:
    _init_db()


def _canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sign_payload(payload_json: str) -> str:
    return hmac.new(SIGNING_SECRET, payload_json.encode("utf-8"), hashlib.sha256).hexdigest()


def _compute_payload_hash(
    tenant_id: str,
    agent_id: str,
    action: str,
    amount: float,
    idempotency_key: str,
    billing_rail: str,
    billing_proof_hash: str | None,
) -> str:
    raw = _canonical_json(
        {
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "action": action,
            "amount": amount,
            "idempotency_key": idempotency_key,
            "billing_rail": billing_rail,
            "billing_proof_hash": billing_proof_hash or "",
        }
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class GuardRequest(BaseModel):
    agent_id: str = Field(..., min_length=1)
    action: str = Field(..., min_length=1)
    amount: float = Field(..., ge=0)
    idempotency_key: str = Field(..., min_length=1)
    max_amount: float | None = Field(default=None, gt=0)
    billing_rail: str = Field(default="none")
    payment_ref: str | None = Field(default=None)


class ReceiptVerifyRequest(BaseModel):
    receipt_id: str = Field(..., min_length=1)
    payload_hash: str = Field(..., min_length=1)
    signature: str | None = Field(default=None)


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse("index.html")


@app.get("/health")
def health() -> dict[str, str]:
    return {
        "status": "ok",
        "service": "qlux-systems",
        "db_backend": "postgres" if is_postgres() else "sqlite",
    }


@app.get("/.well-known/agent.json")
def agent_manifest() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "system": "QLUX SYSTEMS",
        "node": "autonomous-clearing-os",
        "thesis": "Verify before you settle.",
        "custody": "non-custodial",
        "gates": ["pre-execution-gate", "verify-then-pay", "multi-rail-netting"],
        "billing_rails": ["none", "stripe", "x402", "mpp"],
        "endpoints": {
            "manifest": "/.well-known/agent.json",
            "guard": "/v1/guard",
            "receipts_verify": "/v1/receipts/verify",
            "health": "/health",
        },
    }


@app.post("/v1/guard")
def guard(
    req: GuardRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    x_stripe_signature: str | None = Header(default=None, alias="X-Stripe-Signature"),
) -> dict[str, Any]:
    _init_db()

    tenant = resolve_tenant(x_api_key)
    if tenant is None:
        raise HTTPException(status_code=401, detail="invalid_api_key")

    tenant_id = tenant.tenant_id
    limit = (
        min(req.max_amount, tenant.max_amount)
        if req.max_amount is not None
        else tenant.max_amount
    )
    if limit <= 0:
        limit = MAX_AMOUNT_DEFAULT

    rail_norm = (req.billing_rail or "none").lower()
    billing_ok, billing_reason, proof_hash = verify_billing_proof(
        rail=rail_norm,
        payment_ref=req.payment_ref,
        stripe_sig=x_stripe_signature,
    )

    req_hash = _compute_payload_hash(
        tenant_id=tenant_id,
        agent_id=req.agent_id,
        action=req.action,
        amount=req.amount,
        idempotency_key=req.idempotency_key,
        billing_rail=rail_norm,
        billing_proof_hash=proof_hash,
    )
    now = int(time.time())

    with get_conn() as conn:
        cur = conn.cursor()
        ph = _ph(1)
        cur.execute(
            f"""
            SELECT * FROM guard_decisions
            WHERE tenant_id = {ph} AND idempotency_key = {ph}
            """,
            (tenant_id, req.idempotency_key),
        )
        existing = cur.fetchone()
        if existing is not None:
            row = _row_to_dict(cur, existing)
            return {
                "decision": "BLOCKED",
                "status": "DUPLICATE",
                "tenant_id": tenant_id,
                "idempotency_key": req.idempotency_key,
                "reason": "duplicate_idempotency_key",
                "original_decision": row.get("decision"),
                "receipt_id": row.get("receipt_id"),
                "payload_hash": row.get("request_hash"),
                "signature": row.get("signature"),
            }

        if not billing_ok:
            decision = "BLOCKED"
            reason = billing_reason
        elif req.amount > limit:
            decision = "BLOCKED"
            reason = "exceeds_limit"
        else:
            decision = "ALLOW"
            reason = f"within_guard_limit:{billing_reason}"

        receipt_id = f"rcpt_{hashlib.sha256(f'{tenant_id}:{req.idempotency_key}:{now}'.encode()).hexdigest()[:16]}"
        receipt_payload = {
            "receipt_id": receipt_id,
            "tenant_id": tenant_id,
            "idempotency_key": req.idempotency_key,
            "agent_id": req.agent_id,
            "action": req.action,
            "amount": req.amount,
            "billing_rail": rail_norm,
            "billing_proof_hash": proof_hash,
            "payload_hash": req_hash,
            "decision": decision,
            "reason": reason,
            "issued_at": now,
        }
        payload_json = _canonical_json(receipt_payload)
        signature = _sign_payload(payload_json)

        cur.execute(
            f"""
            INSERT INTO guard_decisions (
                tenant_id, idempotency_key, agent_id, action, amount, request_hash,
                decision, reason, billing_rail, payment_ref, billing_proof_hash,
                receipt_id, receipt_payload_json, signature, created_at
            ) VALUES ({_ph(15)})
            """,
            (
                tenant_id,
                req.idempotency_key,
                req.agent_id,
                req.action,
                req.amount,
                req_hash,
                decision,
                reason,
                rail_norm,
                req.payment_ref,
                proof_hash,
                receipt_id,
                payload_json,
                signature,
                now,
            ),
        )
        cur.execute(
            f"""
            INSERT INTO receipts (receipt_id, tenant_id, payload_hash, signature, created_at)
            VALUES ({_ph(5)})
            """,
            (receipt_id, tenant_id, req_hash, signature, now),
        )
        if hasattr(conn, "commit"):
            conn.commit()

    return {
        "decision": decision,
        "tenant_id": tenant_id,
        "idempotency_key": req.idempotency_key,
        "reason": reason,
        "billing_rail": rail_norm,
        "billing_proof_hash": proof_hash,
        "receipt_id": receipt_id,
        "payload_hash": req_hash,
        "signature": signature,
    }


@app.post("/v1/receipts/verify")
def verify_receipt(
    req: ReceiptVerifyRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> dict[str, Any]:
    _init_db()
    tenant = resolve_tenant(x_api_key)
    if tenant is None:
        raise HTTPException(status_code=401, detail="invalid_api_key")

    with get_conn() as conn:
        cur = conn.cursor()
        ph = _ph(1)
        cur.execute(
            f"SELECT * FROM guard_decisions WHERE receipt_id = {ph}",
            (req.receipt_id,),
        )
        found = cur.fetchone()

    if found is None:
        raise HTTPException(status_code=404, detail="receipt_not_found")

    row = _row_to_dict(cur, found)
    if row.get("tenant_id") not in (None, tenant.tenant_id) and tenant.auth_mode != "dev_anon":
        raise HTTPException(status_code=403, detail="tenant_mismatch")

    expected_sig = _sign_payload(row["receipt_payload_json"])
    sig_valid = hmac.compare_digest(expected_sig, row["signature"])
    hash_valid = hmac.compare_digest(row["request_hash"], req.payload_hash)
    caller_sig_valid = (
        True if req.signature is None else hmac.compare_digest(expected_sig, req.signature)
    )

    verified = sig_valid and hash_valid and caller_sig_valid
    return {
        "receipt_id": req.receipt_id,
        "tenant_id": row.get("tenant_id"),
        "verified": verified,
        "mode": "hmac-sha256-postgres" if is_postgres() else "hmac-sha256-sqlite",
        "hash_match": hash_valid,
        "signature_match": sig_valid and caller_sig_valid,
    }
