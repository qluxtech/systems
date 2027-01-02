# auth_billing.py
import hashlib
import hmac
import os
from dataclasses import dataclass


@dataclass
class TenantContext:
    tenant_id: str
    max_amount: float
    auth_mode: str


def parse_tenants() -> dict[str, TenantContext]:
    """
    形式: "tenant1:secret1:100.0,tenant2:secret2:1000.0"
    """
    raw = os.getenv("QLUX_API_KEYS", "").strip()
    tenants: dict[str, TenantContext] = {}
    if not raw:
        return tenants
    for item in raw.split(","):
        parts = item.strip().split(":")
        if len(parts) >= 2:
            tenant_id, api_key = parts[0], parts[1]
            limit = float(parts[2]) if len(parts) >= 3 and parts[2] else 0.0
            tenants[api_key] = TenantContext(
                tenant_id=tenant_id,
                max_amount=limit,
                auth_mode="api_key",
            )
    return tenants


def resolve_tenant(api_key: str | None) -> TenantContext | None:
    tenants = parse_tenants()
    if not tenants:
        # 開発環境フォールバック（本番では QLUX_API_KEYS を必ず設定）
        if os.getenv("QLUX_ALLOW_DEV_ANON", "1") == "1":
            return TenantContext(tenant_id="default", max_amount=1e9, auth_mode="dev_anon")
        return None
    if not api_key:
        return None
    for key, ctx in tenants.items():
        if hmac.compare_digest(api_key, key):
            return ctx
    return None


def verify_billing_proof(
    rail: str | None,
    payment_ref: str | None,
    stripe_sig: str | None = None,
) -> tuple[bool, str, str | None]:
    """
    返り値: (ok, reason, proof_hash)
    """
    rail_norm = (rail or "none").lower()
    if rail_norm == "none":
        return True, "no_billing_required", None

    if not payment_ref:
        return False, f"missing_payment_ref_for_{rail_norm}", None

    if rail_norm == "stripe":
        # 本番では stripe.Webhook.construct_event で署名検証を実装
        if os.getenv("STRIPE_WEBHOOK_SECRET") and not stripe_sig:
            return False, "missing_stripe_signature", None
    elif rail_norm in ("x402", "mpp"):
        # 決済レシート/トランザクション参照の存在確認（後続でオンチェーン/ゲートウェイ照合を追加）
        if len(payment_ref.strip()) < 6:
            return False, f"invalid_{rail_norm}_proof", None
    else:
        return False, f"unsupported_billing_rail_{rail_norm}", None

    proof_hash = hashlib.sha256(f"{rail_norm}:{payment_ref}".encode()).hexdigest()[:16]
    return True, f"{rail_norm}_proof_accepted", proof_hash
