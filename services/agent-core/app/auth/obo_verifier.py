from __future__ import annotations

import jwt

from app.config import AgentCoreConfig
from app.contracts.models import OboTokenClaims

_REQUIRED_CLAIMS = [
    "exp",
    "iat",
    "iss",
    "aud",
    "jti",
    "sub",
    "tenant_id",
    "tier",
    "branch_id",
    "allowed_tools",
    "max_risk_class",
    "shadow_mode",
]


class OboTokenVerificationError(RuntimeError):
    """Fail-closed error raised when an OBO JWT fails cryptographic or contract checks."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def verify_obo_jwt(
    token: str,
    config: AgentCoreConfig,
    *,
    expected_tenant_id: str | None = None,
    expected_sub: str | None = None,
    expected_tier: int | None = None,
    required_tool: str | None = None,
    min_risk_class: int | None = None,
    leeway_seconds: int = 5,
) -> OboTokenClaims:
    """
    Fail-closed local Ed25519 OBO verification via PyJWT before forwarding to `mcp-erp`.
    Rejects HS256, alg=none, missing/mismatched kid, expired tokens, and invalid claims.
    """
    if not isinstance(token, str) or not token.strip():
        raise OboTokenVerificationError("DENY_INVALID_TOKEN", "Missing OBO token string.")

    segments = token.split(".")
    if len(segments) != 3 or any(not seg for seg in segments):
        raise OboTokenVerificationError("DENY_INVALID_TOKEN", "Malformed JWT structure.")

    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise OboTokenVerificationError("DENY_INVALID_TOKEN", f"Malformed JWT header: {exc}") from exc

    alg = header.get("alg")
    if alg != "EdDSA":
        raise OboTokenVerificationError(
            "DENY_INVALID_TOKEN", f"Forbidden JWT algorithm '{alg}'; only EdDSA is permitted."
        )

    typ = header.get("typ")
    if typ is not None and typ != "JWT":
        raise OboTokenVerificationError("DENY_INVALID_TOKEN", f"Unexpected JWT typ '{typ}'.")

    kid = header.get("kid")
    if not isinstance(kid, str) or kid != config.obo_key_id:
        raise OboTokenVerificationError("DENY_INVALID_TOKEN", "Missing or mismatched OBO key kid.")

    try:
        decoded = jwt.decode(
            token,
            config.obo_public_key,
            algorithms=["EdDSA"],
            issuer=config.obo_issuer,
            audience=config.obo_audience,
            leeway=leeway_seconds,
            options={"require": _REQUIRED_CLAIMS},
        )
    except jwt.InvalidTokenError as exc:
        raise OboTokenVerificationError("DENY_INVALID_TOKEN", f"OBO JWT verification failed: {exc}") from exc

    try:
        claims = OboTokenClaims.model_validate(decoded)
    except Exception as exc:
        raise OboTokenVerificationError(
            "DENY_INVALID_TOKEN", f"OBO JWT claims failed @odin/contracts parity: {exc}"
        ) from exc

    if claims.tier != 3 and claims.authorized_branches is not None and (
        len(claims.authorized_branches) != 1 or claims.authorized_branches[0] != claims.branch_id
    ):
        raise OboTokenVerificationError(
            "DENY_CROSS_BRANCH",
            f"Tier {claims.tier} OBO token cannot carry cross-branch authorized_branches.",
        )

    if expected_tenant_id is not None and claims.tenant_id != expected_tenant_id:
        raise OboTokenVerificationError(
            "DENY_CROSS_TENANT",
            f"OBO token tenant '{claims.tenant_id}' mismatches expected '{expected_tenant_id}'.",
        )
    if expected_sub is not None and claims.sub != expected_sub:
        raise OboTokenVerificationError(
            "DENY_INVALID_TOKEN",
            f"OBO token sub '{claims.sub}' mismatches expected '{expected_sub}'.",
        )
    if expected_tier is not None and claims.tier != expected_tier:
        raise OboTokenVerificationError(
            "DENY_TIER_INSUFFICIENT",
            f"OBO token tier {claims.tier} mismatches expected {expected_tier}.",
        )
    if required_tool is not None and required_tool not in claims.allowed_tools:
        raise OboTokenVerificationError(
            "DENY_TOOL_NOT_ALLOWED",
            f"OBO token allowed_tools excludes '{required_tool}'.",
        )
    if min_risk_class is not None and claims.max_risk_class < min_risk_class:
        raise OboTokenVerificationError(
            "DENY_RISK_CLASS_EXCEEDED",
            f"OBO token max_risk_class {claims.max_risk_class} < required {min_risk_class}.",
        )

    return claims
