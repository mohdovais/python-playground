import time
from typing import Dict, Any, Optional

from .signature_rs256 import JWTError, get_jwt_parts, verify_jwt_signature_rs256


def ensure_not_expired(payload: dict, now: int, leeway: int):
    if "exp" in payload:
        try:
            exp = int(payload["exp"])
        except Exception:
            raise JWTError("exp claim must be an integer (unix timestamp)")
        if now > exp + leeway:
            raise JWTError("Token has expired")


def ensure_no_before_use(payload: dict, now: int, leeway: int):
    if "nbf" in payload:
        try:
            nbf = int(payload["nbf"])
        except Exception:
            raise JWTError("nbf claim must be an integer (unix timestamp)")
        if now < nbf - leeway:
            raise JWTError("Token is not yet valid (nbf)")


def ensure_valid_issue_time(payload: dict):
    if "iat" in payload:
        try:
            iat = int(payload["iat"])
            exp = int(payload["exp"])
        except Exception:
            raise JWTError("iat claim must be an integer (unix timestamp)")
        # token issued in future beyond leeway -> suspicious
        if exp < iat:
            raise JWTError("Token has invalid issue time")


def verify_jwt(
    token: str,
    public_key_pem: str,
    leeway: int = 0,
    verify_exp: bool = True,
    verify_nbf: bool = True,
    verify_iat: bool = True,
    aud: Optional[str] = None,
    iss: Optional[str] = None,
) -> Dict[str, Any]:
    # 1) break apart
    jwt_parts = get_jwt_parts(token)

    # 1) Validate signature
    payload = verify_jwt_signature_rs256(jwt_parts, public_key_pem)

    now = int(time.time())

    # 2) Validate 'Expiry'
    if verify_exp:
        ensure_not_expired(payload, now, leeway)

    # 3) Validate 'Not Before Use'
    if verify_nbf and "nbf" in payload:
        ensure_no_before_use(payload, now, leeway)

    # 4) Validate 'Issue At Time'
    if verify_iat:
        ensure_valid_issue_time(payload)

    # 5) Validate 'Audience'
    if aud is not None and aud != payload["aud"]:
        raise JWTError(
            f"Invalid audience. Expected '{aud}' but found '{payload['aud']}'"
        )

    # 5) Validate 'Issuer'
    if iss is not None and aud != payload["iss"]:
        raise JWTError(f"Invalid issuer. Expected '{iss}' but found '{payload['iss']}'")

    return payload
