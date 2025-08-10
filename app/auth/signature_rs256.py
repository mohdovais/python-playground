import base64
import json
from typing import Dict, Any, TypedDict
from urllib.request import urlopen

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from cryptography.hazmat.backends import default_backend


class JWTError(Exception):
    pass


def base64url_decode(input_str: str) -> bytes:
    """Decode a base64url string, adding padding if necessary."""
    rem = len(input_str) % 4
    if rem:
        input_str += "=" * (4 - rem)
    return base64.urlsafe_b64decode(input_str.encode("utf-8"))


class JwtParts(TypedDict):
    header_b64: str
    payload_b64: str
    signature_b64: str
    header: dict
    payload: dict


def get_jwt_parts(token: str) -> JwtParts:
    # 1) Split token
    parts = token.split(".")
    if len(parts) != 3:
        raise Exception("Token must have header, payload, signature parts")

    header_b64, payload_b64, signature_b64 = parts

    # 2) Decode header & payload
    try:
        header = json.loads(base64url_decode(header_b64))
        payload = json.loads(base64url_decode(payload_b64))
    except Exception as e:
        raise JWTError(f"Invalid base64/json in header or payload: {e}")

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise JWTError("Invalid json in header or payload")

    return {
        header: header,
        header_b64: header_b64,
        payload: payload,
        payload_b64: payload_b64,
        signature_b64: signature_b64,
    }


def verify_jwt_signature_rs256(
    jwt_parts: JwtParts, public_key_pem: str
) -> Dict[str, Any]:
    """
    Verify an RS256 signed JWT.

    Args:
      token: JWT string (header.payload.signature)
      public_key_pem: RSA public key in PEM format (str)

    Returns:
      The decoded payload as a dict on success.

    Raises:
      JWTError
    """

    header_b64, payload_b64, signature_b64, header, payload = jwt_parts

    # 1) Check algorithm
    alg = header.get("alg")
    if alg != "RS256":
        raise JWTError(f"Unsupported alg: {alg}")

    # 2) Load public key
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except Exception as e:
        raise JWTError(f"Failed loading public key: {e}")

    # 3) Verify signature
    signing_input = (header_b64 + "." + payload_b64).encode("utf-8")
    try:
        signature = base64url_decode(signature_b64)
    except Exception as e:
        raise JWTError(f"Invalid signature encoding: {e}")

    try:
        public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise JWTError("Signature verification failed")

    return payload


# add caching
def get_microsoftonline_login_rsa_pem(jwt_header: dict, tenant_id: str):
    jwks_url = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
    jwks = json.loads(urlopen(jwks_url).read())
    rsa_key_details = find_rsa_key(jwks, jwt_header["kid"])
    n = base64url_decode(rsa_key_details["n"])
    e = base64url_decode(rsa_key_details["e"])

    return (
        RSAPublicNumbers(n=n, e=e)
        .public_key(default_backend())
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def find_rsa_key(jwks, kid: str):
    for key in jwks["keys"]:
        if key["kid"] == kid:
            return key
