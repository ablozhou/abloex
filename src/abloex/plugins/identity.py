"""Optional JWT access-token verification with administrator-pinned trust and mappings."""

import threading
import time
import jwt

from ..models import SecurityError, digest


class JWTAuthenticator:
    def __init__(
        self,
        *,
        issuer,
        audience,
        jwks,
        bindings,
        policy_provider,
        store,
        algorithms=("RS256",),
        max_lifetime=900,
        leeway=10,
    ):
        if not algorithms or not set(algorithms) <= {"RS256", "ES256", "EdDSA"}:
            raise ValueError("Only explicitly selected asymmetric algorithms are supported")
        if (
            not issuer.startswith("https://")
            or not audience
            or max_lifetime <= 0
            or not 0 <= leeway <= 60
        ):
            raise ValueError("Invalid pinned token trust")
        self.issuer, self.audience = issuer, audience
        self.algorithms, self.max_lifetime, self.leeway = tuple(algorithms), max_lifetime, leeway
        self.bindings, self.policy_provider, self.store = dict(bindings), policy_provider, store
        self._lock = threading.Lock()
        self.replace_keys(jwks)

    def replace_keys(self, jwks):
        """Call only with keys fetched by a trusted administrator from the pinned issuer."""
        keys = {}
        for value in jwks["keys"]:
            kid = value.get("kid")
            if not isinstance(kid, str) or not kid or kid in keys or "d" in value:
                raise ValueError("Unique public signing keys required")
            if value.get("use", "sig") != "sig" or "verify" not in value.get("key_ops", ["verify"]):
                raise ValueError("Verification keys required")
            keys[kid] = jwt.PyJWK.from_dict(value)
        if not keys:
            raise ValueError("Empty key set")
        with self._lock:
            self._keys = keys

    def authenticate(self, token):
        try:
            if not isinstance(token, str) or len(token) > 16384:
                raise ValueError("Invalid token")
            header = jwt.get_unverified_header(token)
            if (
                any(k in header for k in ("jku", "x5u", "jwk", "crit"))
                or header.get("alg") not in self.algorithms
            ):
                raise ValueError("Untrusted header")
            with self._lock:
                key = self._keys[header["kid"]]
            if key.algorithm_name != header["alg"]:
                raise ValueError("Algorithm mismatch")
            claims = jwt.decode(
                token,
                key.key,
                algorithms=self.algorithms,
                issuer=self.issuer,
                audience=self.audience,
                leeway=self.leeway,
                options={"require": ["iss", "aud", "sub", "iat", "exp", "jti"]},
            )
            if any(type(claims[k]) is not int for k in ("iat", "exp")):
                raise ValueError("Numeric dates required")
            if not 0 < claims["exp"] - claims["iat"] <= self.max_lifetime:
                raise ValueError("Token lifetime exceeded")
            if not isinstance(claims["jti"], str) or not 1 <= len(claims["jti"]) <= 256:
                raise ValueError("Invalid token ID")
            client = claims.get("azp", claims.get("client_id"))
            if "azp" in claims and "client_id" in claims and claims["azp"] != claims["client_id"]:
                raise ValueError("Ambiguous client")
            alias = self.bindings[(claims["sub"], client)]
            with self.store.connection() as conn:
                revoked = conn.execute(
                    "SELECT 1 FROM revoked_tokens WHERE issuer=? AND jti_hash=?",
                    (self.issuer, digest(claims["jti"])),
                ).fetchone()
            if revoked:
                raise ValueError("Revoked token")
            # Roles, tenant and agent identity never come from model/token claims.
            return self.policy_provider().principal(alias)
        except Exception as exc:
            raise SecurityError("AUTHENTICATION_FAILED") from exc

    def revoke(self, jti, *, expires):
        """Trusted administrator operation; retain revocations through key/token expiry."""
        if not isinstance(jti, str) or not jti or expires < time.time():
            raise ValueError("Invalid revocation")
        with self.store.transaction() as conn:
            conn.execute(
                "INSERT INTO revoked_tokens VALUES (?,?,?) ON CONFLICT(issuer,jti_hash) "
                "DO UPDATE SET expires=excluded.expires",
                (self.issuer, digest(jti), expires),
            )
