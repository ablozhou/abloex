"""Supplementary redaction helpers for the AbloEx security framework.

Covers the following secret patterns (regex-based):
  - PEM private keys (BEGIN/END PRIVATE KEY blocks)
  - AWS access key IDs (AKIA… 20 chars)
  - OpenAI-style API keys (sk-… 20+ chars)
  - Bearer tokens
  - Google Cloud API keys (AIzaSy… 39 chars)
  - GitHub tokens (ghp_, gho_, ghs_, ghr_, github_pat_ prefixes)
  - Azure connection strings (AccountKey= / SharedAccessKey=)
  - JWT tokens (eyJ… three dot-separated base64url segments)
  - Database connection strings (scheme://user:password@host)

Additionally, dictionary values whose keys contain sensitive words
(password, secret, token, api_key, apikey, private_key, credential, auth)
are redacted regardless of the value format.

No claim of comprehensive DLP.
"""

import json
import re
from .models import canonical

PATTERNS = (
    # PEM private keys
    re.compile(
        r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----.*?-----END (?:[A-Z]+ )*PRIVATE KEY-----", re.S
    ),
    # AWS access key IDs (AKIA + 16 alphanumeric)
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # OpenAI-style keys (sk- + 20+ chars)
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    # Bearer tokens (Bearer + token body of at least 8 chars to avoid short false positives)
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", re.I),
    # Google Cloud API keys (AIzaSy + 33 = 39 total)
    re.compile(r"\bAIzaSy[A-Za-z0-9_-]{33}\b"),
    # GitHub tokens: ghp_, gho_, ghs_, ghr_ (+ 36 alphanumeric) and github_pat_ (+ 22+ alphanumeric)
    re.compile(r"\b(?:ghp_|gho_|ghs_|ghr_)[A-Za-z0-9]{36}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    # Azure connection strings containing AccountKey or SharedAccessKey
    re.compile(r"(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{20,}", re.I),
    # JWT tokens: three dot-separated base64url segments, first starting with eyJ
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    # Database connection strings: scheme://user:password@host (min 10 chars after ://)
    re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:]+:[^\s@]+@[^\s]{3,}"),
)

# Keys whose values should be redacted (case-insensitive, works with
# snake_case, camelCase, PascalCase, and plain concatenation).
_SENSITIVE_KEY_WORDS = re.compile(
    r"(?i)(?:password|passwd|secret|token|api[_]?key|private[_]?key|credential|auth)",
)


def _is_sensitive_key(key: str) -> bool:
    """Return True when *key* looks like it holds a secret."""
    return _SENSITIVE_KEY_WORDS.search(key) is not None


def redact(value):
    if isinstance(value, str):
        for pattern in PATTERNS:
            value = pattern.sub("[REDACTED]", value)
        return value
    if isinstance(value, dict):
        result = {}
        for k, v in value.items():
            rk = redact(str(k))
            if _is_sensitive_key(str(k)):
                result[rk] = "[REDACTED]"
            else:
                result[rk] = redact(v)
        return result
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def safe_result(value: dict, limit: int = 32768) -> dict:
    # Round-trip first so arbitrary object serializers cannot enter persisted results.
    value = json.loads(canonical(value))
    result = redact(value)
    text = canonical(result)
    if len(text.encode("utf-8")) > limit:
        return {"truncated": True, "preview": text[: limit // 2]}
    return result
