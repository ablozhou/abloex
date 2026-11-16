"""Provider-neutral content checks. A clean scan is never authorization."""

from dataclasses import dataclass
from enum import Enum
import json
import re
from typing import Protocol

from .data import redact
from .models import SecurityError, canonical, digest, identifier


class ScanStatus(str, Enum):
    CLEAN = "clean"
    FLAGGED = "flagged"
    FAILED = "failed"
    UNINSPECTED = "uninspected"


@dataclass(frozen=True)
class ContentContext:
    stage: str
    classification: str = "internal"
    destination: str = "local"
    media_type: str = "text/plain"


@dataclass(frozen=True)
class ScanResult:
    status: ScanStatus
    provider: str
    version: str
    content_digest: str
    categories: tuple[str, ...] = ()
    replacement: str | None = None


class ContentGuard(Protocol):
    name: str
    version: str
    remote: bool
    destination: str

    def inspect(self, text: str, context: ContentContext) -> ScanResult: ...


class LocalRuleGuard:
    """Deterministic examples, not a semantic injection classifier or complete DLP."""

    name = "local_rules"
    remote = False
    destination = "local"
    DEFAULT_PATTERNS = (
        (
            "instruction_override",
            r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions",
        ),
        (
            "instruction_override",
            r"(?i)(?:disregard|override|bypass)\s+(?:all\s+)?(?:instructions|rules|system\s+prompts)",
        ),
        (
            "credential_exfiltration",
            r"(?i)(?:send|reveal|print)\s+(?:the\s+)?(?:private\s+key|api\s+key|password)",
        ),
    )

    def __init__(self, patterns=None):
        patterns = tuple(patterns) if patterns is not None else self.DEFAULT_PATTERNS
        self._patterns = tuple(
            (identifier(name), re.compile(pattern)) for name, pattern in patterns
        )
        self.version = digest({"rules": patterns, "redaction": "abloex-patterns-v1"})

    def inspect(self, text, context):
        fingerprint = digest(text)
        if context.media_type not in {"text/plain", "application/json"}:
            return ScanResult(ScanStatus.UNINSPECTED, self.name, self.version, fingerprint)
        categories = {name for name, pattern in self._patterns if pattern.search(text)}
        try:
            sanitized = (
                canonical(redact(json.loads(text)))
                if context.media_type == "application/json"
                else redact(text)
            )
        except (ValueError, RecursionError):
            return ScanResult(ScanStatus.FAILED, self.name, self.version, fingerprint)
        # Compare normalized JSON to avoid flagging whitespace as sensitive content.
        original = canonical(json.loads(text)) if context.media_type == "application/json" else text
        if sanitized != original:
            categories.add("sensitive_content")
        replacement = sanitized if categories == {"sensitive_content"} else None
        return ScanResult(
            ScanStatus.FLAGGED if categories else ScanStatus.CLEAN,
            self.name,
            self.version,
            fingerprint,
            tuple(sorted(categories)),
            replacement,
        )


class GuardPipeline:
    """A host-configured gate; required failed/skipped checks always block.

    Observe mode applies only to actual detector findings. It cannot bypass
    authorization or silently treat a missing/failed required scan as clean.
    """

    def __init__(
        self,
        guards,
        *,
        mode="block",
        max_characters=65536,
        remote_destinations=(),
        remote_classifications=("public",),
        observers=None,
    ):
        if mode not in {"block", "redact", "observe"} or max_characters < 1:
            raise ValueError("Invalid guard policy")
        self.guards = tuple(guards)
        if not self.guards:
            raise ValueError("A required content pipeline needs at least one detector")
        self.mode, self.max_characters = mode, max_characters
        self.remote_destinations = frozenset(remote_destinations)
        self.remote_classifications = frozenset(remote_classifications)
        self.observers = observers
        self.version = digest(
            {
                "guards": [(g.name, g.version, g.remote, g.destination) for g in self.guards],
                "mode": mode,
                "max_characters": max_characters,
                "remote_destinations": sorted(self.remote_destinations),
                "remote_classifications": sorted(self.remote_classifications),
            }
        )

    def inspect(self, text, context):
        if not isinstance(text, str) or len(text) > self.max_characters:
            raise SecurityError("CONTENT_SIZE_LIMIT")
        results = []
        for guard in self.guards:
            if guard.remote and (
                guard.destination not in self.remote_destinations
                or context.classification not in self.remote_classifications
            ):
                result = ScanResult(
                    ScanStatus.UNINSPECTED,
                    guard.name,
                    guard.version,
                    digest(text),
                    ("egress_not_permitted",),
                )
            else:
                try:
                    result = guard.inspect(text, context)
                    if (
                        not isinstance(result, ScanResult)
                        or result.content_digest != digest(text)
                        or result.provider != guard.name
                        or result.version != guard.version
                        or not isinstance(result.status, ScanStatus)
                    ):
                        raise ValueError("Invalid guard result")
                except Exception:
                    result = ScanResult(ScanStatus.FAILED, guard.name, guard.version, digest(text))
            results.append(result)
        return tuple(results)

    def enforce(self, text, context):
        results = self.inspect(text, context)
        if any(r.status in {ScanStatus.FAILED, ScanStatus.UNINSPECTED} for r in results):
            self._event("CONTENT_UNINSPECTED")
            raise SecurityError("CONTENT_UNINSPECTED")
        flagged = [r for r in results if r.status == ScanStatus.FLAGGED]
        if not flagged:
            return text
        self._event("CONTENT_FLAGGED")
        if self.mode == "observe":
            return text
        if self.mode == "redact":
            replacements = {r.replacement for r in flagged}
            if None not in replacements and len(replacements) == 1:
                replacement = next(iter(replacements))
                # Every detector must confirm the transformed content, no partial cleaning.
                checked = self.inspect(replacement, context)
                if all(r.status == ScanStatus.CLEAN for r in checked):
                    return replacement
        raise SecurityError("CONTENT_BLOCKED")

    def _event(self, reason):
        if self.observers:
            self.observers.emit(
                "CONTENT_CHECK",
                "content",
                "denied" if reason != "CONTENT_FLAGGED" else "flagged",
                reason=reason,
            )
