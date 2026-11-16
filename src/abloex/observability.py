"""Framework-neutral security observation. Plugins never decide authorization."""

from collections import OrderedDict, deque
from contextlib import ExitStack, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import wraps
import re
import threading
import time

from .models import Principal, SecurityError, digest

_depth = ContextVar("abloex_observation_depth", default=0)


@dataclass(frozen=True)
class SecurityEvent:
    name: str
    operation: str
    outcome: str
    reason: str = "NONE"
    principal_hash: str = "anonymous"
    tenant_hash: str = "unknown"
    timestamp: float = field(default_factory=time.time)

    def attributes(self):
        # Deliberate allowlist: no prompts, arguments, results, raw identities or tokens.
        return {
            "abloex.event": self.name,
            "abloex.operation": self.operation,
            "abloex.outcome": self.outcome,
            "abloex.reason": self.reason,
            "abloex.principal_hash": self.principal_hash,
            "abloex.tenant_hash": self.tenant_hash,
        }


class Plugin:
    def operation(self, name):
        return nullcontext()

    def on_event(self, event):
        return ()


class PluginHost:
    def __init__(self, plugins=()):
        self.plugins = tuple(plugins)
        self.failures = 0
        self._lock = threading.Lock()

    def _failed(self):
        with self._lock:
            self.failures += 1

    @contextmanager
    def operation(self, name):
        # A failed exporter cannot mask an authorization error or undo an effect.
        stack = ExitStack()
        for plugin in self.plugins:
            try:
                stack.enter_context(plugin.operation(name))
            except Exception:
                self._failed()
        try:
            yield
        finally:
            try:
                stack.close()
            except Exception:
                self._failed()

    def emit(self, name, operation, outcome, *, reason="NONE", principal=None):
        # Error codes, not exception messages, are observable. Bound even custom codes.
        if not isinstance(reason, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", reason):
            reason = "UNCLASSIFIED"
        event = SecurityEvent(
            name,
            operation,
            outcome,
            reason,
            principal.key if isinstance(principal, Principal) else "anonymous",
            digest(principal.tenant_id) if isinstance(principal, Principal) else "unknown",
        )
        events = deque([event])
        for _ in range(8):
            if not events:
                break
            current = events.popleft()
            for plugin in self.plugins:
                try:
                    for derived in plugin.on_event(current) or ():
                        if isinstance(derived, SecurityEvent) and len(events) < 8:
                            events.append(derived)
                except Exception:
                    self._failed()


class SuspiciousActivityPlugin(Plugin):
    """Bounded per-process alerting; never an automatic ban or approval mechanism."""

    IMMEDIATE = frozenset(
        {
            "PERMIT_REPLAY",
            "ACTION_TAMPERED",
            "SELF_APPROVAL_DENIED",
            "DATA_DISCLOSURE_DENIED",
            "CONTENT_BLOCKED",
            "INVALID_PERMIT",
        }
    )

    def __init__(
        self, *, threshold=5, window_seconds=60, max_identities=1000, clock=time.monotonic
    ):
        if type(threshold) is not int or threshold < 1 or window_seconds <= 0 or max_identities < 1:
            raise ValueError("Invalid suspicious activity window")
        self.threshold, self.window, self.max_identities, self.clock = (
            threshold,
            window_seconds,
            max_identities,
            clock,
        )
        self._windows = OrderedDict()
        self._lock = threading.Lock()

    def on_event(self, event):
        if event.name not in {"OPERATION_FINISHED", "OUTPUT_WITHHELD"} or event.outcome not in {
            "denied",
            "failed",
        }:
            return ()
        now = self.clock()
        with self._lock:
            key = event.principal_hash
            entries = self._windows.pop(key, deque(maxlen=self.threshold))
            while entries and entries[0] <= now - self.window:
                entries.popleft()
            entries.append(now)
            self._windows[key] = entries
            while len(self._windows) > self.max_identities:
                self._windows.popitem(last=False)
            reason = event.reason if event.reason in self.IMMEDIATE else "REPEATED_DENIALS"
            alert = event.reason in self.IMMEDIATE or len(entries) >= self.threshold
            if alert:
                entries.clear()
        return (
            (
                SecurityEvent(
                    "SECURITY_ALERT",
                    event.operation,
                    "suspicious",
                    reason,
                    event.principal_hash,
                    event.tenant_hash,
                ),
            )
            if alert
            else ()
        )


def observed(method):
    @wraps(method)
    def invoke(self, *args, **kwargs):
        principal = args[0] if args else kwargs.get("principal")
        depth = _depth.get()
        token = _depth.set(depth + 1)
        event_name = "STEP_FINISHED" if depth else "OPERATION_FINISHED"
        try:
            return run(self, principal, event_name, args, kwargs)
        finally:
            _depth.reset(token)

    def run(self, principal, event_name, args, kwargs):
        with self.observers.operation(method.__name__):
            try:
                result = method(self, *args, **kwargs)
            except SecurityError as exc:
                self.observers.emit(
                    event_name, method.__name__, "denied", reason=exc.code, principal=principal
                )
                raise
            except Exception:
                self.observers.emit(
                    event_name,
                    method.__name__,
                    "error",
                    reason="INTERNAL_ERROR",
                    principal=principal,
                )
                raise
            outcome = "success"
            if isinstance(result, dict) and result.get("status") in {
                "FAILED",
                "UNKNOWN",
                "DISPATCHED",
            }:
                outcome = "uncertain" if result["status"] != "FAILED" else "failed"
            if (
                event_name == "OPERATION_FINISHED"
                and isinstance(result, dict)
                and isinstance(result.get("result"), dict)
                and result["result"].get("withheld")
            ):
                self.observers.emit(
                    "OUTPUT_WITHHELD",
                    method.__name__,
                    "denied",
                    reason=result["result"].get("reason", "CONTENT_BLOCKED"),
                    principal=principal,
                )
            reason = (
                result.get("result", {}).get("reason", "NONE")
                if isinstance(result, dict) and isinstance(result.get("result"), dict)
                else "NONE"
            )
            self.observers.emit(
                event_name, method.__name__, outcome, reason=reason, principal=principal
            )
            return result

    return invoke
