"""Structured JSON security logging for SIEM and observability in AbloEx."""

import json
import logging
import time
from typing import Any

from .data import safe_result

LOGGER_NAME = "abloex.security"


class JSONSecurityFormatter(logging.Formatter):
    """Outputs single-line JSON with sanitized fields for SIEM ingestion."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": time.time(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if hasattr(record, "security_event"):
            payload["security_event"] = getattr(record, "security_event")
        if hasattr(record, "details"):
            payload["details"] = getattr(record, "details")
        if record.exc_info and record.exc_text:
            payload["exception"] = record.exc_text
        # Best-effort pattern redaction; callers must still avoid logging sensitive content.
        sanitized = safe_result(payload)
        return json.dumps(sanitized, ensure_ascii=False)


logger = logging.getLogger(LOGGER_NAME)


def configure_security_logging(
    level: int = logging.INFO, stream=None, log_file: str | None = None
) -> logging.Logger:
    """Configures structured JSON logging on the security logger."""
    logger.setLevel(level)
    # Avoid duplicate handlers if called multiple times
    if not logger.handlers:
        formatter = JSONSecurityFormatter()
        if stream is not None or log_file is None:
            handler = logging.StreamHandler(stream)
            handler.setFormatter(formatter)
            logger.addHandler(handler)
        if log_file:
            file_handler = logging.FileHandler(log_file, encoding="utf-8")
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
    return logger


def log_security_event(event_type: str, level: int = logging.INFO, **details) -> None:
    """Emits a structured security event with redacted details."""
    extra = {
        "security_event": event_type,
        "details": details,
    }
    logger.log(level, event_type, extra=extra)
