"""OpenTelemetry export plugin. Configure SDK/exporters in the host application."""

import time
from contextlib import contextmanager

from opentelemetry import metrics, trace
from opentelemetry._logs import get_logger_provider, SeverityNumber
from opentelemetry.trace import Status, StatusCode

from ..observability import Plugin


class OpenTelemetryPlugin(Plugin):
    def __init__(self, *, tracer_provider=None, meter_provider=None, logger_provider=None):
        self.tracer = (tracer_provider or trace.get_tracer_provider()).get_tracer(
            "abloex.security", "0.3.0"
        )
        meter = (meter_provider or metrics.get_meter_provider()).get_meter(
            "abloex.security", "0.3.0"
        )
        self.logger = (logger_provider or get_logger_provider()).get_logger(
            "abloex.security", "0.3.0"
        )
        self.events = meter.create_counter(
            "abloex.security.events", description="Security events by bounded category"
        )
        self.duration = meter.create_histogram("abloex.operation.duration", unit="s")

    @contextmanager
    def operation(self, name):
        started = time.monotonic()
        # Default OTel exception capture could include secrets in exception messages.
        with self.tracer.start_as_current_span(
            "abloex." + name, record_exception=False, set_status_on_exception=False
        ):
            try:
                yield
            finally:
                self.duration.record(time.monotonic() - started, {"operation": name})

    def on_event(self, event):
        attrs = event.attributes()
        span = trace.get_current_span()
        span.add_event(event.name, attrs)
        if event.outcome in {"error", "failed", "uncertain"}:
            span.set_status(Status(StatusCode.ERROR, event.reason))
        # No tenant/user/task/resource IDs in metric labels.
        labels = {"event": event.name, "operation": event.operation, "outcome": event.outcome}
        self.events.add(1, labels)
        severity = (
            SeverityNumber.WARN
            if event.outcome in {"denied", "suspicious", "uncertain"}
            else SeverityNumber.INFO
        )
        self.logger.emit(severity_number=severity, body=event.name, attributes=attrs)
        return ()
