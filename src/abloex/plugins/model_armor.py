"""Optional Model Armor text adapter. Explicit destination and caller credentials."""

import json
import re
from urllib.request import Request, build_opener, HTTPRedirectHandler

from ..content import ScanResult, ScanStatus
from ..models import digest


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class ModelArmorGuard:
    name = "google_model_armor"
    remote = True

    def __init__(
        self,
        *,
        template,
        policy_revision,
        access_token,
        timeout_seconds=5,
        transport=None,
        required_filters=(),
    ):
        # No caller URL and no redirects: tokens cannot be injected at arbitrary hosts.
        match = re.fullmatch(
            r"projects/([a-zA-Z0-9_-]+)/locations/([a-z0-9-]+)/templates/([a-zA-Z0-9_-]+)", template
        )
        if not match or not policy_revision or not 0 < timeout_seconds <= 30:
            raise ValueError("Explicit template, revision and bounded timeout required")
        self.template = template
        self.destination = "modelarmor:" + match.group(2)
        self.endpoint = "https://modelarmor." + match.group(2) + ".rep.googleapis.com"
        self.required_filters = frozenset(required_filters)
        self.version = digest(
            {
                "template": template,
                "revision": policy_revision,
                "required_filters": sorted(self.required_filters),
            }
        )
        self.access_token, self.timeout = access_token, timeout_seconds
        self.transport = transport or self._request

    def _request(self, method, payload):
        token = self.access_token()
        if not isinstance(token, str) or not token or "\r" in token or "\n" in token:
            raise ValueError("Invalid access token")
        request = Request(
            f"{self.endpoint}/v1/{self.template}:{method}",
            data=json.dumps(payload).encode(),
            method="POST",
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
        )
        with build_opener(_NoRedirect()).open(request, timeout=self.timeout) as response:
            data = response.read(1_048_577)
            if len(data) > 1_048_576:
                raise ValueError("Oversized detector response")
            return json.loads(data)

    def inspect(self, text, context):
        fingerprint = digest(text)
        if context.media_type not in {"text/plain", "application/json"}:
            return ScanResult(ScanStatus.UNINSPECTED, self.name, self.version, fingerprint)
        output = context.stage in {"model_output", "tool_output", "export", "memory_read"}
        method, key = (
            ("sanitizeModelResponse", "modelResponseData")
            if output
            else ("sanitizeUserPrompt", "userPromptData")
        )
        try:
            result = self.transport(method, {key: {"text": text}})["sanitizationResult"]
            filters = result.get("filterResults", {})
            # Partial/skipped/error filters cannot be silently accepted as a clean scan.
            if not filters or result.get("invocationResult") != "SUCCESS":
                return ScanResult(ScanStatus.UNINSPECTED, self.name, self.version, fingerprint)
            states, found_keys, matches = [], set(), []

            def inspect_fields(value):
                if isinstance(value, dict):
                    found_keys.update(value)
                    if "executionState" in value:
                        states.append(value["executionState"])
                    if "matchState" in value:
                        matches.append(value["matchState"])
                    for child in value.values():
                        inspect_fields(child)
                elif isinstance(value, list):
                    for child in value:
                        inspect_fields(child)

            inspect_fields(filters)
            if (
                not states
                or any(state != "EXECUTION_SUCCESS" for state in states)
                or not self.required_filters.issubset(found_keys)
            ):
                return ScanResult(ScanStatus.UNINSPECTED, self.name, self.version, fingerprint)
            state = result["filterMatchState"]
            if state not in {"MATCH_FOUND", "NO_MATCH_FOUND"}:
                raise ValueError("Unknown detection status")
            status = (
                ScanStatus.FLAGGED
                if state == "MATCH_FOUND" or "MATCH_FOUND" in matches
                else ScanStatus.CLEAN
            )
            return ScanResult(
                status,
                self.name,
                self.version,
                fingerprint,
                ("provider_policy_match",) if status == ScanStatus.FLAGGED else (),
            )
        except Exception:
            return ScanResult(ScanStatus.FAILED, self.name, self.version, fingerprint)
