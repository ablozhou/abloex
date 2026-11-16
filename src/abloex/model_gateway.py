"""Optional governed model connector for framework-neutral text model calls."""

from .connectors import Connector
from .content import ContentContext
from .models import NoEffectError, SecurityError, digest


class ModelGateway(Connector):
    tool_id = "model.generate"

    def __init__(
        self,
        *,
        generate,
        destination,
        classification,
        allowed_classifications,
        input_guard,
        output_guard,
        provider_revision,
    ):
        if (
            classification not in allowed_classifications
            or not destination
            or not provider_revision
        ):
            raise ValueError("Explicit model destination and data classification approval required")
        self.generate, self.destination, self.classification = generate, destination, classification
        self.input_guard, self.output_guard = input_guard, output_guard
        self.version = digest(
            {
                "destination": destination,
                "classification": classification,
                "input": input_guard.version,
                "output": output_guard.version,
                "provider_revision": provider_revision,
            }
        )

    def validate(self, arguments):
        if (
            not isinstance(arguments, dict)
            or set(arguments) != {"prompt"}
            or not isinstance(arguments["prompt"], str)
        ):
            raise SecurityError("INVALID_ARGUMENTS")
        return dict(arguments)

    def execute(self, context, arguments):
        if context.classification != self.classification:
            raise NoEffectError("DATA_DISCLOSURE_DENIED")
        try:
            prompt = self.input_guard.enforce(
                arguments["prompt"],
                ContentContext("model_input", self.classification, self.destination),
            )
        except SecurityError as exc:
            raise NoEffectError(exc.code) from exc
        # The trusted provider owns credentials, timeout and endpoint; arguments contain none.
        response = self.generate(prompt, context.operation_id)
        try:
            content = self.output_guard.enforce(
                response, ContentContext("model_output", self.classification, self.destination)
            )
            return {"text": content}
        except SecurityError as exc:
            # Provider work/cost already occurred. Do not represent this as a retryable failure.
            return {"withheld": True, "reason": exc.code}
