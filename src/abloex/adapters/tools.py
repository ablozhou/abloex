"""Host-bound governed tools usable by any orchestration framework."""

from dataclasses import dataclass
from ..models import SecurityError, digest, identifier


@dataclass(frozen=True)
class GovernedTool:
    service: object
    principal: object
    task_id: str
    grant_id: str
    tool: str
    resource: str
    expected_version: int | None = None

    def invoke(self, arguments, *, invocation_id):
        identifier(invocation_id, "host invocation")
        action = self.service.propose(
            self.principal,
            self.task_id,
            self.grant_id,
            self.tool,
            self.resource,
            arguments,
            idempotency_key=digest(
                {"tool": self.tool, "resource": self.resource, "invocation": invocation_id}
            ),
            expected_version=self.expected_version,
        )
        try:
            return self.service.execute(self.principal, action["action_id"])
        except SecurityError as exc:
            if exc.code != "APPROVAL_REQUIRED":
                raise
            approval = self.service.request_approval(self.principal, action["action_id"])
            return {
                "status": "REQUIRES_APPROVAL",
                "action_id": action["action_id"],
                "approval": approval,
            }

    def resume(self, action_id):
        # Rechecks the current actor, policy, approval, grant, budget and permit.
        return self.service.execute(self.principal, action_id)
