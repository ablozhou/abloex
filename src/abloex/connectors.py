"""Framework connector contract; business implementations live outside the package."""

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class ExecutionContext:
    tenant_id: str
    project_id: str
    task_id: str
    action_id: str
    operation_id: str
    resource: str
    expected_version: int | None
    principal: object = None
    policy_version: str | None = None
    classification: str = "internal"


class Connector(ABC):
    tool_id: str
    version: str = "1"
    capabilities: frozenset[str] = frozenset()

    @abstractmethod
    def validate(self, arguments: dict) -> dict: ...

    def cost(self, arguments: dict) -> int:
        return 0

    @abstractmethod
    def execute(self, context: ExecutionContext, arguments: dict) -> dict: ...

    def reconcile(self, context: ExecutionContext, arguments: dict):
        """Read downstream evidence only. None means unknown; never re-execute here."""
        return None

    def review_arguments(self, arguments):
        return arguments

    def view_result(self, principal, project, resource, arguments, result):
        return result


@dataclass(frozen=True)
class Reconciliation:
    status: str
    result: dict

    def __post_init__(self):
        if self.status not in {"SUCCEEDED", "FAILED"}:
            raise ValueError("Only a proven terminal outcome can be reconciled")
