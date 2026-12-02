"""Pluggable deterministic rule engines for ABAC policy evaluation (CEL, Cedar, Regorus/OPA)."""

from dataclasses import dataclass
from typing import Any, Callable, Protocol
from .models import SecurityError

SUPPORTED_EXTERNAL_ENGINES = ("cel", "cedar", "rego", "opa")


@dataclass(frozen=True)
class RuleEvaluationContext:
    """Trusted, immutable context passed to deterministic rule engines."""

    principal: dict[str, Any]
    action: str
    resource: dict[str, Any]
    arguments: dict[str, Any]
    units: int
    capabilities: tuple[str, ...]
    project_id: str | None = None
    environment: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "principal": self.principal,
            "action": self.action,
            "resource": self.resource,
            "args": self.arguments,
            "arguments": self.arguments,
            "units": self.units,
            "capabilities": list(self.capabilities),
            "project_id": self.project_id,
            "environment": dict(self.environment or {}),
        }


class RuleConditionEvaluator(Protocol):
    """Contract for synchronous, deterministic in-process rule evaluation."""

    engine_id: str

    def evaluate(
        self,
        rule_id: str,
        condition: str,
        context: RuleEvaluationContext,
        *,
        policy_text: str | None = None,
    ) -> bool: ...


class CelConditionEvaluator:
    """Google Common Expression Language (CEL) evaluator via cel-python (celpy)."""

    engine_id = "cel"

    def __init__(self, celpy_module: Any = None):
        self._celpy = celpy_module

    def _load_celpy(self):
        if self._celpy is not None:
            return self._celpy
        try:
            import celpy
        except ImportError as exc:
            raise SecurityError("RULE_ENGINE_UNAVAILABLE") from exc
        return celpy

    def evaluate(
        self,
        rule_id: str,
        condition: str,
        context: RuleEvaluationContext,
        *,
        policy_text: str | None = None,
    ) -> bool:
        celpy = self._load_celpy()
        try:
            env = celpy.Environment()
            ast = env.compile(condition)
            prog = env.program(ast)
            activation = celpy.json_to_cel(context.to_dict())
            result = prog.evaluate(activation)
            if isinstance(result, bool):
                return result
            if type(result).__name__ == "BoolType":
                return bool(result)
            raise SecurityError("RULE_EVALUATION_ERROR")
        except SecurityError:
            raise
        except Exception as exc:
            raise SecurityError("RULE_EVALUATION_ERROR") from exc


class CedarRuleEvaluator:
    """AWS Cedar policy evaluator via cedarpy (forbid overrides permit)."""

    engine_id = "cedar"

    def __init__(self, cedarpy_module: Any = None):
        self._cedarpy = cedarpy_module

    def _load_cedarpy(self):
        if self._cedarpy is not None:
            return self._cedarpy
        try:
            import cedarpy
        except ImportError as exc:
            raise SecurityError("RULE_ENGINE_UNAVAILABLE") from exc
        return cedarpy

    def evaluate(
        self,
        rule_id: str,
        condition: str,
        context: RuleEvaluationContext,
        *,
        policy_text: str | None = None,
    ) -> bool:
        cedarpy = self._load_cedarpy()
        policies = policy_text if policy_text is not None else condition
        principal_id = context.principal.get("subject_id", "")
        resource_id = context.resource.get("id", "")
        request = {
            "principal": f'AbloEx::Principal::"{principal_id}"',
            "action": f'AbloEx::Action::"{context.action}"',
            "resource": f'AbloEx::Resource::"{resource_id}"',
            "context": {
                "args": context.arguments,
                "units": context.units,
                "project_id": context.project_id or "",
                "capabilities": list(context.capabilities),
                "principal_attributes": context.principal.get("attributes", {}),
                "resource_attributes": context.resource.get("attributes", {}),
                "environment": dict(context.environment or {}),
                "roles": context.principal.get("roles", []),
                "groups": context.principal.get("groups", []),
            },
        }
        entities = [
            {
                "uid": {"type": "AbloEx::Principal", "id": principal_id},
                "attrs": dict(context.principal),
                "parents": [],
            },
            {
                "uid": {"type": "AbloEx::Resource", "id": resource_id},
                "attrs": dict(context.resource.get("attributes", {})),
                "parents": [],
            },
        ]
        try:
            response = cedarpy.is_authorized(request, policies, entities)
            decision = getattr(response, "decision", response)
            if isinstance(decision, bool):
                return decision
            decision_str = str(decision).upper()
            if "ALLOW" in decision_str:
                return True
            if "DENY" in decision_str:
                return False
            raise SecurityError("RULE_EVALUATION_ERROR")
        except SecurityError:
            raise
        except Exception as exc:
            raise SecurityError("RULE_EVALUATION_ERROR") from exc


class RegorusRuleEvaluator:
    """Microsoft Regorus (Rust-native OPA/Rego) evaluator via regorus."""

    engine_id = "rego"

    def __init__(self, regorus_module: Any = None):
        self._regorus = regorus_module

    def _load_regorus(self):
        if self._regorus is not None:
            return self._regorus
        try:
            import regorus
        except ImportError as exc:
            raise SecurityError("RULE_ENGINE_UNAVAILABLE") from exc
        return regorus

    def evaluate(
        self,
        rule_id: str,
        condition: str,
        context: RuleEvaluationContext,
        *,
        policy_text: str | None = None,
    ) -> bool:
        regorus = self._load_regorus()
        try:
            engine = regorus.Engine()
            if policy_text:
                engine.add_policy(f"{rule_id}.rego", policy_text)
                query = condition
            else:
                wrapped = (
                    "package abloex.rule\n"
                    "default allow := false\n"
                    f"allow if {{ {condition} }}\n"
                )
                engine.add_policy(f"{rule_id}.rego", wrapped)
                query = "data.abloex.rule.allow"
            engine.set_input(context.to_dict())
            result = engine.eval_query(query)
            if isinstance(result, bool):
                return result
            if isinstance(result, dict):
                rows = result.get("result", [])
                if not rows:
                    return False
                expressions = rows[0].get("expressions", [])
                if not expressions:
                    return False
                value = expressions[0].get("value")
                if isinstance(value, bool):
                    return value
            raise SecurityError("RULE_EVALUATION_ERROR")
        except SecurityError:
            raise
        except Exception as exc:
            raise SecurityError("RULE_EVALUATION_ERROR") from exc


class CallableRuleEvaluator:
    """Adapter wrapping a pure Python predicate for testing or custom embedded rules."""

    def __init__(self, engine_id: str, fn: Callable[[str, str, RuleEvaluationContext], bool]):
        self.engine_id = engine_id
        self._fn = fn

    def evaluate(
        self,
        rule_id: str,
        condition: str,
        context: RuleEvaluationContext,
        *,
        policy_text: str | None = None,
    ) -> bool:
        try:
            result = self._fn(rule_id, condition, context)
        except SecurityError:
            raise
        except Exception as exc:
            raise SecurityError("RULE_EVALUATION_ERROR") from exc
        if not isinstance(result, bool):
            raise SecurityError("RULE_EVALUATION_ERROR")
        return result


class RuleEngineRegistry:
    """Registry mapping engine IDs (cel, cedar, rego/opa) to deterministic evaluators."""

    def __init__(self, evaluators: dict[str, RuleConditionEvaluator] | None = None):
        self._evaluators: dict[str, RuleConditionEvaluator] = dict(evaluators or {})

    def register(self, engine_id: str, evaluator: RuleConditionEvaluator) -> None:
        self._evaluators[engine_id] = evaluator

    def get(self, engine_id: str) -> RuleConditionEvaluator:
        evaluator = self._evaluators.get(engine_id)
        if evaluator is None:
            raise SecurityError("RULE_ENGINE_UNAVAILABLE")
        return evaluator

    def evaluate(
        self,
        engine_id: str,
        rule_id: str,
        condition: str,
        context: RuleEvaluationContext,
        *,
        policy_text: str | None = None,
    ) -> bool:
        return self.get(engine_id).evaluate(
            rule_id, condition, context, policy_text=policy_text
        )


def default_rule_engines() -> RuleEngineRegistry:
    """Returns the standard 3-cloud rule engine registry (Google CEL, AWS Cedar, Microsoft Regorus/OPA)."""
    rego = RegorusRuleEvaluator()
    return RuleEngineRegistry(
        {
            "cel": CelConditionEvaluator(),
            "cedar": CedarRuleEvaluator(),
            "rego": rego,
            "opa": rego,
        }
    )
