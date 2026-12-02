"""Tests for pluggable 3-cloud ABAC rule engines (Google CEL, AWS Cedar, Microsoft Regorus/OPA)."""

from copy import deepcopy
import unittest

from abloex.configuration import ConfigurationError, ConfiguredPolicy, read_config
from abloex.models import Outcome, SecurityError
from abloex.rule_engines import (
    CallableRuleEvaluator,
    CedarRuleEvaluator,
    CelConditionEvaluator,
    RegorusRuleEvaluator,
    RuleEngineRegistry,
    RuleEvaluationContext,
    default_rule_engines,
)


def _base_config():
    doc = read_config("config/enterprise.toml")
    return deepcopy(doc)


class RuleEngineTests(unittest.TestCase):
    def test_condition_requires_external_rule_engine(self):
        doc = _base_config()
        doc["policies"][1]["condition"] = "units <= 500"
        with self.assertRaises(ConfigurationError):
            ConfiguredPolicy(doc)

    def test_condition_engine_requires_condition(self):
        doc = _base_config()
        doc["policies"][1]["condition_engine"] = "cel"
        with self.assertRaises(ConfigurationError):
            ConfiguredPolicy(doc)

    def test_policy_version_changes_with_rule_engine_and_condition(self):
        doc1 = _base_config()
        doc2 = _base_config()
        doc2["rule_engine"] = "cel"
        doc2["policies"][1]["condition"] = "units <= 500"

        p1 = ConfiguredPolicy(doc1)
        p2 = ConfiguredPolicy(doc2)
        self.assertNotEqual(p1.version, p2.version)

        doc3 = deepcopy(doc2)
        doc3["rule_engine"] = "rego"
        p3 = ConfiguredPolicy(doc3)
        self.assertNotEqual(p2.version, p3.version)

    def test_fail_closed_when_optional_engine_package_missing(self):
        doc = _base_config()
        doc["rule_engine"] = "cel"
        doc["policies"][1]["condition"] = "units <= 500"
        policy = ConfiguredPolicy(doc)
        executor = policy._people["executor"]

        decision = policy.evaluate(
            executor,
            "orders.refund",
            "order:1001",
            100,
            frozenset(),
            project_id="demo",
            arguments={"amount": 100},
        )
        self.assertEqual(decision.outcome, Outcome.DENY)
        self.assertEqual(decision.reason, "RULE_ENGINE_UNAVAILABLE")

    def test_pluggable_abac_condition_evaluation_and_explicit_deny(self):
        doc = _base_config()
        doc["rule_engine"] = "cel"
        doc["policies"][1]["condition"] = (
            "args.amount <= 500 && resource.attributes.status == 'active'"
        )
        doc["policies"].append(
            {
                "id": "deny-high-risk-currency",
                "effect": "deny",
                "actions": ["orders.refund"],
                "scope": {"kind": "project", "id": "demo"},
                "condition": "resource.attributes.currency == 'USD' && args.amount > 800",
            }
        )

        def fake_cel(_rule_id, cond, ctx: RuleEvaluationContext):
            if "args.amount <= 500" in cond:
                return (
                    ctx.arguments.get("amount", 0) <= 500
                    and ctx.resource["attributes"]["status"] == "active"
                )
            if "args.amount > 800" in cond:
                return (
                    ctx.resource["attributes"]["currency"] == "USD"
                    and ctx.arguments.get("amount", 0) > 800
                )
            return False

        registry = RuleEngineRegistry({"cel": CallableRuleEvaluator("cel", fake_cel)})
        policy = ConfiguredPolicy(doc, rule_engines=registry)
        executor = policy._people["executor"]

        allowed = policy.evaluate(
            executor,
            "orders.refund",
            "order:1001",
            100,
            frozenset(),
            project_id="demo",
            arguments={"amount": 300},
        )
        self.assertEqual(allowed.outcome, Outcome.REQUIRE_APPROVAL)

        unmatched = policy.evaluate(
            executor,
            "orders.refund",
            "order:1001",
            600,
            frozenset(),
            project_id="demo",
            arguments={"amount": 600},
        )
        self.assertEqual(unmatched.outcome, Outcome.DENY)
        self.assertEqual(unmatched.reason, "POLICY_DENIED")

        explicit_deny = policy.evaluate(
            executor,
            "orders.refund",
            "order:1001",
            900,
            frozenset(),
            project_id="demo",
            arguments={"amount": 900},
        )
        self.assertEqual(explicit_deny.outcome, Outcome.DENY)
        self.assertEqual(explicit_deny.reason, "EXPLICIT_DENY")

    def test_cedar_and_regorus_adapters_with_mock_backends(self):
        ctx = RuleEvaluationContext(
            principal={"subject_id": "executor", "roles": ["operator"], "groups": []},
            action="orders.refund",
            resource={"id": "order:1001", "type": "order", "attributes": {"status": "active"}},
            arguments={"amount": 200},
            units=200,
            capabilities=(),
            project_id="demo",
        )

        class FakeCedar:
            @staticmethod
            def is_authorized(req, policies, entities):
                return (
                    "ALLOW" if req["context"]["units"] <= 500 and "permit" in policies else "DENY"
                )

        cedar = CedarRuleEvaluator(cedarpy_module=FakeCedar)
        self.assertTrue(cedar.evaluate("r1", "permit(principal, action, resource);", ctx))

        class FakeRegorusEngine:
            def __init__(self):
                self._input = {}

            def add_policy(self, _name, _text):
                pass

            def set_input(self, data):
                self._input = data

            def eval_query(self, _query):
                return {"result": [{"expressions": [{"value": self._input["units"] <= 500}]}]}

        class FakeRegorus:
            Engine = FakeRegorusEngine

        rego = RegorusRuleEvaluator(regorus_module=FakeRegorus)
        self.assertTrue(rego.evaluate("r1", "input.units <= 500", ctx))

        # Non-boolean output must fail closed
        class BadCel:
            class Environment:
                def compile(self, _c):
                    return None

                def program(self, _a):
                    class P:
                        def evaluate(self, _act):
                            return "not-a-bool"

                    return P()

            @staticmethod
            def json_to_cel(d):
                return d

        cel = CelConditionEvaluator(celpy_module=BadCel)
        with self.assertRaises(SecurityError) as err:
            cel.evaluate("r1", "1 + 1", ctx)
        self.assertEqual(err.exception.code, "RULE_EVALUATION_ERROR")

    def test_default_registry_exposes_three_cloud_engines(self):
        registry = default_rule_engines()
        for name in ("cel", "cedar", "rego", "opa"):
            self.assertIsNotNone(registry.get(name))
        with self.assertRaises(SecurityError):
            registry.get("rulesengine")

    def test_full_four_tuple_abac_compatible_with_rbac(self):
        doc = _base_config()
        doc["rule_engine"] = "cel"
        doc["environment_attributes"] = {"region": "us-east"}
        doc["users"][0]["attributes"] = {"department": "finance", "clearance": 2}
        doc["workloads"][2]["attributes"] = {"tier": "trusted"}
        doc["identities"][2]["attributes"] = {"clearance": 3}  # overrides user clearance

        doc["policies"][1]["principal_attributes"] = {
            "department": "finance",
            "tier": "trusted",
            "clearance": 3,
        }
        doc["policies"][1]["condition"] = (
            "principal.attributes.clearance >= 3 && "
            "environment.region == 'us-east' && "
            "environment.hour_utc == 10"
        )

        captured = {}

        def fake_cel(_rule_id, _cond, ctx: RuleEvaluationContext):
            captured["ctx"] = ctx
            return (
                ctx.principal["attributes"]["clearance"] >= 3
                and ctx.environment["region"] == "us-east"
                and ctx.environment["hour_utc"] == 10
            )

        registry = RuleEngineRegistry({"cel": CallableRuleEvaluator("cel", fake_cel)})
        # 2026-12-01 10:00:00 UTC -> 1796119200
        policy = ConfiguredPolicy(doc, rule_engines=registry, clock=lambda: 1796119200.0)
        executor = policy._people["executor"]

        ok = policy.evaluate(
            executor,
            "orders.refund",
            "order:1001",
            100,
            frozenset(),
            project_id="demo",
            arguments={"amount": 100},
        )
        self.assertEqual(ok.outcome, Outcome.REQUIRE_APPROVAL)
        self.assertEqual(captured["ctx"].principal["attributes"]["clearance"], 3)
        self.assertEqual(captured["ctx"].environment["hour_utc"], 10)

        # Off-hours environment attribute denies
        night_policy = ConfiguredPolicy(doc, rule_engines=registry, clock=lambda: 1796162400.0)
        denied = night_policy.evaluate(
            executor,
            "orders.refund",
            "order:1001",
            100,
            frozenset(),
            project_id="demo",
            arguments={"amount": 100},
        )
        self.assertEqual(denied.outcome, Outcome.DENY)
        self.assertEqual(denied.reason, "POLICY_DENIED")

        # Missing principal attribute fails closed with POLICY_ATTRIBUTE_MISSING
        doc_missing = deepcopy(doc)
        del doc_missing["users"][0]["attributes"]["department"]
        missing_policy = ConfiguredPolicy(
            doc_missing, rule_engines=registry, clock=lambda: 1796119200.0
        )
        missing = missing_policy.evaluate(
            executor,
            "orders.refund",
            "order:1001",
            100,
            frozenset(),
            project_id="demo",
            arguments={"amount": 100},
        )
        self.assertEqual(missing.outcome, Outcome.DENY)
        self.assertEqual(missing.reason, "POLICY_ATTRIBUTE_MISSING")
