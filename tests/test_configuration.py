from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest

from abloex import Permission, SecurityError
from abloex.cli import main
from abloex.configuration import ConfigurationError, ConfiguredPolicy, read_json, read_config
from abloex.models import Outcome
from demos.business.app import create_demo_service, run_demo

ROOT = Path(__file__).resolve().parents[1]


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.document = read_config(ROOT / "config/enterprise.toml")
        self.policy = ConfiguredPolicy(self.document)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)

    def decision(self, policy=None, who="executor", **kwargs):
        policy = policy or self.policy
        args = dict(
            tool="orders.refund",
            resource="order:1001",
            units=500,
            capabilities=frozenset(),
            project_id="demo",
            arguments={"amount": 500},
        )
        args.update(kwargs)
        return policy.evaluate(policy.principal(who), **args)

    def service(self):
        return create_demo_service(self.path, policy_path=ROOT / "config/enterprise.toml")

    def task_action(self, service, people):
        permission = Permission("orders.refund", "order:1001")
        task = service.create_task(people["owner"], "demo", "Test", [permission])
        grant = service.delegate(
            people["owner"],
            task["grant_id"],
            people["executor"],
            [permission],
            max_calls=1,
            max_units=500,
        )
        action = service.propose(
            people["executor"],
            task["task_id"],
            grant["grant_id"],
            permission.tool,
            permission.resource,
            {"amount": 500},
            expected_version=1,
            idempotency_key="refund",
        )
        return task, action

    def test_enterprise_and_personal_complete_flow(self):
        for name in ("enterprise", "personal"):
            with self.subTest(name=name):
                result = run_demo(self.path / name, policy_path=ROOT / f"config/{name}.toml")
                self.assertEqual("SUCCEEDED", result["refund_result"]["status"])
                self.assertEqual("APPROVAL_REQUIRED", result["blocked_before_approval"])

    def test_unknown_fields_types_and_references_rejected(self):
        mutations = [
            lambda d: d.update(typo=True),
            lambda d: d.update(schema_version=True),
            lambda d: d.update(schema_version=1.0),
            lambda d: d["policies"][0].update(actions=["tasks.create"]),
            lambda d: d["limits"].update(max_task_calls=True),
            lambda d: d["limits"].update(max_task_units="100"),
            lambda d: d["projects"][0].update(domain_id="missing"),
            lambda d: d["bindings"][0]["scope"].update(kind="tenant", id="other"),
            lambda d: d["groups"][0]["members"].append("missing"),
            lambda d: d["resources"].append(deepcopy(d["resources"][0])),
            lambda d: d["identities"][0].update(agent_id="forged"),
            lambda d: d["policies"][0].update(approval_group="refund-reviewers"),
            lambda d: d["identities"].append({**d["identities"][0], "id": "alias"}),
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                document = deepcopy(self.document)
                mutation(document)
                with self.assertRaises(ConfigurationError):
                    ConfiguredPolicy(document)

    def test_ambiguous_and_oversized_json_rejected(self):
        path = self.path / "bad.json"
        for value in ('{"id":1,"id":2}', '{"amount":NaN}', "[" * 2000, " " * 1_048_577):
            path.write_text(value, encoding="utf-8")
            with self.assertRaises(ConfigurationError):
                read_json(path)

    def test_snapshot_is_detached_from_original_document(self):
        version = self.policy.version
        self.document["resources"][0]["attributes"]["status"] = "frozen"
        self.assertEqual(version, self.policy.version)
        self.assertEqual(Outcome.REQUIRE_APPROVAL, self.decision().outcome)
        self.assertNotEqual(version, ConfiguredPolicy(self.document).version)

    def test_scoped_roles_and_workload_intersection(self):
        owner = self.policy.principal("owner")
        self.assertTrue(self.policy.can_create_task(owner, "demo"))
        self.assertFalse(self.policy.can_create_task(owner, "lab"))
        self.assertFalse(self.policy.can_create_task(self.policy.principal("executor"), "demo"))
        self.assertEqual(Outcome.DENY, self.decision(who="reader").outcome)

    def test_claimed_roles_projects_and_tenant_cannot_grant_authority(self):
        principal = replace(
            self.policy.principal("reader"),
            roles=("operator", "approver"),
            project_ids=("demo", "lab"),
        )
        self.assertFalse(self.policy.can_create_task(principal, "demo"))
        self.assertFalse(self.policy.can_review(principal, "demo"))
        outsider = replace(self.policy.principal("owner"), tenant_id="other")
        self.assertFalse(self.policy.project_access(outsider, "demo"))

    def test_cross_project_resource_and_unknown_resource_denied(self):
        self.assertEqual(Outcome.DENY, self.decision(project_id="lab").outcome)
        self.assertEqual(Outcome.DENY, self.decision(resource="order:9999").outcome)

    def test_explicit_deny_overrides_allow_independent_of_order(self):
        self.document["resources"][0]["attributes"]["status"] = "frozen"
        for _ in range(2):
            self.assertEqual("EXPLICIT_DENY", self.decision(ConfiguredPolicy(self.document)).reason)
            self.document["policies"].reverse()

    def test_missing_attribute_fails_closed(self):
        del self.document["resources"][0]["attributes"]["status"]
        self.assertEqual(
            "POLICY_ATTRIBUTE_MISSING", self.decision(ConfiguredPolicy(self.document)).reason
        )

    def test_argument_conditions_require_exact_type(self):
        self.document["policies"][1]["argument_equals"] = {"amount": 1}
        policy = ConfiguredPolicy(self.document)
        self.assertEqual(Outcome.DENY, self.decision(policy, arguments={"amount": True}).outcome)
        self.assertEqual(
            Outcome.REQUIRE_APPROVAL,
            self.decision(policy, arguments={"amount": 1}, units=1).outcome,
        )
        self.assertEqual("POLICY_ATTRIBUTE_MISSING", self.decision(policy, arguments={}).reason)

    def test_matching_rules_combine_restrictively(self):
        self.document["policies"].append(
            {**self.document["policies"][1], "id": "smaller", "max_units": 100}
        )
        self.assertEqual(
            "ACTION_LIMIT_EXCEEDED", self.decision(ConfiguredPolicy(self.document)).reason
        )
        self.document["policies"][-1]["max_units"] = 1000
        self.document["policies"][-1]["required_capabilities"] = ["network-isolated"]
        self.assertEqual(
            "CAPABILITY_UNAVAILABLE", self.decision(ConfiguredPolicy(self.document)).reason
        )

    def test_wrong_approval_group_cannot_approve(self):
        service, people = self.service()
        _, action = self.task_action(service, people)
        with self.assertRaisesRegex(SecurityError, "REVIEWER_REQUIRED"):
            service.decide_approval(
                service.policy.principal("other-reviewer"),
                action["approval"]["id"],
                approve=True,
                expected_version=1,
            )
        service.decide_approval(
            people["reviewer"], action["approval"]["id"], approve=True, expected_version=1
        )
        self.assertEqual(
            "SUCCEEDED", service.execute(people["executor"], action["action_id"])["status"]
        )

    def test_agents_and_service_workloads_cannot_review_even_with_role(self):
        self.document["workloads"][2]["actions"].append("tasks.review")
        self.document["bindings"].append(
            {
                "id": "agent-review",
                "subject": {"kind": "user", "id": "alice"},
                "role_id": "reviewer",
                "scope": {"kind": "project", "id": "demo"},
            }
        )
        policy = ConfiguredPolicy(self.document)
        self.assertFalse(policy.can_review(policy.principal("executor"), "demo"))
        self.document["workloads"][3]["kind"] = "service"
        policy = ConfiguredPolicy(self.document)
        self.assertFalse(policy.can_review(policy.principal("reviewer"), "demo"))

    def test_all_required_reviewer_groups_must_match(self):
        self.document["groups"].append({"id": "security", "members": ["carol"]})
        policy = ConfiguredPolicy(self.document)
        self.assertFalse(
            policy.can_review(
                policy.principal("reviewer"), "demo", ("refund-reviewers", "security")
            )
        )

    def test_current_ancestor_workload_authority_rechecked(self):
        service, people = self.service()
        _, action = self.task_action(service, people)
        # Remove only the parent's workload capability; child user roles remain valid.
        self.document["workloads"][0]["permissions"] = self.document["workloads"][0]["permissions"][
            :1
        ]
        service.policy = ConfiguredPolicy(self.document)
        with self.assertRaisesRegex(SecurityError, "POLICY_DENIED"):
            service.prepare(people["executor"], action["action_id"])

    def test_removed_ancestor_identity_denies_child(self):
        service, people = self.service()
        _, action = self.task_action(service, people)
        self.document["identities"] = [i for i in self.document["identities"] if i["id"] != "owner"]
        service.policy = ConfiguredPolicy(self.document)
        with self.assertRaisesRegex(SecurityError, "GRANT_AUTHORITY_INACTIVE"):
            service.prepare(people["executor"], action["action_id"])

    def test_disabled_user_and_group_removal_revoke_access(self):
        service, people = self.service()
        task, action = self.task_action(service, people)
        for mode in ("disabled", "removed"):
            document = deepcopy(self.document)
            if mode == "disabled":
                document["users"][0]["enabled"] = False
            else:
                document["groups"][0]["members"] = []
            service.policy = ConfiguredPolicy(document)
            with self.assertRaisesRegex(SecurityError, "NOT_FOUND"):
                service.get_task(people["owner"], task["task_id"])
            with self.assertRaises(SecurityError):
                service.execute(people["executor"], action["action_id"])

    def test_policy_change_invalidates_approval_and_prepared_permit(self):
        service, people = self.service()
        _, action = self.task_action(service, people)
        service.decide_approval(
            people["reviewer"], action["approval"]["id"], approve=True, expected_version=1
        )
        prepared = service.prepare(people["executor"], action["action_id"])
        self.document["resources"][0]["attributes"]["currency"] = "EUR"
        service.policy = ConfiguredPolicy(self.document)
        with self.assertRaises(SecurityError):
            service.dispatch(people["executor"], prepared["permit"])
        with self.assertRaisesRegex(SecurityError, "APPROVAL_STALE"):
            service.prepare(people["executor"], action["action_id"])

    def test_cli_validation_explanation_schema_and_error_exit(self):
        for args in (
            ["validate", str(ROOT / "config/enterprise.toml")],
            [
                "explain",
                str(ROOT / "config/enterprise.toml"),
                "--request",
                str(ROOT / "config/refund-request.toml"),
            ],
            ["schema"],
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(0, main(["policy", *args]))
            result = json.loads(output.getvalue())
            if args[0] == "explain":
                self.assertTrue(result["preview_only"])
                self.assertEqual("REQUIRE_APPROVAL", result["outcome"])
        with redirect_stderr(io.StringIO()):
            self.assertEqual(2, main(["policy", "validate", str(self.path / "missing.toml")]))


if __name__ == "__main__":
    unittest.main()
