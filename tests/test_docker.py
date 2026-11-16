import os
import shutil
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from abloex.connectors import ExecutionContext
from abloex.models import NoEffectError, SecurityError
from abloex.runners.docker import DockerRunner

IMAGE = "example.invalid/runtime@sha256:" + "a" * 64


class DockerContractTests(unittest.TestCase):
    def args(self):
        return {"image": IMAGE, "argv": ["/bin/sh", "-c", "echo test"], "timeout_seconds": 5}

    def test_hardened_command_and_no_mounts(self):
        runner = DockerRunner(executable="docker")
        command = runner.command(self.args(), "abloex-test")
        for flag in (
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--user=65534:65534",
            "--security-opt=no-new-privileges:true",
            "--pids-limit=64",
            "--pull=never",
        ):
            self.assertIn(flag, command)
        self.assertNotIn("--privileged", command)
        self.assertNotIn("--mount", command)
        self.assertNotIn("-v", command)
        self.assertEqual(["-c", "echo test"], command[-2:])

    def test_missing_runtime_fails_without_host_execution(self):
        with (
            patch("abloex.runners.docker.shutil.which", return_value=None),
            patch("abloex.runners.docker.subprocess.Popen") as popen,
        ):
            runner = DockerRunner()
            self.assertEqual(frozenset(), runner.capabilities)
            context = ExecutionContext(
                "t", "p", "task", "action", "operation", "image:" + IMAGE, None
            )
            with self.assertRaises(NoEffectError):
                runner.execute(context, self.args())
            popen.assert_not_called()

    def test_image_version_and_argument_limits(self):
        runner = DockerRunner(executable="docker")
        for image in ("python:latest", "--privileged", "repo@sha256:bad"):
            with self.assertRaises(SecurityError):
                runner.validate({**self.args(), "image": image})
        with self.assertRaises(SecurityError):
            runner.validate({**self.args(), "timeout_seconds": True})
        with self.assertRaises(SecurityError):
            runner.validate({**self.args(), "argv": ["/bin/sh\x00"]})

    def test_resource_cannot_authorize_another_image(self):
        runner = DockerRunner(executable="docker")
        context = ExecutionContext("t", "p", "task", "action", "operation", "image:other", None)
        with self.assertRaises(NoEffectError) as error:
            runner.execute(context, self.args())
        self.assertEqual("IMAGE_RESOURCE_MISMATCH", error.exception.code)

    def test_host_secret_environment_not_forwarded(self):
        with patch.dict(
            os.environ, {"OPENAI_API_KEY": "secret", "AWS_SECRET_ACCESS_KEY": "secret"}
        ):
            environment = DockerRunner._client_environment()
            self.assertNotIn("OPENAI_API_KEY", environment)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", environment)


@unittest.skipUnless(
    shutil.which("docker") and os.environ.get("ABLOEX_TEST_IMAGE"),
    "Real Docker qualification requires Docker and a preloaded pinned ABLOEX_TEST_IMAGE",
)
class DockerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.image = os.environ["ABLOEX_TEST_IMAGE"]
        self.context = ExecutionContext(
            "t", "p", "task", "action", "operation", "image:" + self.image, None
        )
        self.names = []
        names = self.names

        class ObservedRunner(DockerRunner):
            def command(inner, arguments, name):
                names.append(name)
                return super().command(arguments, name)

        self.runner = ObservedRunner()

    def tearDown(self):
        for name in self.names:
            result = subprocess.run(
                [self.runner.executable, "container", "inspect", name],
                capture_output=True,
                timeout=10,
            )
            self.assertNotEqual(0, result.returncode, "Test container was not removed: " + name)
            self.assertIn("No such", result.stderr.decode(errors="replace"))

    def run_script(self, script, timeout=10):
        return self.runner.execute(
            self.context,
            {"image": self.image, "argv": ["/bin/sh", "-c", script], "timeout_seconds": timeout},
        )

    def test_real_networkless_readonly_nonroot_container(self):
        # A preloaded Linux image with /bin/sh, id and touch is required. No image is pulled.
        script = """set -eu
test "$(id -u)" = 65534
awk '$2 == "/" && $4 ~ /(^|,)ro(,|$)/ { found=1 } END { exit !found }' /proc/mounts
! touch /abloex-write-test
test ! -e /var/run/docker.sock
test ! -e /host
printf '#!/bin/sh\nexit 0\n' > /tmp/abloex-noexec
chmod +x /tmp/abloex-noexec
! /tmp/abloex-noexec
echo isolation-check-passed
"""
        result = self.run_script(script)
        self.assertEqual(0, result["exit_code"])
        self.assertIn("isolation-check-passed", result["output"])

    def test_real_network_namespace_and_denied_connection(self):
        result = self.run_script("""set -eu
test "$(ls /sys/class/net)" = lo
test "$(wc -l < /proc/net/route)" -eq 1
! wget -T 2 -q -O /dev/null http://198.51.100.1
echo network-denied
""")
        self.assertEqual(0, result["exit_code"], result["output"])
        self.assertIn("network-denied", result["output"])

    def test_real_cgroup_and_privilege_constraints(self):
        # These resource assertions qualify cgroup v2; v1 needs its own platform tests.
        result = self.run_script("""set -eu
test "$(cat /sys/fs/cgroup/memory.max)" = 268435456
test "$(cat /sys/fs/cgroup/pids.max)" = 64
test "$(cat /sys/fs/cgroup/cpu.max)" = '100000 100000'
grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
grep -Eq '^Seccomp:[[:space:]]+2$' /proc/self/status
echo limits-enforced
""")
        self.assertEqual(0, result["exit_code"], result["output"])
        self.assertIn("limits-enforced", result["output"])

    def test_timeout_removes_real_container(self):
        with self.assertRaises(TimeoutError):
            self.run_script("sleep 30", timeout=1)

    def test_output_limit_removes_real_container(self):
        with self.assertRaises(TimeoutError):
            self.run_script("yes abloex-output-limit", timeout=10)

    def test_approval_to_real_container_execution(self):
        from abloex import AbloEx, Permission, Policy, Principal, Rule
        from abloex.permits import PermitSigner
        from abloex.store import Store

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            resource = "image:" + self.image
            policy = Policy(
                (
                    Rule(
                        "sandbox.exec",
                        resource,
                        approval_required=True,
                        required_capabilities=(
                            "filesystem_isolation",
                            "network_isolation",
                            "resource_limits",
                        ),
                    ),
                )
            )
            service = AbloEx(
                Store(path / "state.sqlite"),
                policy,
                PermitSigner.load_or_create(path / "signing.key"),
                [self.runner],
            )
            owner = Principal("t", "owner", "console")
            reviewer = Principal("t", "reviewer", "console", roles=("approver",))
            task = service.create_task(
                owner,
                "default",
                "Real isolated execution",
                [Permission("sandbox.exec", resource)],
                max_units=0,
            )
            action = service.propose(
                owner,
                task["task_id"],
                task["grant_id"],
                "sandbox.exec",
                resource,
                {
                    "image": self.image,
                    "argv": ["/bin/sh", "-c", "echo approved-container"],
                    "timeout_seconds": 10,
                },
                idempotency_key="container-once",
            )
            with self.assertRaises(SecurityError) as denied:
                service.execute(owner, action["action_id"])
            self.assertEqual("APPROVAL_REQUIRED", denied.exception.code)
            self.assertEqual([], self.names)
            service.decide_approval(
                reviewer, action["approval"]["id"], approve=True, expected_version=1
            )
            result = service.execute(owner, action["action_id"])
            self.assertEqual("SUCCEEDED", result["status"], result)
            self.assertEqual(0, result["result"]["exit_code"])
            self.assertIn("approved-container", result["result"]["output"])
            self.assertEqual(result, service.execute(owner, action["action_id"]))
            self.assertEqual(1, len(self.names))
