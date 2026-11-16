import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from abloex import AbloEx, Permission, Policy, Principal, Rule, SecurityError
from abloex.connectors import ExecutionContext
from abloex.models import NoEffectError, digest
from abloex.permits import PermitSigner
from abloex.runners.docker import DockerRunner
from abloex.runners.microvm import MicroVMRunner, RuntimeQualification, detect_microvm_runtimes
from abloex.store import Store

IMAGE = "example.invalid/microvm-runtime@sha256:" + "b" * 64


class MicroVMContractTests(unittest.TestCase):
    def args(self):
        return {"image": IMAGE, "argv": ["/bin/sh", "-c", "uname -a"], "timeout_seconds": 10}

    def test_capabilities_and_runtime_tag(self):
        runner = MicroVMRunner(runtime="kata-qemu", executable="docker")
        self.assertEqual(frozenset(), runner.capabilities)
        for runtime in ("kata-qemu", "runsc"):
            config = {"path": "/usr/bin/" + runtime}
            info = {"ID": "test-daemon", "OSType": "linux", "Runtimes": {runtime: config}}
            qualification = RuntimeQualification(
                runtime, "test-daemon", digest(config), 200, "test-fixture-only"
            )
            runner = MicroVMRunner(
                runtime=runtime, executable="docker", qualification=qualification, clock=lambda: 100
            )
            with patch(
                "abloex.runners.microvm.subprocess.run",
                return_value=SimpleNamespace(stdout=json.dumps(info)),
            ):
                if runtime == "runsc":
                    self.assertIn("application_kernel_isolation", runner.capabilities)
                    self.assertNotIn("hardware_virtualization", runner.capabilities)
                else:
                    self.assertIn("hypervisor_isolation", runner.capabilities)
                info["ID"] = "another-daemon"
                with patch(
                    "abloex.runners.microvm.subprocess.run",
                    return_value=SimpleNamespace(stdout=json.dumps(info)),
                ):
                    self.assertEqual(frozenset(), runner.capabilities)

    def test_ordinary_runtime_and_expired_qualification_rejected(self):
        with self.assertRaisesRegex(SecurityError, "UNSUPPORTED_ISOLATION_RUNTIME"):
            MicroVMRunner(runtime="runc", executable="docker")
        qualification = RuntimeQualification("kata", "test", digest({}), 10, "test-only")
        runner = MicroVMRunner(
            runtime="kata", executable="docker", qualification=qualification, clock=lambda: 11
        )
        with patch("abloex.runners.microvm.subprocess.Popen") as popen:
            with self.assertRaisesRegex(NoEffectError, "RUNTIME_NOT_QUALIFIED"):
                runner.execute(
                    ExecutionContext("t", "p", "t", "a", "o", "image:" + IMAGE, None), self.args()
                )
            popen.assert_not_called()

    def test_command_generation_with_microvm_runtime(self):
        runner = MicroVMRunner(runtime="kata-qemu", executable="docker")
        cmd = runner.command(self.args(), "abloex-vm-test")
        self.assertIn("--runtime=kata-qemu", cmd)
        self.assertIn("--network=none", cmd)
        self.assertIn("--read-only", cmd)
        self.assertIn("--user=65534:65534", cmd)
        self.assertIn("--security-opt=no-new-privileges:true", cmd)

    def test_guest_root_command_generation(self):
        runner = MicroVMRunner(runtime="kata-qemu", executable="docker", allow_guest_root=True)
        args = {**self.args(), "as_root": True}
        cmd = runner.command(args, "abloex-vm-root-test")
        self.assertIn("--runtime=kata-qemu", cmd)
        self.assertIn("--user=0:0", cmd)
        self.assertIn("--security-opt=no-new-privileges:true", cmd)

    def test_as_root_rejected_when_not_allowed(self):
        runner = MicroVMRunner(runtime="kata-qemu", executable="docker", allow_guest_root=False)
        with self.assertRaises(SecurityError):
            runner.validate({**self.args(), "as_root": True})

    def test_missing_runtime_fails_without_host_execution(self):
        with (
            patch("abloex.runners.microvm.shutil.which", return_value=None),
            patch("abloex.runners.microvm.subprocess.Popen") as popen,
        ):
            runner = MicroVMRunner()
            self.assertEqual(frozenset(), runner.capabilities)
            context = ExecutionContext(
                "t", "p", "task", "action", "operation", "image:" + IMAGE, None
            )
            with self.assertRaises(NoEffectError):
                runner.execute(context, self.args())
            popen.assert_not_called()

    def test_policy_requires_hypervisor_isolation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            resource = "image:" + IMAGE
            # Policy explicitly requires hardware/hypervisor virtualization
            policy = Policy(
                (Rule("sandbox.exec", resource, required_capabilities=("hypervisor_isolation",)),)
            )
            docker_runner = DockerRunner(executable="docker")
            microvm_runner = MicroVMRunner(runtime="kata", executable="docker")
            # Replace tool_id to test policy matching against sandbox.exec
            microvm_runner.tool_id = "sandbox.exec"

            store = Store(path / "state.sqlite")
            signer = PermitSigner.load_or_create(path / "signing.key")

            # With standard DockerRunner: CAPABILITY_UNAVAILABLE
            service_docker = AbloEx(store, policy, signer, [docker_runner])
            owner = Principal("t", "alice", "cli")
            task = service_docker.create_task(
                owner, "default", "HW VM test", [Permission("sandbox.exec", resource)]
            )
            with self.assertRaises(SecurityError) as err:
                service_docker.propose(
                    owner,
                    task["task_id"],
                    task["grant_id"],
                    "sandbox.exec",
                    resource,
                    self.args(),
                    idempotency_key="docker-fail",
                )
            self.assertEqual("CAPABILITY_UNAVAILABLE", err.exception.code)

            # Merely naming a MicroVM runtime is not qualification.
            service_vm = AbloEx(store, policy, signer, [microvm_runner])
            with self.assertRaisesRegex(SecurityError, "CAPABILITY_UNAVAILABLE"):
                service_vm.propose(
                    owner,
                    task["task_id"],
                    task["grant_id"],
                    "sandbox.exec",
                    resource,
                    self.args(),
                    idempotency_key="vm-unqualified",
                )

    def test_detect_microvm_runtimes_function(self):
        with patch(
            "abloex.runners.microvm.shutil.which",
            side_effect=lambda x: f"/usr/bin/{x}" if x in ("kata-runtime", "runsc") else None,
        ):
            detected = detect_microvm_runtimes(docker_executable=None)
            self.assertIn("kata-runtime", detected)
            self.assertIn("runsc", detected)


if __name__ == "__main__":
    unittest.main()
