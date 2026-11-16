"""Qualified OCI runtimes. gVisor application-kernel isolation is not a hardware VM."""

import json
import os
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from uuid import uuid4

from ..connectors import Connector
from ..models import NoEffectError, SecurityError, digest, identifier, integer
from .docker import PINNED_IMAGE

BASE_CAPABILITIES = frozenset(
    {
        "filesystem_isolation",
        "network_isolation",
        "resource_limits",
    }
)

# Known OCI MicroVM/hypervisor runtimes
KNOWN_MICROVM_RUNTIMES = frozenset(
    {
        "kata",
        "kata-qemu",
        "kata-clh",
        "kata-fc",
        "runsc",  # gVisor application kernel
    }
)


@dataclass(frozen=True)
class RuntimeQualification:
    """Trusted operator's qualification record, bound to daemon/config and expiry.

    This is an explicit deployment attestation after runtime tests, not automatic
    proof of isolation. Keep it out of model arguments and protect its source.
    """

    runtime: str
    daemon_id: str
    runtime_digest: str
    expires_at: int
    evidence: str

    def __post_init__(self):
        if self.runtime not in KNOWN_MICROVM_RUNTIMES:
            raise ValueError("Unsupported qualified runtime")
        for value in (self.daemon_id, self.runtime_digest, self.evidence):
            identifier(value)
        if not re.fullmatch(r"[a-f0-9]{64}", self.runtime_digest):
            raise ValueError("runtime_digest must be SHA-256 of daemon runtime configuration")
        integer(self.expires_at, "qualification expiry", 1)


def detect_microvm_runtimes(docker_executable: str | None = None) -> list[str]:
    """Discover candidates only. Installed binaries are not qualification evidence."""
    executable = docker_executable or shutil.which("docker")
    detected = []
    # Check standalone binaries
    for binary in ("kata-runtime", "kata-ctl", "firecracker", "runsc"):
        if shutil.which(binary):
            detected.append(binary)
    if not executable:
        return detected
    try:
        res = subprocess.run(
            [executable, "info", "--format", "{{json .Runtimes}}"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            runtimes = json.loads(res.stdout.strip())
            if isinstance(runtimes, dict):
                for name in runtimes:
                    if name in KNOWN_MICROVM_RUNTIMES:
                        if name not in detected:
                            detected.append(name)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return detected


class MicroVMRunner(Connector):
    """Execute only using a registered, explicitly qualified runtime.

    Kata profiles may advertise hardware isolation after qualification. runsc
    advertises application-kernel isolation only. No fallback to ordinary OCI.
    """

    tool_id = "microvm.exec"
    version = "2"

    def __init__(
        self,
        runtime: str = "kata-qemu",
        executable: str | None = None,
        allow_guest_root: bool = False,
        qualification: RuntimeQualification | None = None,
        clock=time.time,
    ):
        if runtime not in KNOWN_MICROVM_RUNTIMES:
            raise SecurityError("UNSUPPORTED_ISOLATION_RUNTIME")
        if type(allow_guest_root) is not bool:
            raise SecurityError("INVALID_ARGUMENTS")
        if allow_guest_root and runtime == "runsc":
            raise SecurityError("GUEST_ROOT_REQUIRES_HARDWARE_VM")
        self.runtime = runtime
        self.executable = executable or shutil.which("docker")
        self.allow_guest_root = allow_guest_root
        self.qualification, self.clock = qualification, clock

    @property
    def capabilities(self):
        try:
            self._runtime_info()
        except NoEffectError:
            return frozenset()
        base = set(BASE_CAPABILITIES)
        if self.runtime == "runsc":
            base.add("application_kernel_isolation")
        else:
            base.update(("hardware_virtualization", "hypervisor_isolation"))
        if self.allow_guest_root:
            base.add("guest_root")
        return frozenset(base)

    def validate(self, arguments):
        if not isinstance(arguments, dict):
            raise SecurityError("INVALID_ARGUMENTS")
        allowed_keys = {"image", "argv", "timeout_seconds"}
        if "as_root" in arguments and type(arguments["as_root"]) is not bool:
            raise SecurityError("INVALID_ARGUMENTS")
        if self.allow_guest_root:
            allowed_keys.add("as_root")
        elif "as_root" in arguments and not arguments["as_root"]:
            allowed_keys.add("as_root")
        if not set(arguments).issubset(allowed_keys) or not {
            "image",
            "argv",
            "timeout_seconds",
        }.issubset(arguments):
            raise SecurityError("INVALID_ARGUMENTS")
        image, argv = arguments["image"], arguments["argv"]
        if not isinstance(image, str) or len(image) > 240 or not PINNED_IMAGE.fullmatch(image):
            raise SecurityError("PINNED_IMAGE_REQUIRED")
        if (
            not isinstance(argv, list)
            or not 1 <= len(argv) <= 128
            or any(not isinstance(arg, str) or "\x00" in arg or len(arg) > 4096 for arg in argv)
            or not argv[0]
            or argv[0].startswith("-")
        ):
            raise SecurityError("INVALID_ARGUMENTS")
        integer(arguments["timeout_seconds"], "timeout_seconds", 1, 300)
        res = {"image": image, "argv": list(argv), "timeout_seconds": arguments["timeout_seconds"]}
        if self.allow_guest_root:
            res["as_root"] = arguments.get("as_root", False)
        return res

    @staticmethod
    def _client_environment():
        allowed = {
            "PATH",
            "SYSTEMROOT",
            "WINDIR",
            "TEMP",
            "TMP",
            "HOME",
            "USERPROFILE",
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "DOCKER_CONFIG",
            "DOCKER_CERT_PATH",
            "DOCKER_TLS_VERIFY",
        }
        return {key: value for key, value in os.environ.items() if key.upper() in allowed}

    def _runtime_info(self):
        if not self.executable:
            raise NoEffectError("MICROVM_DOCKER_UNAVAILABLE")
        qualification = self.qualification
        if (
            qualification is None
            or qualification.runtime != self.runtime
            or qualification.expires_at <= self.clock()
        ):
            raise NoEffectError("RUNTIME_NOT_QUALIFIED")
        try:
            result = subprocess.run(
                [self.executable, "info", "--format", "{{json .}}"],
                capture_output=True,
                timeout=10,
                env=self._client_environment(),
                check=True,
            )
            info = json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, ValueError):
            raise NoEffectError("MICROVM_DOCKER_UNAVAILABLE") from None
        if not isinstance(info, dict) or info.get("OSType") != "linux":
            raise NoEffectError("MICROVM_LINUX_REQUIRED")
        runtimes = info.get("Runtimes", {})
        if not isinstance(runtimes, dict) or self.runtime not in runtimes:
            raise NoEffectError("MICROVM_RUNTIME_UNAVAILABLE")
        if (
            info.get("ID") != qualification.daemon_id
            or digest(runtimes[self.runtime]) != qualification.runtime_digest
        ):
            raise NoEffectError("RUNTIME_QUALIFICATION_MISMATCH")
        return info

    def command(self, arguments, name):
        validated = self.validate(arguments)
        if not self.executable:
            raise NoEffectError("MICROVM_DOCKER_UNAVAILABLE")
        argv = validated["argv"]
        user_flag = "--user=0:0" if validated.get("as_root") else "--user=65534:65534"
        cmd = [
            self.executable,
            "run",
            "--rm",
            f"--runtime={self.runtime}",
            "--pull=never",
            "--name",
            name,
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            user_flag,
            "--pids-limit=128",
            "--memory=512m",
            "--memory-swap=512m",
            "--cpus=1",
            "--ulimit=nofile=256:256",
            "--log-driver=none",
            "--init",
            "--tmpfs=/tmp:rw,noexec,nosuid,size=64m",
            "--workdir=/tmp",
            "--env=HOME=/tmp",
            "--entrypoint",
            argv[0],
            validated["image"],
            *argv[1:],
        ]
        cmd.insert(cmd.index(user_flag), "--security-opt=no-new-privileges:true")
        return cmd

    def execute(self, context, arguments):
        validated = self.validate(arguments)
        if context.resource != "image:" + validated["image"]:
            raise NoEffectError("IMAGE_RESOURCE_MISMATCH")
        self._runtime_info()
        name = "abloex-vm-" + uuid4().hex
        environment = self._client_environment()
        output, exceeded = bytearray(), threading.Event()
        proc = None
        reader = None
        try:
            proc = subprocess.Popen(
                self.command(arguments, name),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=environment,
            )

            def drain():
                while chunk := proc.stdout.read(4096):
                    remaining = max(0, 65536 - len(output))
                    output.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        exceeded.set()

            reader = threading.Thread(target=drain, daemon=True)
            reader.start()
            deadline = time.monotonic() + validated["timeout_seconds"]
            while proc.poll() is None:
                if exceeded.is_set() or time.monotonic() >= deadline:
                    raise TimeoutError("MicroVM timeout or output limit exceeded")
                time.sleep(0.02)
            reader.join(timeout=2)
            if reader.is_alive() or exceeded.is_set():
                raise TimeoutError("MicroVM output did not finish within bounds")
            return {
                "exit_code": proc.returncode,
                "output": output.decode("utf-8", errors="replace"),
                "isolation": "microvm-hardware-virtualized",
                "hypervisor_runtime": self.runtime,
                "guest_kernel": "independent-vm-kernel",
                "as_root": validated.get("as_root", False),
                "network": "none",
            }
        finally:
            try:
                subprocess.run(
                    [self.executable, "rm", "--force", name],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    env=environment,
                    check=False,
                )
            finally:
                if proc is not None:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait(timeout=5)
                    if reader:
                        reader.join(timeout=2)
                    if proc.stdout:
                        proc.stdout.close()
