"""Bounded, networkless Docker execution with no host-mounted workspace."""

import json
import os
import re
import shutil
import subprocess
import threading
import time
from uuid import uuid4

from ..connectors import Connector
from ..models import NoEffectError, SecurityError, integer

PINNED_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[a-f0-9]{64}\Z")
CAPABILITIES = frozenset({"filesystem_isolation", "network_isolation", "resource_limits"})


class DockerRunner(Connector):
    tool_id = "sandbox.exec"
    version = "1"

    def __init__(self, executable: str | None = None):
        self.executable = executable or shutil.which("docker")

    @property
    def capabilities(self):
        # Runtime health is checked again before creating any container.
        return CAPABILITIES if self.executable else frozenset()

    def validate(self, arguments):
        if not isinstance(arguments, dict) or set(arguments) != {
            "image",
            "argv",
            "timeout_seconds",
        }:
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
        integer(arguments["timeout_seconds"], "timeout_seconds", 1, 120)
        return {"image": image, "argv": list(argv), "timeout_seconds": arguments["timeout_seconds"]}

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
            raise NoEffectError("DOCKER_UNAVAILABLE")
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
            raise NoEffectError("DOCKER_UNAVAILABLE") from None
        if (
            info.get("OSType") != "linux"
            or str(info.get("CgroupVersion")) not in {"1", "2"}
            or not any("name=seccomp" in item for item in info.get("SecurityOptions", []))
        ):
            raise NoEffectError("DOCKER_CAPABILITIES_UNAVAILABLE")
        return info

    def command(self, arguments, name):
        arguments = self.validate(arguments)
        if not self.executable:
            raise NoEffectError("DOCKER_UNAVAILABLE")
        argv = arguments["argv"]
        return [
            self.executable,
            "run",
            "--rm",
            "--pull=never",
            "--name",
            name,
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user=65534:65534",
            "--pids-limit=64",
            "--memory=256m",
            "--memory-swap=256m",
            "--cpus=1",
            "--ulimit=nofile=256:256",
            "--log-driver=none",
            "--init",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
            "--workdir=/tmp",
            "--env=HOME=/tmp",
            "--entrypoint",
            argv[0],
            arguments["image"],
            *argv[1:],
        ]

    def execute(self, context, arguments):
        arguments = self.validate(arguments)
        if context.resource != "image:" + arguments["image"]:
            raise NoEffectError("IMAGE_RESOURCE_MISMATCH")
        self._runtime_info()
        name = "abloex-" + uuid4().hex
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
            deadline = time.monotonic() + arguments["timeout_seconds"]
            while proc.poll() is None:
                if exceeded.is_set() or time.monotonic() >= deadline:
                    raise TimeoutError("Runner timeout or output limit exceeded")
                time.sleep(0.02)
            reader.join(timeout=2)
            if reader.is_alive() or exceeded.is_set():
                raise TimeoutError("Runner output did not finish within bounds")
            return {
                "exit_code": proc.returncode,
                "output": output.decode("utf-8", errors="replace"),
                "isolation": "docker-shared-kernel",
                "network": "none",
            }
        finally:
            # Kill the uniquely named container as well as the local Docker client.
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
