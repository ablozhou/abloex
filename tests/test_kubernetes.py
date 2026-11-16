"""Opt-in local-cluster qualification; creates and removes one private namespace."""

import json
import os
import shutil
import subprocess
import time
import unittest
from urllib.parse import urlparse
from uuid import uuid4

from abloex.runners.docker import PINNED_IMAGE


@unittest.skipUnless(
    shutil.which("kubectl")
    and os.environ.get("ABLOEX_K8S_CONTEXT")
    and os.environ.get("ABLOEX_TEST_IMAGE"),
    "Local Kubernetes qualification requires explicit context and pinned test image",
)
class KubernetesIntegrationTests(unittest.TestCase):
    def kubectl(self, *args, document=None, check=True, timeout=30):
        result = subprocess.run(
            [shutil.which("kubectl"), "--context", self.context, "--request-timeout=10s", *args],
            input=json.dumps(document) if document else None,
            text=True,
            capture_output=True,
            timeout=timeout,
        )
        if check:
            self.assertEqual(0, result.returncode, result.stderr)
        return result

    def setUp(self):
        self.context = os.environ["ABLOEX_K8S_CONTEXT"]
        self.image = os.environ["ABLOEX_TEST_IMAGE"]
        self.assertIsNotNone(PINNED_IMAGE.fullmatch(self.image))
        endpoint = self.kubectl(
            "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"
        ).stdout
        self.assertIn(
            urlparse(endpoint).hostname,
            {"127.0.0.1", "localhost", "::1", "kubernetes.docker.internal"},
            "This test is restricted to a local development cluster",
        )
        self.namespace = "abloex-qualification-" + uuid4().hex[:12]
        self.marker = uuid4().hex
        namespace = {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": self.namespace,
                "labels": {
                    "abloex.test/run": self.marker,
                    "pod-security.kubernetes.io/enforce": "restricted",
                },
            },
        }
        created = json.loads(
            self.kubectl("create", "-f", "-", "-o", "json", document=namespace).stdout
        )
        self.namespace_uid = created["metadata"]["uid"]
        self.addCleanup(self.cleanup_namespace)

    def cleanup_namespace(self):
        current = json.loads(self.kubectl("get", "namespace", self.namespace, "-o", "json").stdout)
        self.assertEqual(self.namespace_uid, current["metadata"]["uid"])
        self.assertEqual(self.marker, current["metadata"]["labels"]["abloex.test/run"])
        self.kubectl(
            "delete", "namespace", self.namespace, "--wait=true", "--timeout=45s", timeout=55
        )

    def pod(self, name, command):
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": self.namespace, "labels": {"app": name}},
            "spec": {
                "automountServiceAccountToken": False,
                "restartPolicy": "Never",
                "terminationGracePeriodSeconds": 1,
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 65534,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [
                    {
                        "name": name,
                        "image": self.image,
                        "imagePullPolicy": "IfNotPresent",
                        "command": command,
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "resources": {
                            "requests": {"cpu": "10m", "memory": "8Mi"},
                            "limits": {"cpu": "100m", "memory": "32Mi"},
                        },
                    }
                ],
            },
        }

    def test_default_deny_then_explicit_allow(self):
        response = (
            "HTTP/1.1 200 OK\\r\\nContent-Length: 7\\r\\nConnection: close\\r\\n\\r\\nserver\\n"
        )
        server_command = [
            "/bin/sh",
            "-c",
            "while true; do printf '" + response + "' | nc -l -p 8080 -w 2; done",
        ]
        self.kubectl("create", "-f", "-", document=self.pod("server", server_command))
        self.kubectl("create", "-f", "-", document=self.pod("client", ["sleep", "300"]))
        self.kubectl(
            "wait",
            "--for=condition=Ready",
            "pod",
            "--all",
            "-n",
            self.namespace,
            "--timeout=60s",
            timeout=70,
        )
        server_ip = self.kubectl(
            "get", "pod", "server", "-n", self.namespace, "-o", "jsonpath={.status.podIP}"
        ).stdout

        def request():
            return self.kubectl(
                "exec",
                "-n",
                self.namespace,
                "client",
                "--",
                "wget",
                "-T",
                "2",
                "-qO-",
                "http://" + server_ip + ":8080/etc/hostname",
                check=False,
                timeout=15,
            )

        baseline = request()
        self.assertEqual(0, baseline.returncode, baseline.stderr)
        self.assertIn("server", baseline.stdout)
        deny = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "deny-client-egress", "namespace": self.namespace},
            "spec": {
                "podSelector": {"matchLabels": {"app": "client"}},
                "policyTypes": ["Egress"],
                "egress": [],
            },
        }
        self.kubectl("create", "-f", "-", document=deny)
        deadline = time.monotonic() + 20
        while True:
            result = request()
            if result.returncode:
                # Distinguish a blocked HTTP request from a broken kubectl/API connection.
                self.assertIn("wget:", result.stderr)
                self.assertIn("command terminated", result.stderr)
                break
            self.assertLess(
                time.monotonic(), deadline, "NetworkPolicy did not deny a fresh connection"
            )
            time.sleep(0.5)
        allow = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "allow-only-server", "namespace": self.namespace},
            "spec": {
                "podSelector": {"matchLabels": {"app": "client"}},
                "policyTypes": ["Egress"],
                "egress": [
                    {
                        "to": [{"podSelector": {"matchLabels": {"app": "server"}}}],
                        "ports": [{"protocol": "TCP", "port": 8080}],
                    }
                ],
            },
        }
        self.kubectl("create", "-f", "-", document=allow)
        deadline = time.monotonic() + 20
        while True:
            result = request()
            if result.returncode == 0:
                self.assertIn("server", result.stdout)
                break
            self.assertLess(
                time.monotonic(), deadline, "Explicit allow did not restore connectivity"
            )
            time.sleep(0.5)
