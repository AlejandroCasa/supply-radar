"""Kubernetes manifest hardening and OPA/Rego policy contract tests.

Structural invariants of ``k8s/`` are asserted in pure Python (always run).
The Rego policies are additionally exercised against hostile fixtures through
the local ``conftest`` binary when it is on PATH (CI installs it pinned).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
K8S = ROOT / "k8s"
K8S_POLICY = ROOT / "policy" / "k8s.rego"
DOCKER_POLICY = ROOT / "policy" / "docker.rego"
# Expected emptyDir mount path in the manifest (asserted, never written to).
TMP_MOUNT = "/tmp"  # noqa: S108
CONFTEST = shutil.which("conftest")
needs_conftest = pytest.mark.skipif(CONFTEST is None, reason="conftest not on PATH")


def documents() -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    for path in sorted(K8S.glob("*.yaml")):
        docs.extend(d for d in yaml.safe_load_all(path.read_text("utf-8")) if d)
    return docs


def by_kind(kind: str) -> list[dict[str, Any]]:
    return [doc for doc in documents() if doc["kind"] == kind]


def deployment() -> dict[str, Any]:
    (deploy,) = by_kind("Deployment")
    return deploy


def test_deployment_pod_is_non_root_and_tokenless() -> None:
    deploy = deployment()
    assert deploy["metadata"]["name"] == "supply-radar"
    assert deploy["spec"]["replicas"] == 1
    pod = deploy["spec"]["template"]["spec"]
    assert pod["automountServiceAccountToken"] is False
    assert pod["securityContext"] == {
        "runAsNonRoot": True,
        "runAsUser": 10001,
        "runAsGroup": 10001,
        "fsGroup": 10001,
        "seccompProfile": {"type": "RuntimeDefault"},
    }


def test_container_is_locked_down_with_probes_and_tmp_volume() -> None:
    pod = deployment()["spec"]["template"]["spec"]
    (container,) = pod["containers"]
    assert container["name"] == "supply-radar"
    assert not container["image"].endswith(":latest")
    assert container["imagePullPolicy"] == "IfNotPresent"
    assert container["ports"][0]["containerPort"] == 8082
    env = {item["name"]: item["value"] for item in container["env"]}
    assert env == {
        "SUPPLY_DB_PATH": f"{TMP_MOUNT}/supply_radar.db",
        "SUPPLY_ENV": "production",
    }
    security = container["securityContext"]
    assert security["allowPrivilegeEscalation"] is False
    assert security["readOnlyRootFilesystem"] is True
    assert security["capabilities"] == {"drop": ["ALL"]}
    for bound in ("requests", "limits"):
        assert {"cpu", "memory"} <= set(container["resources"][bound])
    for probe in ("livenessProbe", "readinessProbe"):
        assert container[probe]["httpGet"] == {"path": "/healthz", "port": 8082}
    assert container["volumeMounts"] == [{"name": "tmp", "mountPath": TMP_MOUNT}]
    assert pod["volumes"][0]["emptyDir"]


def test_service_is_cluster_internal_on_8082() -> None:
    (service,) = by_kind("Service")
    assert service["spec"]["type"] == "ClusterIP"
    assert service["spec"]["ports"] == [
        {"name": "http", "port": 8082, "targetPort": "http", "protocol": "TCP"}
    ]


def test_network_policies_deny_all_and_allow_only_http_ingress() -> None:
    policies = {
        doc["metadata"]["name"]: doc["spec"] for doc in by_kind("NetworkPolicy")
    }
    assert set(policies) == {"default-deny-all", "supply-radar-allow-http"}
    deny = policies["default-deny-all"]
    assert deny["podSelector"] == {}
    assert set(deny["policyTypes"]) == {"Ingress", "Egress"}
    assert "ingress" not in deny
    assert "egress" not in deny
    allow = policies["supply-radar-allow-http"]
    assert allow["policyTypes"] == ["Ingress"]
    assert allow["ingress"] == [{"ports": [{"protocol": "TCP", "port": 8082}]}]
    assert "egress" not in allow


def conftest(target: Path, policy: Path, *extra: str) -> tuple[int, str]:
    assert CONFTEST is not None
    result = subprocess.run(  # noqa: S603 - fixed argv, absolute binary path
        [CONFTEST, "test", str(target), "--policy", str(policy), *extra],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    return result.returncode, result.stdout + result.stderr


@needs_conftest
def test_k8s_policy_accepts_the_shipped_manifests() -> None:
    code, out = conftest(K8S, K8S_POLICY)
    assert code == 0, out


def _insecure_pod() -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "bad"},
        "spec": {
            "securityContext": {"runAsUser": 0},
            "containers": [
                {
                    "name": "app",
                    "image": "registry:5000/app:latest",
                    "securityContext": {"privileged": True},
                }
            ],
        },
    }


@needs_conftest
def test_k8s_policy_denies_every_hardening_violation(tmp_path: Path) -> None:
    manifest = tmp_path / "pod.json"
    manifest.write_text(json.dumps(_insecure_pod()), encoding="utf-8")
    code, out = conftest(manifest, K8S_POLICY)
    assert code == 1
    for fragment in (
        "runAsNonRoot: true",
        "must not run as UID 0",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "must not be privileged",
        "drop ALL capabilities",
        "resources.limits.cpu",
        "resources.limits.memory",
        "livenessProbe",
        "readinessProbe",
        "non-latest tag or @sha256: digest",
    ):
        assert fragment in out, fragment


@needs_conftest
def test_k8s_policy_covers_cronjob_and_rejects_untagged_images(
    tmp_path: Path,
) -> None:
    pod = _insecure_pod()["spec"]
    pod["containers"][0]["image"] = "registry:5000/app"
    cronjob = {
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {"name": "nightly"},
        "spec": {"jobTemplate": {"spec": {"template": {"spec": pod}}}},
    }
    manifest = tmp_path / "cronjob.json"
    manifest.write_text(json.dumps(cronjob), encoding="utf-8")
    code, out = conftest(manifest, K8S_POLICY)
    assert code == 1
    assert "CronJob/nightly" in out
    assert "image 'registry:5000/app'" in out


@needs_conftest
def test_docker_policy_requires_digest_pinned_base_images(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM python:3.12-slim AS build\n"
        "FROM build AS stage\n"
        "FROM scratch\n"
        "USER 10001\n"
        'HEALTHCHECK CMD ["true"]\n',
        encoding="utf-8",
    )
    code, out = conftest(dockerfile, DOCKER_POLICY, "--parser", "dockerfile")
    assert code == 1
    assert "immutable '@sha256:' digest: 'python:3.12-slim'" in out
    assert "'build'" not in out
    assert "'scratch'" not in out


@needs_conftest
def test_docker_policy_accepts_the_shipped_dockerfile() -> None:
    code, out = conftest(ROOT / "Dockerfile", DOCKER_POLICY)
    assert code == 0, out
