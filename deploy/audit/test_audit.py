"""Local render and report lifecycle tests. No kubeconfig required."""

import hashlib
import json
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import yaml

import reconcile as audit

CHART = Path(__file__).resolve().parents[1] / "helm/kaaval-audit"


def render(*args, namespace="audit-lab"):
    return subprocess.run(
        ["helm", "template", "trial", str(CHART), "-n", namespace, *args],
        text=True,
        capture_output=True,
    )


class ChartTests(unittest.TestCase):
    def manifests(self, *args):
        result = render(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return list(yaml.safe_load_all(result.stdout))

    def test_read_only(self):
        docs = self.manifests()
        resources = {doc["kind"]: doc for doc in docs}
        role = resources["ClusterRole"]
        self.assertEqual(
            {r for rule in role["rules"] for r in rule["resources"]},
            {
                "roles",
                "rolebindings",
                "clusterroles",
                "clusterrolebindings",
                "pods",
                "serviceaccounts",
            },
        )
        self.assertTrue(all(rule["verbs"] == ["list"] for rule in role["rules"]))
        self.assertEqual(
            resources["ClusterRoleBinding"]["subjects"],
            [
                {
                    "name": "trial-audit",
                    "namespace": "audit-lab",
                    "kind": "ServiceAccount",
                }
            ],
        )
        self.assertFalse(resources["ServiceAccount"]["automountServiceAccountToken"])
        job = resources["CronJob"]["spec"]
        self.assertIs(job["suspend"], True)
        spec = job["jobTemplate"]["spec"]["template"]["spec"]
        self.assertEqual(spec["serviceAccountName"], "trial-audit")
        (container,) = spec["containers"]
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertIn("@sha256:", container["image"])
        self.assertIn("/dev/termination-log", container["args"][0])
        subprocess.run(["sh", "-n"], input=container["args"][0], text=True, check=True)

    def test_cilium(self):
        for dns in (False, True):
            docs = self.manifests("--set", f"network.allowDNS={str(dns).lower()}")
            base, allow = [
                o["spec"] for o in docs if o["kind"] == "CiliumNetworkPolicy"
            ]
            self.assertEqual(
                base, {"endpointSelector": {}, "ingress": [{}], "egress": [{}]}
            )
            labels = allow["endpointSelector"]["matchLabels"]
            self.assertEqual(
                labels["io.cilium.k8s.policy.serviceaccount"], "trial-audit"
            )
            self.assertEqual(len(allow["egress"]), 1 + dns)
            self.assertEqual(allow["egress"][0]["toEntities"], ["kube-apiserver"])
            self.assertNotIn("ipBlock", str(allow))
            if dns:
                self.assertEqual(
                    len(allow["egress"][1]["toEndpoints"][0]["matchLabels"]), 2
                )

    def test_standard(self):
        docs = self.manifests(
            "--set",
            "network.mode=standard,network.allowDNS=true,network.apiServers[0].cidr=192.0.2.9/32,network.apiServers[0].port=6443,network.apiServers[1].cidr=2001:db8::1/128,network.apiServers[1].port=443",
        )
        base, allow = [o["spec"] for o in docs if o["kind"] == "NetworkPolicy"]
        self.assertEqual(
            base, {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}
        )
        a, b, dns = allow["egress"]
        self.assertEqual(a["ports"][0]["port"], 6443)
        self.assertEqual(b["to"][0]["ipBlock"]["cidr"], "2001:db8::1/128")
        self.assertEqual(set(dns["to"][0]), {"namespaceSelector", "podSelector"})

    def test_invalid(self):
        for ns in ("default", "kube-system"):
            self.assertNotEqual(render(namespace=ns).returncode, 0)
        for value in (
            "network.mode=other",
            "network.mode=standard",
            "network.mode=standard,network.apiServers[0].cidr=0.0.0.0/0,network.apiServers[0].port=443",
            "network.mode=standard,network.apiServers[0].cidr=::/0,network.apiServers[0].port=443",
            "network.allowDNS=yes",
            "suspend=1",
        ):
            self.assertNotEqual(render("--set", value).returncode, 0, value)


def report(target):
    data = {
        "apiVersion": audit.API,
        "metadata": {"name": "kaaval-rbac", "labels": audit.MANAGED},
        "kind": "ClusterPolicyReport",
        "results": [],
        "summary": dict.fromkeys(("pass", "fail", "warn", "error", "skip"), 0),
    }
    if target != audit.CLUSTER:
        data["kind"] = "PolicyReport"
        data["metadata"]["namespace"] = target
        data["results"] = [{"category": "rbac", "source": "Kaaval", "result": "fail"}]
        data["summary"]["fail"] = 1
    return data


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.started = datetime.now(timezone.utc) - timedelta(minutes=5)
        self.ann = {
            audit.OWNER: "audit-lab/trial",
            audit.JOB_UID: "latest",
            audit.FINISHED: datetime.now(timezone.utc).isoformat(),
        }
        self.old = report("demo")
        self.old["metadata"].update(
            uid="abc",
            resourceVersion="101",
            annotations={
                **self.ann,
                audit.JOB_UID: "old",
                audit.FINISHED: (self.started - timedelta(hours=1)).isoformat(),
            },
        )

    def test_shape(self):
        a, b = report("demo"), report(audit.CLUSTER)
        self.assertEqual(len(audit.review(yaml.safe_dump_all([a, b]))), 2)
        for docs in (
            [a],
            [a, a, b],
            [b, a],
            [a, b, b],
            [{**a, "results": []}, b],
            [{**a, "kind": "Role"}, b],
        ):
            with self.assertRaises(ValueError):
                audit.review(yaml.safe_dump_all(docs))

    def test_clear(self):
        with self.assertRaisesRegex(ValueError, "Missing namespace"):
            audit.desired("demo", None, self.old, self.ann, self.started, False)
        new = audit.desired("demo", None, self.old, self.ann, self.started, True)
        self.assertEqual(new["results"], [])
        self.assertEqual(new["summary"]["fail"], 0)
        self.assertEqual(new["metadata"]["resourceVersion"], "101")
        self.assertIsNone(
            audit.desired("demo", None, new, self.ann, self.started, True)
        )

    def test_no_takeover_or_replay(self):
        for field, value in [
            (audit.OWNER, "other"),
            (audit.FINISHED, self.started.isoformat()),
        ]:
            with self.subTest(field=field):
                with patch.dict(self.old["metadata"]["annotations"], {field: value}):
                    with self.assertRaises(ValueError):
                        audit.desired(
                            "demo", None, self.old, self.ann, self.started, True
                        )

    def test_mixed_source(self):
        self.old["results"][0]["source"] = "different-producer"
        with self.assertRaisesRegex(ValueError, "not exclusively owned"):
            audit.desired("demo", None, self.old, self.ann, self.started, True)

    def test_failed_preflight_prevents_all_writes(self):
        args = SimpleNamespace(
            namespace="audit-lab",
            release="trial",
            job="j",
            target=["demo", "other"],
            cluster=False,
            clear_missing=False,
            apply=True,
            allow_create=True,
        )
        k = Mock(
            side_effect=[b"", b"", b"ok", subprocess.CalledProcessError(1, "kubectl")]
        )
        reports = {t: report(t) for t in ("demo", "other")}
        with patch.object(
            audit, "verified_scan", return_value=(reports, self.ann, self.started)
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                audit.reconcile(k, args)
        self.assertEqual(k.call_count, 4)
        for call in k.call_args_list[2:]:
            self.assertIn("--dry-run=server", call.args)

    def test_incomplete(self):
        with self.assertRaisesRegex(ValueError, "not completed"):
            audit.verified_scan(
                Mock(return_value=b"{}"), "audit-lab", "trial", "example"
            )

    def test_truncated(self):
        container = {"name": "kaaval", "image": "fixture"}
        job = {
            "status": {"conditions": [{"type": "Complete", "status": "True"}]},
            "metadata": {"uid": "test"},
        }
        pod = {
            "metadata": {
                "name": "trial",
                "ownerReferences": [{"controller": True, "uid": "test"}],
                "labels": {
                    "app.kubernetes.io/instance": "trial",
                    "app.kubernetes.io/name": "kaaval-scanner",
                },
            },
            "spec": {"serviceAccountName": "trial-audit", "containers": [container]},
            "status": {
                "containerStatuses": [
                    {
                        "state": {
                            "terminated": {
                                "exitCode": 0,
                                "finishedAt": self.ann[audit.FINISHED],
                                "message": hashlib.sha256(b"complete").hexdigest(),
                            }
                        }
                    }
                ]
            },
        }
        cron = {
            "spec": {
                "jobTemplate": {
                    "spec": {"template": {"spec": {"containers": [container]}}}
                }
            }
        }
        k = Mock(
            side_effect=[
                json.dumps(job),
                json.dumps({"items": [pod]}),
                json.dumps(cron),
                b"partial",
            ]
        )
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            audit.verified_scan(k, "audit-lab", "trial", "example")

    def test_scope_and_create_guard(self):
        args = SimpleNamespace(
            namespace="audit-lab",
            release="trial",
            job="j",
            target=["demo"],
            cluster=False,
            clear_missing=False,
            apply=False,
            allow_create=False,
        )
        k = Mock(return_value=b"")
        reports = {t: report(t) for t in ("demo", "other", audit.CLUSTER)}
        with patch.object(
            audit, "verified_scan", return_value=(reports, self.ann, self.started)
        ):
            audit.reconcile(k, args)
            self.assertEqual(k.call_count, 1)
            args.apply = True
            with self.assertRaisesRegex(ValueError, "allow-create"):
                audit.reconcile(k, args)
            args.allow_create = True
            audit.reconcile(k, args)
            self.assertIn("--dry-run=server", k.call_args_list[-2].args)
            self.assertEqual(
                json.loads(k.call_args.kwargs["body"])["metadata"]["namespace"], "demo"
            )
            self.assertEqual(
                [c.args[0] for c in k.call_args_list],
                ["get", "get", "get", "create", "create"],
            )
