"""Exercise release gates without any registry credentials or network access."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import yaml

import publish_chart as chart


VERSION = yaml.safe_load((chart.CHART / "Chart.yaml").read_text())["version"]
SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64
PUSH = f"Pushed: {chart.REF}:{VERSION}\nDigest: {DIGEST}\n"


class ChartReleaseTest(unittest.TestCase):
    def test_dispatch_only(self):
        path = chart.CHART.parents[2] / ".github/workflows/release-chart.yml"
        workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(list(workflow["on"]), ["workflow_dispatch"])
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        validate = workflow["jobs"]["validate"]
        self.assertIn("github.ref == 'refs/heads/main'", validate["if"])
        self.assertIn('test "$GITHUB_SHA" = "$SOURCE_SHA"', validate["steps"][1]["run"])
        publish = workflow["jobs"]["publish"]
        self.assertEqual(publish["needs"], "validate")
        self.assertEqual(publish["permissions"]["id-token"], "write")
        for job in workflow["jobs"].values():
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], r"@[a-f0-9]{40}$")
                if "run" in step:
                    subprocess.run(
                        ["bash", "-n"], input=step["run"], text=True, check=True
                    )

    def test_reject_other_target(self):
        chart.check_target(VERSION, SHA, chart.WORKFLOW)
        for values in [
            ("latest", SHA, chart.WORKFLOW),
            ("99.99.99", SHA, chart.WORKFLOW),
            (VERSION, "main", chart.WORKFLOW),
            (VERSION, SHA, chart.WORKFLOW + "-other"),
        ]:
            with self.assertRaises(ValueError):
                chart.check_target(*values)

    def test_registry_preflight(self):
        for auth, head in [(200, 404), (200, 200), (200, 403), (200, 500), (401, 404)]:
            with (
                self.subTest(auth=auth, head=head),
                patch.object(chart.http.client, "HTTPSConnection") as connection,
            ):
                registry = connection.return_value
                registry.getresponse.side_effect = [
                    Mock(status=auth, read=lambda: b'{"token":"test"}'),
                    Mock(status=head),
                ]
                if auth == 200 and head == 404:
                    chart.require_unused(VERSION, "tester", "fixture")
                else:
                    with self.assertRaises(RuntimeError):
                        chart.require_unused(VERSION, "tester", "fixture")
                registry.close.assert_called_once()

    def test_exact_digest(self):
        self.assertEqual(chart.pushed_digest(PUSH, VERSION), DIGEST)
        for bad in [
            PUSH + PUSH,
            PUSH.replace(chart.REF, "other"),
            PUSH.replace(DIGEST, "latest"),
            PUSH + "Digest: " + DIGEST,
        ]:
            with self.assertRaises(ValueError):
                chart.pushed_digest(bad, VERSION)

    @patch("builtins.print")
    def test_round_trip_and_signature_boundary(self, _print):
        for correct in [False, True]:
            with (
                tempfile.TemporaryDirectory() as tmp,
                patch.object(chart, "run") as run,
            ):
                root = Path(tmp)

                def command(*args):
                    if args[:2] == ("helm", "package"):
                        (root / f"kaaval-audit-{VERSION}.tgz").write_bytes(b"chart")
                    if args[:2] == ("helm", "push"):
                        return PUSH
                    if args[:2] == ("helm", "pull"):
                        self.assertEqual(args[2], f"oci://{chart.REF}@{DIGEST}")
                        (root / "pull/artifact.tgz").write_bytes(
                            b"chart" if correct else b"wrong"
                        )
                    return ""

                run.side_effect = command
                if not correct:
                    with self.assertRaises(ValueError):
                        chart.publish(VERSION, SHA, root)
                    self.assertFalse(
                        any(c.args[0] == "cosign" for c in run.call_args_list)
                    )
                    continue
                summary = chart.publish(VERSION, SHA, root)
                self.assertIn(DIGEST, summary)
                sign, verify = [
                    c.args for c in run.call_args_list if c.args[0] == "cosign"
                ]
                self.assertEqual(
                    sign, ("cosign", "sign", "--yes", f"{chart.REF}@{DIGEST}")
                )
                self.assertEqual(verify[-1], sign[-1])
                self.assertIn("https://github.com/" + chart.WORKFLOW, verify)
                self.assertIn(chart.ISSUER, verify)
                self.assertIn(SHA, verify)
