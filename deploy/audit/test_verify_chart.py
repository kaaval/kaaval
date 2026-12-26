"""Exercise the preview without network access or a Kubernetes cluster."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("verify-chart.sh").resolve()
GUIDE = SCRIPT.parents[2] / "docs/chart-release.md"


class ChartPreviewTest(unittest.TestCase):
    def test_download_checksum_and_manual_pins(self):
        guide = GUIDE.read_text()
        checksum = hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
        self.assertIn(f"{checksum}  verify-chart.sh", guide)
        for line in SCRIPT.read_text().splitlines():
            if line.startswith(("digest=", "source_sha=", "archive_sha=")):
                self.assertIn(line.partition("=")[2], guide)

    def run_preview(self, failure=""):
        with tempfile.TemporaryDirectory(prefix="chart test ") as tmp:
            root = Path(tmp)
            stub = """#!/usr/bin/env bash
set -eu
echo "$1" >> "$TRACE"
case "$1" in
  verify)
    [[ "$*" == *"--certificate-identity https://github.com/kaaval/kaaval/.github/workflows/release-chart.yml@refs/heads/main"* ]]
    [[ "$*" == *"--certificate-oidc-issuer https://token.actions.githubusercontent.com"* ]]
    [[ "$*" == *"--certificate-github-workflow-sha $SOURCE_SHA $REF"* ]]
    [[ "$DOCKER_CONFIG" == "$TMPDIR"/* && -d "$DOCKER_CONFIG" ]]
    [[ "$FAILURE" != signature ]] ;;
  pull)
    [[ "$HELM_REGISTRY_CONFIG" == "$TMPDIR"/* && ! -e "$HELM_REGISTRY_CONFIG" ]]
    [[ "$2" == "oci://$REF" && "$3" == --destination ]]
    if [[ "$FAILURE" != missing ]]; then printf fixture > "$4/chart.tgz"; fi
    if [[ "$FAILURE" == extra ]]; then touch "$4/other.tgz"; fi
    if [[ "$FAILURE" == corrupt ]]; then printf bad >> "$4/chart.tgz"; fi ;;
  template)
    [[ "$FAILURE" != render && "$2" == pilot && -f "$3" ]]
    echo 'kind: CronJob'
    echo '  suspend: true' ;;
  *) exit 99 ;;
esac
"""
            for name in ("cosign", "helm"):
                tool = root / name
                tool.write_text(stub)
                tool.chmod(0o700)

            # Keep real sha256sum, replacing only the expected test archive hash.
            pins = dict(
                line.split("=", 1)
                for line in SCRIPT.read_text().splitlines()
                if line.startswith(("digest=", "source_sha=", "archive_sha="))
            )
            script = root / SCRIPT.name
            script.write_text(
                SCRIPT.read_text().replace(
                    pins["archive_sha"], hashlib.sha256(b"fixture").hexdigest()
                )
            )
            trace = root / "trace"
            result = subprocess.run(
                ["bash", str(script)],
                cwd=root,
                env=dict(
                    os.environ,
                    PATH=tmp + os.pathsep + os.environ["PATH"],
                    TMPDIR=tmp,
                    TRACE=str(trace),
                    FAILURE=failure,
                    SOURCE_SHA=pins["source_sha"],
                    REF="ghcr.io/kaaval/charts/kaaval-audit@" + pins["digest"],
                ),
                capture_output=True,
                text=True,
            )
            return result, trace.read_text().splitlines()

    def test_preview(self):
        result, trace = self.run_preview()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(trace, ["verify", "pull", "template"])
        self.assertIn("suspend: true", result.stdout)
        self.assertIn("Review this file:", result.stdout)

    def test_fail_closed(self):
        for failure, expected in (
            ("signature", ["verify"]),
            ("missing", ["verify", "pull"]),
            ("extra", ["verify", "pull"]),
            ("corrupt", ["verify", "pull"]),
            ("render", ["verify", "pull", "template"]),
        ):
            with self.subTest(failure=failure):
                result, trace = self.run_preview(failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("Review this file:", result.stdout)
                self.assertEqual(trace, expected)
