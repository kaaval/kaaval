"""Manual release workflow helper. Publish only the standalone Kaaval audit chart."""

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

CHART = Path(__file__).resolve().parents[1] / "helm/kaaval-audit"
REPOSITORY = "kaaval/charts/kaaval-audit"
REF = "ghcr.io/" + REPOSITORY
WORKFLOW = "kaaval/kaaval/.github/workflows/release-chart.yml@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"


def check_target(version, revision, workflow):
    if workflow != WORKFLOW or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Expected the reviewed main workflow and full commit SHA")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected a numeric chart version")
    lines = (CHART / "Chart.yaml").read_text().splitlines()
    if "name: kaaval-audit" not in lines or f"version: {version}" not in lines:
        raise ValueError("Chart name or version mismatch")


def require_unused(version, actor, token):
    """Continue only on an authenticated registry miss. Never follow redirects."""
    credentials = base64.b64encode(f"{actor}:{token}".encode()).decode()
    conn = http.client.HTTPSConnection("ghcr.io", timeout=30)
    try:
        conn.request(
            "GET",
            f"/token?service=ghcr.io&scope=repository:{REPOSITORY}:pull,push",
            headers={"Authorization": f"Basic {credentials}"},
        )
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"Registry authentication failed ({response.status})")
        bearer = json.loads(response.read())["token"]
        if not bearer:
            raise RuntimeError("Missing registry token")
        conn.request(
            "HEAD",
            f"/v2/{REPOSITORY}/manifests/{version}",
            headers={
                "Authorization": f"Bearer {bearer}",
                "Accept": "application/vnd.oci.image.manifest.v1+json",
            },
        )
        status = conn.getresponse().status
        if status != 404:
            raise RuntimeError(
                f"Refusing existing or unconfirmed chart version (HTTP {status})"
            )
    finally:
        conn.close()


def pushed_digest(output, version):
    if output.splitlines().count(f"Pushed: {REF}:{version}") != 1:
        raise ValueError("Unexpected push destination")
    digests = re.findall(r"^Digest: (sha256:[0-9a-f]{64})$", output, re.MULTILINE)
    if len(digests) != 1:
        raise ValueError("Expected one OCI manifest digest")
    return digests[0]


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT)


def publish(version, revision, directory):
    run("helm", "package", str(CHART), "--destination", str(directory))
    package = directory / f"kaaval-audit-{version}.tgz"
    checksum = hashlib.sha256(package.read_bytes()).hexdigest()
    output = run("helm", "push", str(package), "oci://ghcr.io/kaaval/charts")
    ref = f"{REF}@{pushed_digest(output, version)}"
    print(f"Pushed {ref}. Verification pending.", flush=True)
    # Compare the artifact fetched by immutable digest before signing it.
    pull = directory / "pull"
    pull.mkdir()
    run("helm", "pull", f"oci://{ref}", "--destination", str(pull))
    (downloaded,) = pull.glob("*.tgz")
    if downloaded.read_bytes() != package.read_bytes():
        raise ValueError("Registry round-trip mismatch")
    run("cosign", "sign", "--yes", ref)
    run(
        "cosign",
        "verify",
        "--certificate-identity",
        "https://github.com/" + WORKFLOW,
        "--certificate-oidc-issuer",
        ISSUER,
        "--certificate-github-workflow-sha",
        revision,
        ref,
    )
    return (
        f"## Verified kaaval-audit {version}\n\n"
        f"- OCI reference `{ref}`\n- Archive SHA-256 `{checksum}`\n"
        f"- Source commit `{revision}`\n\nCheck anonymous access before announcing.\n"
    )


def main():
    version = os.environ["VERSION"]
    revision = os.environ["GITHUB_SHA"]
    check_target(version, revision, os.environ["GITHUB_WORKFLOW_REF"])
    require_unused(version, os.environ["GITHUB_ACTOR"], os.environ.pop("GH_TOKEN"))
    with tempfile.TemporaryDirectory() as tmp:
        summary = publish(version, revision, Path(tmp))
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
        stream.write(summary)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        raise SystemExit(
            f"{exc.cmd[0]} {exc.cmd[1]} failed with status {exc.returncode}. "
            "Inspect registry state before retrying."
        ) from None
