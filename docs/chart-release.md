# Publish and verify the standalone audit chart

The manual [chart workflow](../.github/workflows/release-chart.yml) prepares a Helm OCI package for GHCR independently of the application release. A merge, application tag or successful chart lint does not publish this chart. The [source install](rbac-audit.md) remains available.

## Verify chart 0.2.0

The [publication workflow](https://github.com/kaaval/kaaval/actions/runs/51810045763) signed the [reviewed chart](https://github.com/kaaval/kaaval/tree/d8af1e897699b91927547a94c01cb25805725e4e/deploy/helm/kaaval-audit) on December 25, 2026. It pins the [Kaaval 1.2.0 scanner](https://github.com/kaaval/kaaval/releases/tag/v1.2.0). The separate application release is 1.3.0.

### Download and preview without a cluster

Use a fresh directory on Linux with Bash, curl, sha256sum, Helm 3.19.4 and Cosign 3.1.7. The [preview script](../deploy/audit/verify-chart.sh) downloads the signed chart from GHCR without logging in. It never installs a release or starts a scan.

```bash
curl -fsSL -o verify-chart.sh https://raw.githubusercontent.com/kaaval/kaaval/main/deploy/audit/verify-chart.sh &&
  echo '7aa15faf6982c1865fc925064f7f6d82f100d1c89369e531f62ab85b256f7c6c  verify-chart.sh' | sha256sum -c -
```

Wait for `verify-chart.sh: OK` and inspect the file before running it. Stop on any download or checksum error. The checksum above covers the script. The script separately verifies the chart signature, signing workflow, source revision and archive checksum.

```bash
bash verify-chart.sh
```

Look for `suspend: true` and two rules with `verbs: ["list"]`. Review the full `rendered.yaml` at the printed path. The temporary directory also contains the verified archive. From a checkout you can run `bash deploy/audit/verify-chart.sh` directly.

### Verify each step manually

Use Helm 3.19.4 and Cosign 3.1.7 in a fresh Bash session. These commands verify the public signature, download the archive by digest without registry credentials, check its SHA-256 and render a suspended CronJob locally. No cluster is required. See the [Helm OCI guide](https://helm.sh/docs/v3/topics/registries/) and [Cosign verification guide](https://docs.sigstore.dev/cosign/verifying/verify/).

```bash
set -euo pipefail
DIGEST=sha256:604f80040f6788c290d81d537ed511177a6b374cd24c7e182a1a4e5e2e89596d
SOURCE_SHA=d8af1e897699b91927547a94c01cb25805725e4e
ARCHIVE_SHA256=87ae32563ed2e420d7571bbd296acd33d47e1f22fddcf351a9cea092df8ae5a4
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]
[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]
[[ "$ARCHIVE_SHA256" =~ ^[0-9a-f]{64}$ ]]
work=$(mktemp -d)
export DOCKER_CONFIG="$work/docker"
export HELM_REGISTRY_CONFIG="$work/helm.json"
mkdir "$DOCKER_CONFIG" "$work/chart"
ref="ghcr.io/kaaval/charts/kaaval-audit@$DIGEST"
cosign verify \
  --certificate-identity 'https://github.com/kaaval/kaaval/.github/workflows/release-chart.yml@refs/heads/main' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --certificate-github-workflow-sha "$SOURCE_SHA" "$ref"
helm pull "oci://$ref" --destination "$work/chart"
shopt -s nullglob
archives=("$work"/chart/*.tgz)
[[ ${#archives[@]} == 1 ]]
printf '%s  %s\n' "$ARCHIVE_SHA256" "${archives[0]}" | sha256sum -c -
chart="${archives[0]}"
helm show chart "$chart"
helm template pilot "$chart" -n kaaval-system
printf 'Verified chart path: %s\n' "$chart"
```

Stop on any error. Confirm the expected chart name and versions. Continue with the [dedicated namespace and network checks](rbac-audit.md) using the verified local archive. Keep the same Bash session or set `chart` to the printed path before continuing. Rendering alone cannot establish cluster enforcement. The signed chart references a separate scanner image whose provenance must also be reviewed.

## Maintainer checklist

1. Review the exact main commit, its CI results, chart version, scanner digest, templates and packaged files. Check for outstanding [pilot feedback](https://github.com/kaaval/kaaval/issues/253). The chart version and scanner version are independent. A new archive needs a new chart version.
2. Confirm that this repository can write to the target GHCR package and that the intended visibility is approved. See [GitHub Container Registry permissions](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry). Keep other writers idle while publishing.
3. When authorized, select **Publish signed Kaaval audit chart** under GitHub Actions on `main`. Enter the numeric chart version without a leading v and the full reviewed main SHA. The read-only validation job checks the inputs, lints Helm and runs the audit tests. Only the publication job can write packages and request an OIDC token.
4. The [publisher](../deploy/audit/publish_chart.py) checks the exact registry path. Only an authenticated manifest lookup returning HTTP 404 allows a push. The workflow serializes its own runs. The lookup and push are separate operations, so another registry writer could race the check.
5. The workflow pulls the pushed OCI manifest by digest, checks the archive byte for byte, signs the digest with Cosign and verifies the expected workflow identity, GitHub issuer and source revision. Record the digest, archive SHA-256, source SHA and successful run URL. The **manifest digest** and **archive checksum** refer to different objects.
6. Complete the unauthenticated test above with the new release values before advertising availability. Keep the existing source instructions available.

If verification fails after the push, a package may exist without a verified signature. Pause distribution. Inspect the exact digest, workflow and registry permissions. Do not overwrite a version or skip signature checks. For a corrected package, review a new version and repeat the process. Existing installations stay pinned.
