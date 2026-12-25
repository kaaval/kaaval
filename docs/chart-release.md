# Publish and verify the standalone audit chart

The manual [chart workflow](../.github/workflows/release-chart.yml) prepares a Helm OCI package for GHCR independently of the application release. A merge, application tag or successful chart lint does not publish this chart. Until a verified public digest is announced, use the [source install](rbac-audit.md).

## Maintainer checklist

1. Review the exact main commit, its CI results, chart version, scanner digest, templates and packaged files. Check for outstanding [pilot feedback](https://github.com/kaaval/kaaval/issues/253). The chart version and scanner version are independent. A new archive needs a new chart version.
2. Confirm that this repository can write to the target GHCR package and that the intended visibility is approved. See [GitHub Container Registry permissions](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry). Keep other writers idle while publishing.
3. When authorized, select **Publish signed Kaaval audit chart** under GitHub Actions on `main`. Enter the numeric chart version without a leading v and the full reviewed main SHA. The read-only validation job checks the inputs, lints Helm and runs the audit tests. Only the publication job can write packages and request an OIDC token.
4. The [publisher](../deploy/audit/publish_chart.py) checks the exact registry path. Only an authenticated manifest lookup returning HTTP 404 allows a push. The workflow serializes its own runs. The lookup and push are separate operations, so another registry writer could race the check.
5. The workflow pulls the pushed OCI manifest by digest, checks the archive byte for byte, signs the digest with Cosign and verifies the expected workflow identity, GitHub issuer and source revision. Record the digest, archive SHA-256, source SHA and successful run URL. The **manifest digest** and **archive checksum** refer to different objects.
6. Complete the unauthenticated test below before advertising availability. Keep the existing source instructions available.

If verification fails after the push, a package may exist without a verified signature. Pause distribution. Inspect the exact digest, workflow and registry permissions. Do not overwrite a version or skip signature checks. For a corrected package, review a new version and repeat the process. Existing installations stay pinned.

## Independent verification after publication

Use Helm 3.19.4 and Cosign 3.1.7 in a fresh Bash session without GHCR credentials. Obtain the full manifest digest (including sha256:), source SHA and archive checksum from the reviewed release record. Do not trust a tag alone. See the [Helm OCI guide](https://helm.sh/docs/v3/topics/registries/) and [Cosign verification guide](https://docs.sigstore.dev/cosign/verifying/verify/).

```bash
set -euo pipefail
: "${DIGEST:?Set the announced OCI manifest digest}"
: "${SOURCE_SHA:?Set the reviewed main commit SHA}"
: "${ARCHIVE_SHA256:?Set the announced archive checksum}"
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
helm show chart "${archives[0]}"
helm template pilot "${archives[0]}" -n kaaval-system
```

Stop on any error. Confirm the expected chart name and versions. Continue with the [dedicated namespace and network checks](rbac-audit.md) using the verified local archive. Rendering alone cannot establish cluster enforcement. The signed chart references a separate scanner image whose provenance must also be reviewed.
