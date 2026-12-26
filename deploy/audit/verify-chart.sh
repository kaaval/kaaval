#!/usr/bin/env bash
# Verify and preview the published Kaaval audit chart. No cluster access needed.
set -euo pipefail

if (( $# )); then
  echo "Usage: bash verify-chart.sh" >&2
  exit 2
fi

for tool in cosign helm sha256sum mktemp mkdir grep; do
  if ! command -v "$tool" >/dev/null; then
    echo "Missing $tool. See docs/chart-release.md for prerequisites." >&2
    exit 1
  fi
done

# Chart 0.2.0 pins the 1.2.0 scanner. See kaaval/kaaval Actions run 51810045763.
digest=sha256:604f80040f6788c290d81d537ed511177a6b374cd24c7e182a1a4e5e2e89596d
source_sha=d8af1e897699b91927547a94c01cb25805725e4e
archive_sha=87ae32563ed2e420d7571bbd296acd33d47e1f22fddcf351a9cea092df8ae5a4
ref="ghcr.io/kaaval/charts/kaaval-audit@$digest"

umask 077
work=$(mktemp -d)
export DOCKER_CONFIG="$work/docker"
export HELM_REGISTRY_CONFIG="$work/helm.json"
mkdir "$DOCKER_CONFIG" "$work/chart"

echo "Verifying the signature on kaaval-audit 0.2.0..."
cosign verify \
  --certificate-identity 'https://github.com/kaaval/kaaval/.github/workflows/release-chart.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-sha "$source_sha" "$ref" >/dev/null

helm pull "oci://$ref" --destination "$work/chart"
shopt -s nullglob
archives=("$work"/chart/*.tgz)
if (( ${#archives[@]} != 1 )); then
  echo "Expected exactly one chart archive. Stopping before rendering." >&2
  exit 1
fi
chart=${archives[0]}
printf '%s  %s\n' "$archive_sha" "$chart" | sha256sum -c -
helm template pilot "$chart" --namespace kaaval-system > "$work/rendered.yaml"

echo "Local preview only. No resources were installed."
grep -E '^(kind:|  suspend:|  - apiGroups:|    resources:|    verbs:)' "$work/rendered.yaml"
printf '\nVerified chart: %s\nReview this file: %s/rendered.yaml\n' "$chart" "$work"
