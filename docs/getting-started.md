# Getting started with Kaaval

Run the [README quickstart](../README.md#quickstart) with Git and Docker. Keep the terminal in the cloned repository. The table ranks the fixture’s RBAC findings by contextual score. Compare its highest-ranked entry with the corresponding role or binding in [the fixture](../hack/dev/rbac-fixtures.yaml) and look up the rule in the [RBAC catalog](rbac-rules.md).

## Try a failing pipeline gate

Run the same fixture with a severity threshold:

```bash
docker run --rm -v "$PWD/hack/dev:/scan:ro,z" ghcr.io/kaaval/kaaval:1.3.0 \
  scan rbac --manifests /scan/rbac-fixtures.yaml --fail-on-severity HIGH
echo "$?"
```

In an interactive shell the second command should print `1`. The scan completed and found a breach. Exit `0` means the gate passed. A CLI input error returns `2`. For repeatable CI runs, replace the version tag with the verified [1.3.0](https://github.com/kaaval/kaaval/releases/tag/v1.3.0) image reference `ghcr.io/kaaval/kaaval@sha256:662d70a220d22a9ed10fd1712a450e4fbe7cc247b2a2674d49a1720b5cafd30a`. See the [CI guide](ci-integration.md).

## Import an existing image scan

Use the bundled Trivy JSON as input to the same image:

```bash
docker run --rm -v "$PWD/control-plane/tests/fixtures:/reports:ro,z" ghcr.io/kaaval/kaaval:1.3.0 \
  scan image --from-trivy /reports/trivy_report_sample.json --output json
```

Inspect the findings and their contextual scores. To try your own report, mount its directory read-only and pass its filename under `/reports/`. For Grype JSON, use `--from-grype`. See the [report import guide](trivy-grype-integration.md).

## Inspect the Helm chart before installing

[Download and run the chart preview](chart-release.md#download-and-preview-without-a-cluster) with curl and Bash. It verifies the signed chart and renders the scanner permissions locally. You need Helm and Cosign, with no Kubernetes credentials. Chart 0.2.0 pins scanner 1.2.0.

## Run from source or try a live cluster

With Git, Make, and Python 3.14 available as `python3`, run `make scan-manifests` from the checkout. The first run creates `.venv` and installs dependencies.

For a live RBAC scan, also install Docker, kind, and kubectl. Run `make setup-dev` to create the disposable cluster and load the sample. Check that `kubectl config current-context` prints `kind-kaaval-dev` before running `make scan`. When finished, run `make teardown-dev` to delete that cluster. For the dashboard and database, follow the [Compose instructions](../README.md#3-full-stack-with-the-dashboard).

For a read-only Job on an authorized cluster with network policy enforcement, follow the [standalone audit guide](rbac-audit.md). The default kind networking setup is insufficient for the isolation test.

## Tell us how your first scan went

Did your result differ, or did a step need a guess? [Open a bug report](https://github.com/kaaval/kaaval/issues/new?template=bug_report.yml) with your OS, Docker or Python version, the sample command, and the expected and observed output. A short excerpt using the public fixture is enough.
