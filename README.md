# Kaaval

[![CI](https://github.com/kaaval/kaaval/actions/workflows/ci.yml/badge.svg)](https://github.com/kaaval/kaaval/actions/workflows/ci.yml)
[![Published images](https://github.com/kaaval/kaaval/actions/workflows/smoke-published.yml/badge.svg)](https://github.com/kaaval/kaaval/actions/workflows/smoke-published.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/kaaval/kaaval/badge)](https://scorecard.dev/viewer/?uri=github.com/kaaval/kaaval)
[![Release](https://img.shields.io/github/v/release/kaaval/kaaval?include_prereleases)](https://github.com/kaaval/kaaval/releases)
[![License](https://img.shields.io/github/license/kaaval/kaaval)](LICENSE)
[![Good first issues](https://img.shields.io/github/issues/kaaval/kaaval/good%20first%20issue?label=good%20first%20issues&color=7057ff)](https://github.com/kaaval/kaaval/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
[![Invigil doctrine grade](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/invigil/invigil/main/badges/kaaval.json)](https://github.com/invigil/invigil)

**A self-hosted Kubernetes security scanner that tells you what a finding actually means for *your* cluster — not just a list of IDs to look up yourself.**

> *Kaaval (కావల్) means "guard duty" — the act of keeping watch. Formerly known as Argus; renamed to avoid colliding with the long-running [openargus](https://openargus.org) network audit project.*

![Kaaval scanning deliberately vulnerable RBAC and ranking findings by contextual risk](docs/assets/kaaval-scan.gif)

Most scanners stop at detection: here's 800 CVEs, here's 50 risky RBAC bindings, good luck prioritizing them. Kaaval is built around a different principle — a finding is only useful once it's tied to *your* environment and comes with a concrete next step. Every finding, whether it's a CVE or an RBAC misconfiguration, is run through the same **Contextual Risk Score** engine and ranked by what actually matters to you, not a flat severity sort.

Tried the sample yourself or with an AI assistant? [Share a first-run result](https://github.com/kaaval/kaaval/issues/new?template=first_run.yml), including successful runs.

## What it does today

- **Prometheus metrics** — use a dedicated operator token for latest findings, maximum risk and scan freshness. See [setup and alerts](deploy/observability/README.md).

- **Trivy and Grype report import** — score existing image reports with `scan image --from-trivy report.json` or `--from-grype report.json`. Supports stdin, contextual CI gates, JSON/table/SARIF/JUnit/PolicyReport output, and tenant-scoped API storage. [Import guide](docs/trivy-grype-integration.md).
- **CVE scanning** — connects to your live cluster (in-cluster or via kubeconfig), fingerprints the control plane version and running add-ons (`ingress-nginx`, `coredns`, `metrics-server`, CSI drivers, etc.), and cross-references what's actually running against the official Kubernetes CVE feed and NVD. No guessing which CVEs apply to you — only the ones that match your real component versions show up.
- **RBAC misconfiguration scanning** — walks every Role, ClusterRole, and binding in the cluster against 11 rules covering the CIS Kubernetes Benchmark v1.12.0 section 5.1 controls that are inspectable from RBAC state: wildcard permissions, Secrets access, exec/attach grants, escalate/bind/impersonate verbs, `nodes/proxy`, CSR approval, webhook config writes, ServiceAccount token creation, workload/PV creation, and cluster-admin bound to broad identities (`default` SA, `system:authenticated`, `system:masters`). Built-in system roles are filtered out so you see real problems, not platform internals. Full catalog: [docs/rbac-rules.md](docs/rbac-rules.md).
- **Contextual Risk Score** — the same CVE or RBAC finding ranks differently depending on your answers to four questions: is this production or dev? What data lives here (PII, financial, PHI)? Which compliance frameworks apply (PCI-DSS, HIPAA, SOC2)? Is it internet-facing? The score is never a black box — every finding shows exactly which factors pushed it up or down. Formula and weights: [docs/contextual-risk-score.md](docs/contextual-risk-score.md).
- **Remediation on every finding** — not just detection: each finding carries what to do (with the `kubectl` command), why it matters in *your* context, the CIS v1.12.0 control it maps to, a compliance note (PCI-DSS/HIPAA/SOC2), and an audit-trail note — in the API, the dashboard, and the PDF.
- **CI/CD gating** — a headless CLI scans RBAC manifests at PR time (shift-left) or a live cluster post-deploy, and fails the pipeline on the *contextual* score, not a flat severity: the same finding that blocks a production/PCI pipeline can pass in dev. Ships with a GitHub Action and GitLab/Jenkins/Argo CD recipes: [docs/ci-integration.md](docs/ci-integration.md).
- **PolicyReport output** — findings emit as Kubernetes-standard [PolicyReport CRDs](https://github.com/kubernetes-sigs/wg-policy-prototypes/tree/master/policy-report) (`--output policyreport`), which an authorized operator can publish to [policy-reporter](https://kyverno.github.io/policy-reporter/) side by side with Kyverno and Falco results — contextual score and remediation included.
- **PDF reporting** — export any scan (CVE or RBAC) as a shareable report.
- **Multi-cluster comparison** — register multiple clusters and scan/compare across them.
- **Kyverno policies** — admission-time counterparts of the RBAC rules in [`policies/kyverno/`](policies/kyverno/README.md), with an honest map of what the upstream policy library already covers and two policies being contributed upstream.

## Screenshots

Every RBAC misconfiguration is ranked by the Contextual Risk Score and expands into a full remediation block — what to do, why it matters *in your context*, the CIS Kubernetes Benchmark v1.12.0 control it maps to, the compliance note, and an audit-trail line:

![RBAC finding with contextual score and full remediation](docs/assets/screenshots/rbac-remediation.png)

The ranked findings list — the same score sorts a CRITICAL `system:masters` binding above expected-but-noisy HIGH grants:

![Ranked RBAC findings](docs/assets/screenshots/rbac-findings.png)

The four risk-context answers that drive the score, set once per cluster:

![Risk context settings](docs/assets/screenshots/risk-context.png)

Dashboard overview:

![Dashboard](docs/assets/screenshots/dashboard.png)

## Why it's different

Detection tools (Trivy, Prowler, kube-bench) tell you *what's wrong*. SaaS platforms (Wiz, Orca) add business context but keep the scoring model opaque and the price tag five figures. Kaaval does the contextual scoring in the open, self-hosted, with the formula visible in the code — you can see exactly why a finding ranks where it does.

## Architecture

```
control-plane/   FastAPI backend — auth, CVE + RBAC scanning, contextual scoring, PDF reporting
dashboard/       Next.js frontend — scan results, feed management, risk context settings, PDF export
deploy/          docker-compose stack (Postgres + control-plane + dashboard)
```

**Control plane** ingests CVE feeds (`cve_service.py`), connects to the cluster (`k8s_client.py`), detects running add-ons by image (`addon_detection.py`), evaluates RBAC risk rules (`rbac_service.py`), and scores every finding through one shared engine (`scoring.py`) so CVE and RBAC findings are ranked the same way. Results are exposed over a REST API and exportable as PDF (`report_service.py`).

Key endpoints (full reference: [docs/api.md](docs/api.md)):
- `POST /cve/scan`, `GET /cve/scan/latest`, `GET /cve/scan/latest/report.pdf` — scan the connected cluster, fetch or export the last result
- `GET /cve/summary` — severity breakdown across the current feed
- `POST /cve/k8s/clusters/{id}/scan`, `GET /cve/k8s/clusters` — multi-cluster scanning and comparison
- `GET|POST /cve/feeds` — manage which CVE feeds are active
- `GET|PUT /cve/context` — read/update your tenant's risk context (environment, data classification, compliance scope, exposure) that drives the Contextual Risk Score
- `POST /rbac/scan`, `GET /rbac/scan/latest`, `GET /rbac/scan/latest/report.pdf` — scan the cluster's Roles/ClusterRoles/bindings for misconfigurations, fetch or export the result
- `POST /ingest/trivy`, `POST /ingest/grype`, `GET /ingest/scans/latest` — import an image report and retrieve the current tenant's latest import

Kaaval is fully open source under Apache-2.0 — no open-core split, no feature gates, no license tokens. Everything the project ships runs self-hosted, and it will stay that way: the project is being built toward CNCF vendor-neutrality standards.

## Quickstart

### 1. Try a scan on sample data

With Git and Docker running, scan the bundled Kubernetes RBAC fixture using [Kaaval 1.3.0](https://github.com/kaaval/kaaval/releases/tag/v1.3.0) for Linux amd64.

```bash
git clone https://github.com/kaaval/kaaval.git
cd kaaval
docker run --rm -v "$PWD/hack/dev:/scan:ro,z" ghcr.io/kaaval/kaaval:1.3.0 \
  scan rbac --manifests /scan/rbac-fixtures.yaml --output table
```

The sample directory is mounted read-only. The `z` option lets Docker read this fixture on SELinux hosts. Look for `Kaaval RBAC scan` and `CRITICAL=1`. The finding comes from the sample YAML. This scan runs without a Kubernetes cluster, database, or cloud account. Use `:edge` to try newer changes from main. See [Getting started](docs/getting-started.md) to test a pipeline gate, import an image report, or scan a disposable cluster.

### 2. Scan your own manifests in CI (no server, no database)

Straight from the published image, no build:

```bash
docker run --rm -v "$PWD/k8s:/scan:ro" ghcr.io/kaaval/kaaval:1.3.0 \
    scan rbac --manifests /scan --fail-on-score 20
```

> On SELinux-enforcing hosts (Fedora, RHEL), add the shared relabel option `z` to the volume flag
> (`-v "$PWD/k8s:/scan:ro,z"`) or the container can't read the mount.

There's also a [GitHub Action](docs/ci-integration.md) plus GitLab/Jenkins/Argo CD
recipes, and gating on the *contextual* score means the same finding can block a
production/PCI pipeline yet pass in dev.

To check control-plane dependencies from a source checkout, first run `make venv` with Python 3.14 available as `python3`. Then run:

```bash
(cd control-plane && ../.venv/bin/python -m app.cli doctor)
```

The command prints Postgres, CVE feed, and Kubernetes credential status with
the exact fix for each failure. It exits `0` when every required dependency is
available and `2` when a required dependency is down.

### 3. Full stack with the dashboard

```bash
cp deploy/.env.example deploy/.env
# fill in POSTGRES_PASSWORD, KAAVAL_SECRET_KEY, KAAVAL_REFRESH_SECRET_KEY
# (generate secrets with: openssl rand -hex 32)

docker compose -f deploy/docker-compose.yml up -d
```

The admin user is seeded automatically on first start. If `KAAVAL_ADMIN_PASSWORD` is left blank in `.env`, a password is generated and printed once to the control-plane container logs:

```bash
docker compose -f deploy/docker-compose.yml logs control-plane | grep "Admin created"
```

Dashboard: http://localhost:3000. API: http://localhost:8000.

The Compose file starts PostgreSQL, the API, and the dashboard. A live scan also needs cluster credentials reachable from the scanning process. For a standalone in-cluster scan, try the [RBAC audit Helm chart](docs/rbac-audit.md). It starts suspended, uses a read-only scanner and needs no database. Choose Cilium API-only egress, optional DNS or standard Kubernetes NetworkPolicy. Only the separate publication step needs PolicyReport CRDs.

[Preview the signed chart with curl and Bash](docs/chart-release.md#download-and-preview-without-a-cluster) to inspect the RBAC rules locally before installing. Have an authorized staging cluster? Try the [Helm pilot checklist](docs/audit-pilot.md). [Share sanitized results in #253](https://github.com/kaaval/kaaval/issues/253). We welcome EKS, GKE, AKS, OpenShift and on-premises trials, including failed installs.

## Status

| Component | State |
|---|---|
| `control-plane/` — CVE + RBAC scanning, contextual scoring, remediation, PDF, CLI | ✅ shipped, tested, in the published image |
| `dashboard/` — Next.js UI | ✅ shipped |
| `policies/kyverno/` — admission-time counterparts | ✅ shipped |
| [Standalone audit chart](docs/rbac-audit.md) | [Signed chart 0.2.0](docs/chart-release.md#verify-chart-020) with Kaaval 1.2.0, suspended by default |
| `deploy/helm/kaaval/` full stack | 🚧 chart skeleton and lint CI exist; deployment templates pending ([#8](https://github.com/kaaval/kaaval/issues/8)) |
| `agent/`, `cloud-scanner/` — Go engine | 📐 reserved skeletons, not functional (see their READMEs) |
| `plugins/` — integration descriptors | 📐 reserved, no runtime |

Where this is going: [ROADMAP.md](ROADMAP.md). **Using Kaaval?** Add yourself to
[ADOPTERS.md](ADOPTERS.md) — adopter entries directly support the project's CNCF path.

## Development

From the repository root, run the backend suite with Python 3.14, Make, and Docker:

```bash
make db
make test
make db-stop
```

For dashboard development, use Node.js 26 as in CI:

```bash
(cd dashboard && npm ci && npm run dev)
```

New contributors can start by trying the sample and reporting the first unclear step, or by picking an issue in the [contributing guide](CONTRIBUTING.md).

## Documentation

Detailed docs live in [docs/](docs/README.md): architecture, the scoring
formula, the full RBAC rule catalog with CIS v1.12.0 mappings, the REST API
reference, and CI/CD integration recipes.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
