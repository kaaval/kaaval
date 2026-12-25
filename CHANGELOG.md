# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.3.0] - 2026-12-25

### Standalone RBAC audit

- Run a read-only audit with the [standalone Helm chart](https://github.com/kaaval/kaaval/tree/5579ad116ffd4be071540cec91e874c7c336bbf3/deploy/helm/kaaval-audit). It starts suspended and needs no database. Choose Cilium API-only egress or configure standard NetworkPolicy, with optional DNS. [#251](https://github.com/kaaval/kaaval/pull/251)
- Preview selected PolicyReport destinations before publishing with a separate operator identity. The helper checks the completed Job, digest and existing ownership. Clearing a missing namespace requires operator confirmation of coverage.
- Use a digest-preserving image mirror, reference existing registry pull Secrets, or let OpenShift assign project IDs. Helm prints release-specific verification commands. [#252](https://github.com/kaaval/kaaval/pull/252)
- Add a manual workflow to publish and verify signed Helm charts independently of application releases. See the [chart verification guide](https://github.com/kaaval/kaaval/blob/18cdc33e3f91ab2c2822c5b21e8ef1623d39824d/docs/chart-release.md). [#254](https://github.com/kaaval/kaaval/pull/254)

### Compatibility and dependencies

- Keep existing `postgresql://` connections on the packaged psycopg2 driver with SQLAlchemy 2.1. Update the Kubernetes client and Pydantic together. Align React and React DOM at 19.3.1. [#246](https://github.com/kaaval/kaaval/pull/246)
- Update the dashboard Axios dependency to 1.22.0. [#243](https://github.com/kaaval/kaaval/pull/243)

### Before upgrading

Chart 0.2.0 still pins the Kaaval 1.2.0 scanner. The application and chart have separate versions. Use a dedicated namespace. Review the [migration guide](https://github.com/kaaval/kaaval/blob/5579ad116ffd4be071540cec91e874c7c336bbf3/docs/rbac-audit.md#migration-and-rollback) before replacing the legacy CronJob. Installing the chart leaves older write grants in place.

Local kind tests covered Cilium and a simulated high UID. Independent managed-cluster, OpenShift admission and authenticated mirror results are welcome in [#253](https://github.com/kaaval/kaaval/issues/253).

## [1.2.0] - 2026-12-19

- Expose the latest completed CVE and RBAC findings through an operator-wide Prometheus endpoint contributed by @donkk11 (#172). Set a dedicated `KAAVAL_METRICS_TOKEN` to enable it. The endpoint returns 404 by default. See the [scrape setup and alert rules](https://github.com/kaaval/kaaval/blob/v1.2.0/deploy/observability/README.md).
- Try a Docker-only sample scan and share results through the first-run issue form. See [Getting started](https://github.com/kaaval/kaaval/blob/v1.2.0/docs/getting-started.md).
- Refresh dashboard dependencies to address five dependency alerts (#231).

### September maintenance
- Add image-report CLI ingestion (`scan image --from-trivy/--from-grype`, including
  stdin), contextual gates, and all five output formats. Add authenticated
  `POST /ingest/trivy`, `POST /ingest/grype`, and `GET /ingest/scans/latest` with
  tenant-scoped persistence, stored scoring context, schema validation, and bounded
  request bodies. Imported results are available through the API; dashboard import
  controls and image PDF export remain follow-ups.
- Integrate tenant-context scoring (#182), request-body limits (#181), demo fixture
  extraction (#183), the ineffective namespaced grant rule (#184), and API-group
  documentation (#142), contributed by @shariqueahmad108-ship-it. Resolve the shared
  endpoint changes together and preserve authentication before body processing.
- Add the audit usage parser (#101), contributed by @girosole60, with a follow-up
  guard against malformed resource/namespace fields aborting an entire batch.
- Add Action branding and usage documentation (#173), contributed by @donkk11;
  clarify reproducible scanner pinning and correct the gate example. Marketplace
  publication itself remains pending.
- Upgrade Next.js and its ESLint configuration to 16.3.3, refresh vulnerable
  transitive dependencies, and make dashboard container builds use `npm ci` with
  the committed lockfile.
- Apply the Python patch updates from #180 and verified checkout, CodeQL, and
  provenance-action pins from #171/#169/#170/#162; keep CodeQL init/analyze aligned.
- Reconcile the roadmap with implemented SARIF, JUnit, scan-diff, token-automount,
  CronJob, and ingestion capabilities.

### Changed
- **Project renamed: Argus → Kaaval** (కావల్, "guard duty / keeping watch") to avoid
  colliding with the long-running openargus.org network audit project. Repo is now
  `github.com/kaaval/kaaval`, images are `ghcr.io/kaaval/kaaval` and
  `ghcr.io/kaaval/kaaval-dashboard`, env vars are `KAAVAL_*` (were `ARGUS_*`), the
  GitHub Action lives at `.github/actions/kaaval-scan`, and the CLI context file is
  `kaaval.yaml`. Old GitHub URLs redirect; old `argus-k8s` images stay up but frozen.
- Container images now publish to GHCR on every push to `main` (`:edge`, `:sha-*`)
  and on `v*` tags.
- Container entrypoint dispatches: `docker run … scan rbac …` runs the headless CLI,
  no arguments (or `serve`) runs the API server.

### Added
- **Grype report ingestion** (`app/grype_adapter.py`): the second external scanner
  adapter, a pure `parse(report_json, context) -> list[finding_dict]` transform from
  `grype -o json` (`matches[].vulnerability` / `.artifact` / `.fix`) into the same
  finding shape the Trivy adapter emits, tagged `source: "grype"`. Key parity with
  `trivy_adapter.py` is exact, so scoring, remediation, the PDF builder and the
  dashboard consume Grype findings unmodified. CVSS selection skips v2 entries so the
  v2 scale never inflates a score against v3. Contributed by
  [@Diyaaa-12](https://github.com/Diyaaa-12) (#123).
- **Remediation and rule-catalog coverage for the combination-escalation rules**:
  `combo_role_escalation`, `combo_bind_escalation`, `impersonation_grant` and
  `privileged_pod_creation` now carry the same verified benchmark citations
  (CIS 5.1.8, CIS 5.1.4, Kubernetes RBAC Good Practices) and actionable remediation
  text as the single-role rules, so a combo-scan finding is no longer the only kind
  that reaches a user without a fix attached. `docs/rbac-rules.md` gained a
  "Combination-escalation rules" section documenting all four triggers, and the
  per-role table is now explicitly scoped as single-role evaluation. Contributed by
  [@Maqbool61](https://github.com/Maqbool61) (#133).
- **Combination-takeover fixture** (`hack/dev/rbac-fixtures.yaml`): a ServiceAccount
  bound to two separately-innocuous ClusterRoles — one granting `create` on
  roles/clusterroles, the other `escalate` on clusterroles — so the live testbed
  proves the aggregate case. The per-role scan reports no takeover path;
  `evaluate_combo_findings()` reports `combo_role_escalation` (CRITICAL). Contributed
  by [@Maqbool61](https://github.com/Maqbool61) (#152).
- **Trivy report ingestion** (`app/trivy_adapter.py`): a pure
  `parse(report_json, context) -> list[finding_dict]` adapter turning
  `trivy image --format json` (schema v2) output into the same finding shape
  `cve_service._match_cves()` produces, so scoring, remediation, the PDF builder and
  the dashboard consume image-layer CVEs unmodified. Adds additive `source` and
  `image` fields; dedupes on `(cve_id, image, component)`. Contributed by
  [@Diyaaa-12](https://github.com/Diyaaa-12) (#106).
- **CIS 5.1.6 `token_automount` rule**: flags ServiceAccounts whose effective
  automount is on (unset/null/true — `default` SA at MEDIUM, others LOW) and pods that
  re-enable automount over an SA that explicitly opted out. Covers bare Pods plus the
  pod templates of Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs and
  CronJobs in `--manifests` mode. Contributed by
  [@donkk11](https://github.com/donkk11) (#108).
- **Combination-escalation predicates** (`app/effective_access.py`): the Effective
  Access Graph foundation. Aggregates every Role/ClusterRole rule a subject holds
  across all its bindings, then evaluates four predicates that only fire on the
  *combination* — `combo_role_escalation` (create roles + `escalate`),
  `combo_bind_escalation` (create rolebindings + `bind`), `impersonation_grant`
  (`impersonate` on users/groups/serviceaccounts), and `privileged_pod_creation`
  (create pods + a privileged ServiceAccount in the same namespace). Each half is
  harmless alone, so the per-role scan misses all four. Exposed as
  `POST /rbac/combo-scan`. Contributed by
  [@Maqbool61](https://github.com/Maqbool61) (#105).
- **Helm chart skeleton** (`deploy/helm/kaaval`): `Chart.yaml` with a real
  `postgresql` subchart dependency, a fully annotated `values.yaml` mapping each value
  to its `.env.example` key, and a `helm lint` + `helm template` CI job on
  SHA-pinned actions. Contributed by
  [@girosole60](https://github.com/girosole60) (#103).
- **`--version` flag and JUnit XML output** (`--output junit`): version is
  single-sourced from `app.__version__` (fixing the stale hardcoded API version),
  and findings emit as JUnit testcases for GitLab/Jenkins test panes — a clean
  scan emits one passing case instead of an empty suite. Contributed by
  [@donkk11](https://github.com/donkk11) (#81).
- **SARIF `security-severity`**: SARIF rules carry a `security-severity` scaled from
  the per-rule maximum Contextual Risk Score (capped by `MAX_CONTEXTUAL_SCORE`,
  derived from the scoring weight maxima), so GitHub's Security-tab ordering mirrors
  Kaaval's contextual ranking. Contributed by
  [@Diyaaa-12](https://github.com/Diyaaa-12) (#56).
- **RBAC scan diff** (`GET /rbac/scan/diff`): compares the two most recent persisted
  scans and returns `added`, `resolved` and `unchanged_count`, keying findings on
  `(rule_type, role.name, binding.name)` so a finding is tracked across scans rather
  than by list position. Returns empty buckets until at least two scans exist.
  Contributed by [@floze-the-genius](https://github.com/floze-the-genius) (#82).
- **`kaaval doctor`**: a CLI dependency preflight that runs the same deep-health
  checks the API exposes at `GET /health?deep=1` (Postgres, CVE feeds, Kubernetes
  credentials) and prints one `✓`/`✗` line per check, appending the exact `fix:`
  command on failure. Exits 2 when a required dependency is down, 0 otherwise, so it
  drops into a container preflight or a CI step. Also gave the health surface typed
  results (`HealthCheckResult`, `DeepCheckResult`). Contributed by
  [@floze-the-genius](https://github.com/floze-the-genius) (#80).
- **Scheduled in-cluster scans**: `deploy/cronjob.yaml` runs the headless CLI on a
  schedule and applies findings as PolicyReport/ClusterPolicyReport documents —
  init-container scans, pinned-kubectl main container applies, minimal split
  ClusterRoles, hardened pod security context. Contributed by
  [@Maqbool61](https://github.com/Maqbool61) (#59).
- **PolicyReport output** (`--output policyreport`): findings emit as Kubernetes
  Policy WG `wgpolicyk8s.io/v1alpha2` PolicyReport/ClusterPolicyReport documents —
  one report per namespace plus a cluster report — with contextual score,
  remediation, and CIS refs in `properties`. Validated against the wg-policy CRDs
  in a live cluster and consumed by policy-reporter under `source: Kaaval`.
- Roadmap v2: every item tied to a labeled issue and a GitHub milestone
  (v1.2 / v1.3 / v2.0), plus an explicit "how this ladders to CNCF" section.
- RBAC misconfiguration scanning: 11 rules mapped to CIS Kubernetes Benchmark
  v1.12.0 §5.1, with per-finding remediation (kubectl command, why-it-matters,
  benchmark refs, compliance + audit notes).
- Contextual Risk Score engine shared by CVE and RBAC findings — environment, data
  classification, compliance scope, and exposure drive the ranking, with visible
  score factors.
- Headless CLI (`python -m app.cli scan rbac`) for CI/CD: manifests (shift-left) or
  live cluster, `--fail-on-score` / `--fail-on-severity` gating, JSON/table output,
  plus a composite GitHub Action.
- RBAC scan PDF export (`GET /rbac/scan/latest/report.pdf`).
- Kyverno admission-time counterparts of the RBAC rules (`policies/kyverno/`), with
  two policies staged for upstream contribution to `kyverno/policies`.
- Documentation set: architecture, API reference, RBAC rule catalog, contextual-risk
  score formula, CI integration, Trivy/Grype ingestion design.
- Project governance: GOVERNANCE.md, MAINTAINERS.md, ADOPTERS.md, full Contributor
  Covenant v2.1, DCO sign-off requirement, CHANGELOG.

### Fixed
- **Database-backed tests skip cleanly without Postgres**: `pytest tests/` on a fresh
  clone no longer greets a first-time contributor with a raw
  `sqlalchemy.exc.OperationalError` stack trace. The DB-dependent tests probe the
  connection first and skip with an actionable reason naming `DATABASE_URL` and
  `CONTRIBUTING.md`. CI sets `KAAVAL_REQUIRE_DB=1` so an unreachable database there
  still fails loudly instead of silently skipping the coverage. Contributed by
  [@HeaTTap](https://github.com/HeaTTap) (#151).
- **The CIS 5.1.6 acceptance check now runs in CI**: the standalone
  `check_issue7_acceptance.py` script became `tests/test_issue7_acceptance.py`, so the
  `token_automount` severity matrix and the five-output-mode regression guard (token
  findings are the only findings with no `role`/`binding`, and once crashed the
  SARIF/JUnit/PolicyReport builders) are enforced on every run rather than when
  someone remembers to run the script. Contributed by
  [@donkk11](https://github.com/donkk11) (#124).
- **Combination-takeover fixture comments matched to scanner output**: three comments
  in the new fixture described behaviour the scanner does not produce — a "no finding"
  claim for a binding that raises `segmentation_violation`, a MEDIUM severity for a
  rule that scores HIGH when cluster-scoped, and a note deferring
  `combo_role_escalation` to a future issue when the predicates already ship it (#157).
- **RBAC scan diffs surface severity changes**: `GET /rbac/scan/diff` gained a
  `severity_changed` bucket, so a finding that escalates between scans no longer hides
  in `unchanged` — the diff keys on finding identity and compares severity separately.
  Contributed by [@floze-the-genius](https://github.com/floze-the-genius) (#100).
- **Scanner RBAC covers the token-automount inputs**: the `kaaval-scanner-reader`
  ClusterRole in `deploy/cronjob.yaml` and the role documented in
  `docs/ci-integration.md` now grant read on core `serviceaccounts` and `pods`. Without
  them the CIS 5.1.6 rule logged a warning and silently returned no findings in live
  mode for anyone following the documented deployment (#119).
- Documentation corrections found while verifying the above: the `--output` flag table
  omitted the long-shipped `sarif` and `junit` values, `docs/api.md` did not document
  `GET /rbac/scan/diff`, and `docs/ci-integration.md` claimed Kaaval would not flag its
  own scanner role — it does, and has since the `segmentation_violation` rule landed in
  #52, because a cluster-wide read genuinely requires a ClusterRoleBinding (#118, #119).
- CLI exits 2 with an actionable error when the `--manifests` path is missing or
  unreadable, instead of silently reporting a clean scan — `Path.rglob()` swallows
  `EACCES` during traversal, so unreadable directories previously produced a false
  exit 0. Regression tests exercise real chmod-000 conditions. Contributed by
  [@donkk11](https://github.com/donkk11) (#45).

### Removed
- The vestigial CE/EE license gate (`license.py`) and every "Enterprise tier"
  reference. Kaaval is fully open source with no feature gates, aligned with CNCF
  vendor-neutrality standards.

## [1.1.0] - 2026-07-06

First public release, at the time under the name **Argus**.

### Added
- Kubernetes CVE scanning: fingerprints the live cluster (control-plane version +
  running add-ons: ingress-nginx, coredns, metrics-server, CSI drivers) and matches
  against the Kubernetes official CVE feed, OSV, and NVD.
- CVE scan PDF reporting.
- Next.js dashboard (scan results, feed management, settings, login).
- Multi-cluster registration and comparison.
- CI: control-plane pytest against a real Postgres service container; dashboard
  lint + build.
- Apache-2.0 license.

### Removed
- All dead pre-launch "Pro-NDS" enterprise-console code (12 backend routers,
  13 dashboard pages) that called APIs which no longer existed.

[Unreleased]: https://github.com/kaaval/kaaval/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/kaaval/kaaval/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/kaaval/kaaval/releases/tag/v1.1.0
