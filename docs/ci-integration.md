# CI/CD integration

Kaaval gates pipelines on the **Contextual Risk Score**, not a flat severity
threshold. The same wildcard ClusterRole that hard-fails a production/PCI
pipeline can pass with a warning in a dev pipeline — because the committed
risk context says so. Every scanner can `--fail-on HIGH`; this is the part
they can't do.

Two integration modes, one CLI:

- **Shift-left (`--manifests`)** — scan RBAC YAML in the repo (or
  `helm template` output) at PR time, before anything reaches a cluster. No
  cluster credentials needed.
- **Live (`--kubeconfig`)** — scan a real cluster's RBAC state, e.g. after a
  deploy or on a schedule, using a read-only CI service account.

Both run the exact same rule engine and scoring code the Kaaval server uses
(`evaluate_rbac_findings()` + `compute_contextual_score()` +
`build_remediation()`), with no database, auth, or running control plane.

## The CLI

```bash
cd control-plane
pip install -r requirements.txt

# shift-left: scan manifests in ./k8s
python -m app.cli scan rbac --manifests ./k8s/ \
    --context-file kaaval.yaml --fail-on-score 20 --output json

# live: scan the cluster a kubeconfig points at
python -m app.cli scan rbac --kubeconfig ./ci-kubeconfig --fail-on-severity HIGH
```

Or via the published container image (`ghcr.io/kaaval/kaaval` — no build, includes the CLI):

```bash
docker run --rm -v "$PWD/k8s:/scan" -v "$PWD/kaaval.yaml:/scan/kaaval.yaml" \
    ghcr.io/kaaval/kaaval \
    scan rbac --manifests /scan --context-file /scan/kaaval.yaml --fail-on-score 20
```

Tags: `latest` (newest release), `vX.Y.Z` (pinned release), `edge` (tip of main).

> **SELinux hosts (Fedora, RHEL, CentOS Stream):** add `:z` to each volume flag
> (`-v "$PWD/k8s:/scan:z"`) or the container is denied read access to the mount
> and the scan fails with a `PermissionError`.

### Flags

| Flag | Meaning |
|---|---|
| `--manifests PATH` | Scan RBAC YAML at PATH (file or directory, recursive; handles multi-doc YAML and `kind: List`) |
| `--kubeconfig PATH` | Scan the live cluster this kubeconfig points at (falls back to `$KUBECONFIG` / in-cluster / default kubeconfig if omitted) |
| `--context-file PATH` | `kaaval.yaml` risk context (see below). Without it, defaults apply (production/internal/internal, no compliance scope) and a warning is printed |
| `--fail-on-score N` | Exit 1 if any finding's contextual score ≥ N |
| `--fail-on-severity SEV` | Exit 1 if any finding is at/above SEV (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`, case-insensitive) |
| `--output table\|json\|sarif\|junit\|policyreport` | Human table (default), full JSON including remediation objects and score factors, SARIF for the GitHub Security tab (see below), JUnit XML for GitLab/Jenkins test panes, or Kubernetes [PolicyReport](https://github.com/kubernetes-sigs/wg-policy-prototypes/tree/master/policy-report) documents |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan ran; no finding at/above the configured thresholds (or no thresholds set) |
| 1 | Gate failed — at least one finding at/above a threshold |
| 2 | Usage error (bad path, invalid context value, bad flag) |

### `kaaval.yaml` — risk context as code

Commit this next to your manifests. It is the input to the scoring formula
(see [contextual-risk-score.md](contextual-risk-score.md)) and it is
reviewable in PRs like everything else:

```yaml
environment: production            # production | staging | dev
data_classification: pii           # public | internal | pii | financial | phi
compliance_scope: [PCI-DSS]        # any of PCI-DSS, HIPAA, SOC2 (or empty)
exposure: internet-facing          # internet-facing | internal
fail_on_score: 20                  # optional gate; CLI flags override
fail_on_severity: HIGH             # optional gate; CLI flags override
```

A sensible pattern: the dev overlay's `kaaval.yaml` says `environment: dev`
with a high (or no) threshold; the production overlay says
`environment: production` with a strict one. Same manifests, different gates
— by declared risk, not by pipeline copy-paste.

### Shift-left mode limitation

Findings are evaluated per (role, binding) pair. A binding that references a
role **not present in the scanned manifests** (e.g. the built-in
`cluster-admin` ClusterRole) is skipped in `--manifests` mode because there
are no rules to evaluate — live mode catches those, since the cluster knows
the role. Run both: manifests at PR time, live post-deploy.

## GitHub Actions

Use the composite action shipped in this repo:

```yaml
jobs:
  rbac-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kaaval/kaaval/.github/actions/kaaval-scan@main
        with:
          manifests: k8s/
          context-file: k8s/kaaval.yaml
          fail-on-score: "20"
```

Inputs mirror the CLI flags (`manifests`, `kubeconfig`, `context-file`,
`fail-on-score`, `fail-on-severity`, `output`, plus `kaaval-ref` to pin an
Kaaval version). For live-cluster scans in CI, write the service-account
kubeconfig from a secret first:

```yaml
      - run: echo "${{ secrets.CI_KUBECONFIG }}" > ci-kubeconfig
      - uses: kaaval/kaaval/.github/actions/kaaval-scan@main
        with:
          kubeconfig: ci-kubeconfig
          context-file: kaaval.yaml
          fail-on-severity: CRITICAL
```

## GitLab CI

```yaml
kaaval-rbac-scan:
  stage: test
  image: python:3.12-slim
  script:
    - git clone --depth 1 https://github.com/kaaval/kaaval /kaaval
    - pip install -q -r /kaaval/control-plane/requirements.txt
    - cd /kaaval/control-plane
    - python -m app.cli scan rbac
        --manifests "$CI_PROJECT_DIR/k8s"
        --context-file "$CI_PROJECT_DIR/k8s/kaaval.yaml"
        --fail-on-score 20 --output json | tee "$CI_PROJECT_DIR/kaaval-report.json"
  artifacts:
    when: always
    paths: [kaaval-report.json]
```

## Jenkins (declarative)

```groovy
stage('Kaaval RBAC scan') {
    steps {
        sh '''
            git clone --depth 1 https://github.com/kaaval/kaaval kaaval
            pip install -q -r kaaval/control-plane/requirements.txt
            cd kaaval/control-plane
            python -m app.cli scan rbac \
                --manifests "$WORKSPACE/k8s" \
                --context-file "$WORKSPACE/k8s/kaaval.yaml" \
                --fail-on-score 20
        '''
    }
}
```

## Argo CD — verify after deploy (PostSync hook)

GitOps closes the loop with a live scan right after sync. The hook Job fails
the sync's health if the gate trips:

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: kaaval-postsync-scan
  annotations:
    argocd.argoproj.io/hook: PostSync
    argocd.argoproj.io/hook-delete-policy: HookSucceeded
spec:
  template:
    spec:
      serviceAccountName: kaaval-scanner   # read-only RBAC viewer, see below
      restartPolicy: Never
      containers:
        - name: kaaval
          image: <your-registry>/kaaval-control-plane:latest
          command: ["python", "-m", "app.cli", "scan", "rbac",
                    "--fail-on-severity", "CRITICAL"]
```

Running in-cluster with a ServiceAccount needs only read access to RBAC
objects, plus ServiceAccounts and pods for the token-automount rule:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: kaaval-scanner
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["roles", "clusterroles", "rolebindings", "clusterrolebindings"]
    verbs: ["get", "list"]
  # Inputs for the token_automount rule (CIS 5.1.6): the ServiceAccount's
  # automount setting and any pod spec that overrides it.
  - apiGroups: [""]
    resources: ["serviceaccounts", "pods"]
    verbs: ["get", "list"]
```

Kaaval scans its own scanner role, and the honest result is one finding, by
design: `segmentation_violation` (HIGH) on `kaaval-scanner-reader`, because a
namespaced ServiceAccount is granted cluster scope through a
ClusterRoleBinding. That is unavoidable for a cluster-wide read — the whole
point of the rule is to make you justify it rather than hide it. Every verb
here is read-only, and no rule fires on the grants themselves.

## Consuming the JSON in other tooling

`--output json` emits the full result: per-finding `contextual_score`,
`score_factors` (every multiplier, explained), and the `remediation` object
(`action`, `why_it_matters`, `benchmark_refs` with CIS Kubernetes Benchmark
v1.12.0 control IDs, `compliance_note`, `audit_note`). Pipe it to `jq`, post
it as a PR comment, or attach it as a build artifact — the explanation
travels with the finding.

## PolicyReport output (Kubernetes policy ecosystem)

`--output policyreport` emits findings as
[PolicyReport / ClusterPolicyReport](https://github.com/kubernetes-sigs/wg-policy-prototypes/tree/master/policy-report)
documents (`wgpolicyk8s.io/v1alpha2`). The RBAC scanner emits one report
per namespace with findings and a final cluster report even on a clean run.
Treat the output as sensitive.

```bash
umask 077
python -m app.cli scan rbac --kubeconfig ./kubeconfig --context-file kaaval.yaml \
    --output policyreport > reports.yaml
```

Applying the stream directly can leave previously reported findings behind
when a namespace becomes clean. Use the [audit reconciliation guide](rbac-audit.md#optional-report-publication)
for a scoped, reviewed publication from a completed audit Job.

## GitHub Actions — SARIF upload to Security tab

```yaml
- name: Run Kaaval RBAC scan
  run: |
    python -m app.cli scan rbac \
      --manifests ./k8s/ \
      --context-file kaaval.yaml \
      --output sarif > results.sarif

- name: Upload SARIF to GitHub Security tab
  uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: results.sarif
```

A full, runnable version of this (checkout + Python setup + install +
scan + upload, no manual filling-in) is in
[`examples/github-actions/sarif-scan.yml`](../examples/github-actions/sarif-scan.yml) —
it scans the `hack/dev/rbac-fixtures.yaml` testbed out of the box, so you
can copy it in and just swap `--manifests` for your own path.

## Scheduled in-cluster scans (CronJob)

Use the [standalone audit chart and rollout guide](rbac-audit.md) for a
read-only scanner with explicit egress policy. The default schedule is
suspended. A manual scan emits YAML to the Job log without requiring any
report CRDs. The separate operator tool previews explicitly selected scope
and can reconcile owned reports after a successful run.

The older `deploy/cronjob.yaml` grants both containers the same report-writing
identity and starts scheduling immediately. Review [migration steps](rbac-audit.md#migration-and-rollback)
before switching.
