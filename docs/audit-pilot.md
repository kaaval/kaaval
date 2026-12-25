# Try the Kaaval Helm audit

**Goal** — Verify that one read-only Job produces a complete report while the cluster blocks unrelated traffic. A failed or partial trial is useful feedback. Use existing authorized staging capacity. Do not provision a new cloud cluster for this exercise. Only the offline render is needed for a first contribution.

## Choose a trial

| Environment | What to check | Current evidence |
|---|---|---|
| Offline | Lint and render the archive and source. Compare objects and review the six list permissions. | Tested locally |
| kind with Cilium | API-only scan, DNS option, unrelated destination denied, label-only pod denied | Tested locally |
| EKS, GKE or AKS | Identify the actual policy engine, resolver, endpoint translation and admission rules. Test each platform separately. | Independent trials needed |
| OpenShift | Enable project-assigned IDs. Confirm the effective SCC, assigned UID and readable token without policy exceptions. | High UID simulated in kind. SCC test pending |
| Private registry | Preserve the image digest. Use an existing namespace-scoped pull Secret. Verify an uncached pull on an authorized node. | Rendering and API validation only |
| Other enforcing CNI | Use reviewed API host and port pairs. Test DNS, denied egress and API connectivity on the same policy. | Standard policy passed Kubernetes dry-run only |

## Run the test

1. Follow the [offline preview](rbac-audit.md#preview-without-cluster-access). Check that the schedule is suspended, the image uses a digest and the scanner has no report write grants.
2. For a live trial, confirm the operator-approved context, fresh dedicated namespace, CNI enforcement and log access. Select one [network policy](rbac-audit.md#pick-one-network-policy). The provider name alone cannot tell you which mode to pick.
3. Follow [install and run once](rbac-audit.md#install-and-run-once). Record preparation time separately. Time from starting Helm install through completion of the first manual Job. Record whether the image was cached. Verify a final ClusterPolicyReport and inspect the log privately. An empty findings list can be valid.
4. Use the guide's controlled listener test. Without a verified blocked connection, mark isolation **untested**. Never probe unrelated services. Report whether the API worked and whether DNS matched the selected setting.
5. Publication is optional. With explicit operator approval, follow [report reconciliation](rbac-audit.md#optional-report-publication) against an approved test scope only. Confirm repeat publication skips unchanged reports. Keep the schedule suspended and use the [rollback steps](rbac-audit.md#migration-and-rollback) after testing.

## Send sanitized feedback

Share sanitized trial results in [the open pilot thread](https://github.com/kaaval/kaaval/issues/253). For a different first-run question use the [feedback form](https://github.com/kaaval/kaaval/issues/new?template=first_run.yml). An agent may draft the summary for an operator to review. Publish only with permission. Report security issues privately using [SECURITY.md](../SECURITY.md).

```text
Chart / scanner / Helm / Kubernetes versions
Platform and CNI mode
Setup time / install through Job completion / cached image yes or no
Scan and final cluster report       pass / fail / skipped
API, DNS, controlled deny test      pass / fail / skipped for each
OpenShift or private mirror check   pass / fail / skipped
First confusing step or failure category
```

Omit private values, paths, resource names, network addresses, registry URLs, identities, tokens, kubeconfigs, raw findings, logs and screenshots.
