# Run an isolated RBAC audit with Helm

The [standalone chart](../deploy/helm/kaaval-audit) runs the digest-pinned Kaaval 1.2.0 CLI. It needs neither PostgreSQL nor the dashboard. A manual Job reads live RBAC state and emits sensitive PolicyReport YAML to its logs. Scheduling starts suspended. Only [optional publication](#optional-report-publication) requires report CRDs and an operator with write access.

Use a **new, dedicated namespace** in an authorized test cluster with Kubernetes 1.27+, Helm 3 and kubectl. The isolation policy affects **all** pods in that namespace. Use one release per namespace. The chart rejects `default`, `kube-*`, `openshift` and `openshift-*` namespaces. Check current grants, admission controls and log retention before installing.

## Preview without cluster access

Run from the repository root. Helm renders chart 0.2.0 locally. The scanner version remains 1.2.0. The standalone chart has no database dependency.

```bash
helm lint deploy/helm/kaaval-audit -n kaaval-system --strict
helm template pilot deploy/helm/kaaval-audit -n kaaval-system
```

See the [chart distribution guide](chart-release.md) for signing and post-publication checks. For a portable archive, run `helm package deploy/helm/kaaval-audit`. Treat an archive as a local build until you have independently verified its source. Use the separate [pilot checklist](audit-pilot.md) for an independent platform trial.

## Pick one network policy

| Setting | Intended behavior |
|---|---|
| Default `network.mode=cilium` | Matches the release, scanner label and ServiceAccount. Allows the [kube-apiserver entity](https://docs.cilium.io/en/stable/security/policy/layer3/) on TCP 443 and 6443. No hardcoded addresses. |
| `network.mode=standard` | Matches the release and scanner labels. Supply individual API host CIDRs and TCP ports. Verify CNI enforcement. |
| `network.allowDNS=true` | Adds TCP and UDP 53 to kube-system pods labeled k8s-app=kube-dns in either mode. |

Start with DNS disabled. The in-cluster client can use the injected API address. DNS access may forward external names. Check for NodeLocal DNSCache and different resolver labels. No external CVE feed is needed for this RBAC audit. Review additional policies, host exceptions and control-plane identity after endpoint rotation. Avoid stacking the old and new policy examples.

Run from the repository root in Bash. The source chart is under `deploy/helm/kaaval-audit`. For a packaged chart set `chart` to its .tgz path. Set CTX explicitly to a reviewed test context.

```bash
set -euo pipefail
: "${CTX:?Set CTX to your approved test context}"
k() { kubectl --context "$CTX" "$@"; }
h() { helm --kube-context "$CTX" --namespace kaaval-system "$@"; }
chart=deploy/helm/kaaval-audit
k get nodes
k get service kubernetes -n default -o wide
k get endpointslices.discovery.k8s.io -n default -l kubernetes.io/service-name=kubernetes -o wide
k get pods -n kube-system -l k8s-app=kube-dns --show-labels
```

For Cilium, confirm the agents are ready, managing the target pods and enforcing policies.

```bash
k wait --for=condition=Established crd/ciliumnetworkpolicies.cilium.io --timeout=60s
opts=(--set network.mode=cilium)
```

For standard policy, replace the documentation-only addresses below with reviewed values in a private YAML file. [Kubernetes address translation](https://kubernetes.io/docs/concepts/services-networking/network-policies/#network-traffic-filtering) may occur before or after policy evaluation. Verify the Service or backend view with your CNI, including every HA endpoint. Refresh the list on rotation. Use one /32 or /128 per entry.

```yaml
network:
  mode: standard
  apiServers:
    - cidr: 192.0.2.10/32
      port: 6443
    - cidr: 2001:db8::10/128
      port: 443
```

For this alternative use `opts=(-f /path/to/reviewed-values.yaml)` instead of the Cilium block. Review [the staging risk context](../deploy/helm/kaaval-audit/values.yaml) and supply overrides for your environment. Preserve these options for upgrades.

## OpenShift and registry mirrors

For an authorized OpenShift project that assigns workload IDs, append `opts+=(--set openshift.enabled=true)` to your selected network options in Bash. This omits the fixed user ID, group ID and filesystem group. Non-root execution, runtime-default seccomp, a read-only root filesystem and dropped capabilities remain in effect. Check the admitted pod and [OpenShift security context constraints](https://docs.redhat.com/en/documentation/openshift_container_platform/4.19/html/authentication_and_authorization/managing-pod-security-policies). Do not grant extra privileges to make a failed admission pass.

For a private registry, point `image.repository` at a fully qualified registry path. Mirror the complete image index without rewriting its digest. The chart appends its pinned SHA-256 digest. Tags, credentials in the repository string and digest overrides are unsupported. Supply only [existing pull Secret references](https://kubernetes.io/docs/concepts/containers/images/#specifying-imagepullsecrets-on-a-pod) from the release namespace. No Secret read permission is added to the scanner.

Example override file for an authenticated mirror and a custom scoring context. Remove the pull Secret entry for anonymous mirrors. Keep your network settings in the previously selected options.

```yaml
image:
  repository: registry.example.com:8443/security/kaaval
imagePullSecrets:
  - name: kaaval-pull
context:
  environment: staging
  data_classification: internal
  compliance_scope: [PCI-DSS, SOC2]
  exposure: internal
```

Append `opts+=(-f /path/to/reviewed-mirror.yaml)` before installation. Use `dev`, `staging` or `production` for environment and `internal` or `internet-facing` for exposure. The CLI reads the mounted YAML and runs `scan rbac --output policyreport`.

## Install and run once

The namespace manifest enables restricted Pod Security. Creation deliberately stops if the namespace exists. For a pre-provisioned dedicated project, review its labels and permissions first and skip only the creation command. For a private registry, have the operator provision the pull Secret in that namespace before installing. The scanner lists Roles, ClusterRoles, both binding types, Pods and ServiceAccounts only. Pod specs may contain sensitive values. Restrict workload creation, token use, ConfigMap updates, exec, Job management and log access. Check wider grants inherited from other bindings.

```bash
k create -f deploy/audit/namespace.yaml
```

With the namespace ready, review the server dry-run and install. The Helm notes include commands for the selected release. Run a single manual Job even if both the notes and this guide are open. On a prepared Cilium cluster the install command alone is `helm --kube-context "$CTX" install pilot "$chart" --namespace kaaval-system`. It leaves the schedule suspended.

```bash
h template pilot "$chart" "${opts[@]}" | k apply --dry-run=server --validate=strict -f -
h install pilot "$chart" "${opts[@]}"
k -n kaaval-system get cronjob pilot-audit
job="audit-$(date +%s)"
k -n kaaval-system create job --from=cronjob/pilot-audit "$job"
k -n kaaval-system wait --for=condition=complete "job/$job" --timeout=330s
```

Inspect the successful pod privately. A completed scan can contain findings. Commands below retain sensitive YAML locally. Check the destination before sharing any output.

```bash
umask 077
pod=$(k -n kaaval-system get pods -l "batch.kubernetes.io/job-name=$job" --field-selector=status.phase=Succeeded -o name)
[[ "$pod" == pod/* && "$pod" != *$'\n'* ]] || exit 1
k -n kaaval-system logs "$pod" -c kaaval --tail=-1 > "$job.yaml"
grep '^kind:' "$job.yaml" | sort | uniq -c
```

Check an approved listener from a control pod first. A tokenless probe using the scanner labels and account should reach the API, fail to reach the listener and reject inbound connections. Verify DNS lookup and TCP 53 according to the selected option. Test an unrelated pod too. On Cilium repeat with the scanner labels and a different account. Inspect policy verdicts, for example with `hubble observe --namespace kaaval-system --follow` on the correct cluster. A successful Job alone cannot prove isolation.

## Optional report publication

Use the [operator helper](../deploy/audit/reconcile.py) on a trusted workstation with Python 3.9+, PyYAML and kubectl. It takes a specific completed Job from the same context. Keep the audit namespace under operator control. The pod writes a SHA-256 digest to its [termination message](https://kubernetes.io/docs/tasks/debug/debug-application/determine-reason-pod-failure/). This detects truncated output. Anyone who can modify the workload could fabricate both the report and digest.

The operator needs get on Jobs and the CronJob, list on Pods, get on pod logs and get on the requested report objects. Grant update only for named `kaaval-rbac` reports in approved scopes. Use a separate temporary identity for first creation if needed. [Top-level create cannot be restricted by resourceNames](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources). The chart grants no report access.

```bash
k api-resources --api-group=wgpolicyk8s.io
k get crd policyreports.wgpolicyk8s.io clusterpolicyreports.wgpolicyk8s.io
: "${TARGET:?Set TARGET to a reviewed report namespace}"
review=(python3 deploy/audit/reconcile.py --context "$CTX" --namespace kaaval-system --release pilot --job "$job" --target "$TARGET")
"${review[@]}"
```

For both scopes, confirm both CRDs serve wgpolicyk8s.io/v1alpha2. Repeat `--target` for additional approved namespaces. Add `--cluster` explicitly to include the ClusterPolicyReport. The preview displays counts. Inspect the underlying findings privately before writing.

- First publication uses `"${review[@]}" --apply --allow-create`. Subsequent updates use `"${review[@]}" --apply`. Rebuild the command with the new Job name for each scan.
- An omitted namespace can mean remediation or lost coverage. Inspect scan scope and diagnostics first. Only after confirming coverage, preview with `--clear-missing` and then use `--clear-missing --apply` to empty an owned report. The helper never deletes reports or changes unselected namespaces.
- The helper checks the successful pod, digest and report structure. It refuses failed, incomplete, future-dated and over-24-hour-old runs. Existing reports must match the audit owner. Older or overlapping runs cannot replace newer results. A repeat of the same Job skips already published objects.
- Before writing, each operation must pass server-side dry-run. Updates preserve [resourceVersion](https://kubernetes.io/docs/reference/using-api/api-concepts/#updates-to-existing-resources). Multiple writes can still partially succeed. Inspect conflicts and rerun the preview before retrying.
- If a scan emits diagnostics, the wrapper withholds YAML and exits 2. Check event history, permissions, API access, context and resource limits privately. Rerun after correction. Preserve the last good results on failure. Monitor Job completion and the report annotation `kaaval.io/scan-completed` separately. A missed schedule leaves old reports in place.

## Scheduling

After the boundary tests pass, use `h upgrade pilot "$chart" "${opts[@]}" --set suspend=false` to enable the daily 02:00 UTC scan. This schedules scans only. Invoke the operator helper separately for each publication. No ongoing publisher is installed. Manual Jobs can overlap the schedule. Avoid concurrent runs. Each Job has a five-minute deadline and one retry.

## Migration and rollback

The earlier [CronJob](../deploy/cronjob.yaml) grants scanner and publisher containers the same report-writing identity. Suspend the old schedule first, wait for active Jobs to finish and review the old ClusterRoleBindings. Installing this chart cannot revoke grants from other bindings. Archive earlier reports and review ownership before publishing. The helper refuses to take over unmarked reports.

To pause, upgrade with the same options and `--set suspend=true`. Let active Jobs finish. Keep isolation in place until all scan pods have stopped. Uninstall this release with `h uninstall pilot` only after checking manual Jobs. The dedicated namespace and separately published reports remain. Never delete a shared namespace during rollback.

## Verification scope

Local kind tests used Kubernetes 1.34.0 and Cilium 1.20.6. The chart ran in both Cilium modes. In a disposable namespace one finding cleared after the test account changed. Removing Pod listing caused both attempts to exit 2 and preserved the existing report. Standard dual-stack policy passed server-side validation. The 0.2.0 pilot preserved custom settings on upgrade from 0.1.0. A manually assigned high UID worked in kind. OpenShift admission, authenticated mirror pulls, enforcement with other CNIs, managed clusters, IP rotation and large log streams still need independent testing. Contributors can share sanitized version numbers, CNI settings and pass/fail outcomes using the [pilot checklist](audit-pilot.md). Omit hostnames, addresses, account names, raw logs, report contents and credentials.
