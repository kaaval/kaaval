# Observability

`GET /metrics` on the control plane exposes Prometheus gauges built from the
**latest completed** CVE and RBAC scans (#3):

| Metric | Labels | Meaning |
|---|---|---|
| `kaaval_findings` | `type`, `cluster_id`, `severity` | Finding count in the latest completed scan |
| `kaaval_contextual_score_max` | `type`, `cluster_id` | Highest contextual risk score in that scan |
| `kaaval_last_scan_timestamp_seconds` | `type`, `cluster_id` | Unix time of that scan |

- `type` is `cve` or `rbac`.
- `cluster_id` is `local` for the control plane's own cluster, otherwise the
  UUID of a registered (active) cluster. "Latest" is chosen **per cluster**,
  so a new scan of one cluster never hides another cluster's results. For a
  fleet-wide total use `sum without (cluster_id) (kaaval_findings)`.
- A failed scan does not replace the last completed one; alert on a stale
  `kaaval_last_scan_timestamp_seconds` to catch failing scans.
- Labels contain no cluster names, hostnames, CVE IDs or tenant IDs.

The endpoint is unauthenticated, like most Prometheus scrape targets: restrict
it with a NetworkPolicy or at your ingress.

`prometheusrule.yaml` is an example `PrometheusRule` (Prometheus Operator)
with three alerts: critical findings, high contextual risk, stale scans.
