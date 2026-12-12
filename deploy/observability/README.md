# Observability

`GET /metrics` on the control plane exposes Prometheus gauges built from the
**latest completed** CVE and RBAC scans (#3):

| Metric | Labels | Meaning |
|---|---|---|
| `kaaval_findings` | `type`, `cluster_id`, `severity` | Finding count in the latest completed scan |
| `kaaval_contextual_score_max` | `type`, `cluster_id` | Highest contextual risk score in that scan |
| `kaaval_last_scan_timestamp_seconds` | `type`, `cluster_id` | Unix time of that scan |
| `kaaval_cluster_registered` | `cluster_id` | 1 for every active registered cluster, scanned or not |

- `type` is `cve` or `rbac`.
- `cluster_id` is `local` for the control plane's own cluster, otherwise the
  UUID of a registered (active) cluster. "Latest" is chosen **per cluster**,
  so a new scan of one cluster never hides another cluster's results. For a
  fleet-wide total use `sum without (cluster_id) (kaaval_findings)`.
- A failed scan does not replace the last completed one. A stale
  `kaaval_last_scan_timestamp_seconds` catches scans that start failing; a
  `kaaval_cluster_registered` series with no timestamp catches a cluster
  that has never completed a scan. Neither can fire if `/metrics` is not
  being scraped, which `KaavalMetricsDown` (`up == 0`) covers.
- Labels contain no cluster names, hostnames, CVE IDs or tenant IDs.

**Scope and access.** `/metrics` is an operator-wide view: it is
unauthenticated (like most Prometheus scrape targets) and covers every
tenant's registered clusters plus the tenant-less local CVE/RBAC scans.
Restrict who can reach it with a NetworkPolicy or at your ingress.

`prometheusrule.yaml` is an example `PrometheusRule` (Prometheus Operator)
with five alerts: critical findings, high contextual risk, stale scans,
registered clusters that have never completed a scan, and scrape target down.
