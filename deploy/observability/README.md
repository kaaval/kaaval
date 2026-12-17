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

**Access.** `/metrics` is an operator-wide view: it covers every tenant's
registered clusters plus the tenant-less local CVE/RBAC scans. It is
protected by a dedicated bearer token for Prometheus and is **off by
default**:

| `KAAVAL_METRICS_TOKEN` on the control plane | `GET /metrics` |
|---|---|
| unset or blank | `404`: the endpoint is disabled |
| set; `Authorization: Bearer <token>` missing or wrong | `401`: nothing is read from the database |
| set; correct token | `200`: the metrics |

Surrounding whitespace in the configured value is ignored, so a token stored
with a trailing newline still matches. A disabled endpoint or a rejected
token both show up as `up == 0`, so `KaavalMetricsDown` catches a
misconfigured scrape.

Create one Secret and give it to both sides:

```bash
kubectl -n kaaval create secret generic kaaval-metrics-token \
  --from-literal=token="$(openssl rand -hex 32)"
```

Control plane (container env):

```yaml
env:
  - name: KAAVAL_METRICS_TOKEN
    valueFrom:
      secretKeyRef: { name: kaaval-metrics-token, key: token }
```

Prometheus, with the same Secret mounted as a file in its pod (with the
Prometheus Operator, list it under `spec.secrets` of the `Prometheus`
resource and it is mounted at `/etc/prometheus/secrets/kaaval-metrics-token/`):

```yaml
scrape_configs:
  - job_name: kaaval
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/kaaval-metrics-token/token
    static_configs:
      - targets: ["kaaval-control-plane.kaaval.svc:8000"]
```

With a `ServiceMonitor` instead, reference the Secret from the endpoint
(it must live in the ServiceMonitor's namespace):

```yaml
endpoints:
  - port: http
    path: /metrics
    authorization:
      type: Bearer
      credentials: { name: kaaval-metrics-token, key: token }
```

Adjust the namespace, service name and port to your install. With
`deploy/docker-compose.yml`, set `KAAVAL_METRICS_TOKEN` in the environment
before `docker compose up`.

`prometheusrule.yaml` is an example `PrometheusRule` (Prometheus Operator)
with five alerts: critical findings, high contextual risk, stale scans,
registered clusters that have never completed a scan, and scrape target down.
