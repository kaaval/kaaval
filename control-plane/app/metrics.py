"""
Prometheus /metrics surface (#3).

Every scrape reads the *latest persisted* scan results — never historical
rows — so a gauge always describes current posture:

* ``type="cve"``  — the latest completed ``CVEScanResult`` (the control
  plane's own cluster, ``cluster_id="local"``) plus, for every active
  registered cluster, that cluster's latest completed ``K8sCVEScanResult``
  (``cluster_id=<registration UUID>``).
* ``type="rbac"`` — the latest completed ``RBACScanResult``
  (``cluster_id="local"``).

Multi-cluster aggregation: "latest" is chosen per cluster, so a new scan of
one cluster replaces only that cluster's series and never hides another
cluster's results. Use ``sum without (cluster_id)`` for a fleet-wide view.

A failed scan does not replace the last completed one, so a scan error never
zeroes the finding counts; alert on ``kaaval_last_scan_timestamp_seconds``
going stale instead. Labels carry only type, cluster UUID and severity — no
cluster names, hostnames, CVE IDs or tenant IDs.
"""

import datetime

from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Gauge, generate_latest
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import models

__all__ = ["CONTENT_TYPE_LATEST", "collect_metrics"]

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
LOCAL_CLUSTER = "local"


def _epoch_seconds(ts: datetime.datetime) -> float:
    # Columns are written with naive datetime.utcnow(); treat naive as UTC.
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=datetime.timezone.utc)
    return ts.timestamp()


def _latest_completed(db: Session, model):
    return (
        db.query(model)
        .filter(model.status == "completed")
        .order_by(model.scanned_at.desc())
        .first()
    )


def _latest_completed_per_cluster(db: Session) -> list:
    latest = (
        db.query(
            models.K8sCVEScanResult.cluster_id.label("cluster_id"),
            func.max(models.K8sCVEScanResult.scanned_at).label("scanned_at"),
        )
        .filter(models.K8sCVEScanResult.status == "completed")
        .group_by(models.K8sCVEScanResult.cluster_id)
        .subquery()
    )
    rows = (
        db.query(models.K8sCVEScanResult)
        .join(
            latest,
            (models.K8sCVEScanResult.cluster_id == latest.c.cluster_id)
            & (models.K8sCVEScanResult.scanned_at == latest.c.scanned_at),
        )
        .join(models.ClusterRegistration,
              models.ClusterRegistration.id == models.K8sCVEScanResult.cluster_id)
        .filter(models.K8sCVEScanResult.status == "completed")
        .filter(models.ClusterRegistration.active.is_(True))
        .all()
    )
    # Two completed scans of one cluster with an identical timestamp: keep one,
    # deterministically, rather than double-counting.
    by_cluster = {}
    for row in sorted(rows, key=lambda r: str(r.id)):
        by_cluster.setdefault(row.cluster_id, row)
    return list(by_cluster.values())


def collect_metrics(db: Session) -> bytes:
    """Render the latest CVE and RBAC scan results as Prometheus exposition format."""
    registry = CollectorRegistry()
    findings_gauge = Gauge(
        "kaaval_findings",
        "Findings in the latest completed scan, by type, cluster and severity",
        ["type", "cluster_id", "severity"],
        registry=registry,
    )
    score_gauge = Gauge(
        "kaaval_contextual_score_max",
        "Highest contextual risk score in the latest completed scan",
        ["type", "cluster_id"],
        registry=registry,
    )
    last_scan_gauge = Gauge(
        "kaaval_last_scan_timestamp_seconds",
        "Unix time of the latest completed scan",
        ["type", "cluster_id"],
        registry=registry,
    )

    scans = []  # (type, cluster_id label, scan row)
    cve_local = _latest_completed(db, models.CVEScanResult)
    if cve_local is not None:
        scans.append(("cve", LOCAL_CLUSTER, cve_local))
    for row in _latest_completed_per_cluster(db):
        scans.append(("cve", str(row.cluster_id), row))
    rbac_local = _latest_completed(db, models.RBACScanResult)
    if rbac_local is not None:
        scans.append(("rbac", LOCAL_CLUSTER, rbac_local))

    for kind, cluster_id, scan in scans:
        findings = scan.findings or []
        counts = dict.fromkeys(SEVERITIES, 0)
        for finding in findings:
            severity = str(finding.get("severity") or "UNKNOWN").upper()
            counts[severity if severity in counts else "UNKNOWN"] += 1
        for severity, count in counts.items():
            findings_gauge.labels(type=kind, cluster_id=cluster_id, severity=severity).set(count)

        scores = [float(f["contextual_score"]) for f in findings
                  if f.get("contextual_score") is not None]
        score_gauge.labels(type=kind, cluster_id=cluster_id).set(max(scores, default=0.0))

        if scan.scanned_at is not None:
            last_scan_gauge.labels(type=kind, cluster_id=cluster_id).set(
                _epoch_seconds(scan.scanned_at)
            )

    return generate_latest(registry)
