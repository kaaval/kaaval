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
going stale instead. ``kaaval_cluster_registered`` lists every active
registered cluster, so a cluster that has never completed a scan can be
alerted on too. Labels carry only type, cluster UUID and severity — no
cluster names, hostnames, CVE IDs or tenant IDs.

Scope: this is an operator-wide view. ``CVEScanResult`` and
``RBACScanResult`` carry no tenant, and registered clusters of every tenant
are included, so the route is protected by ``require_metrics_token``: a
dedicated bearer token for Prometheus (``KAAVAL_METRICS_TOKEN``). Without a
configured token the endpoint is disabled.
"""

import datetime
import math
import os
import secrets
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Gauge, generate_latest
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import models

__all__ = ["CONTENT_TYPE_LATEST", "collect_metrics", "require_metrics_token"]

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
        .order_by(model.scanned_at.desc(), model.id.desc())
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
    # Two completed scans of one cluster with an identical timestamp: keep one
    # rather than double-counting, with the same id tie-break as
    # _latest_completed. (There is no insertion-sequence column to prefer.)
    by_cluster = {}
    for row in sorted(rows, key=lambda r: str(r.id), reverse=True):
        by_cluster.setdefault(row.cluster_id, row)
    return list(by_cluster.values())


def _score(finding: dict):
    value = finding.get("contextual_score")
    if isinstance(value, bool):  # JSON true/false is not a score
        return None
    try:
        score = float(value)
    except (TypeError, ValueError, OverflowError):  # e.g. a 400-digit integer
        return None
    return score if math.isfinite(score) else None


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

    registered_gauge = Gauge(
        "kaaval_cluster_registered",
        "1 for every active registered cluster, scanned or not",
        ["cluster_id"],
        registry=registry,
    )
    for (cluster_id,) in db.query(models.ClusterRegistration.id).filter(
        models.ClusterRegistration.active.is_(True)
    ).all():
        registered_gauge.labels(cluster_id=str(cluster_id)).set(1)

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
        # JSON columns have no schema: skip anything that is not a finding
        # object instead of failing the whole scrape.
        raw = scan.findings if isinstance(scan.findings, list) else []
        findings = [f for f in raw if isinstance(f, dict)]
        counts = dict.fromkeys(SEVERITIES, 0)
        for finding in findings:
            severity = str(finding.get("severity") or "UNKNOWN").upper()
            counts[severity if severity in counts else "UNKNOWN"] += 1
        for severity, count in counts.items():
            findings_gauge.labels(type=kind, cluster_id=cluster_id, severity=severity).set(count)

        scores = [score for score in map(_score, findings) if score is not None]
        score_gauge.labels(type=kind, cluster_id=cluster_id).set(max(scores, default=0.0))

        if scan.scanned_at is not None:
            last_scan_gauge.labels(type=kind, cluster_id=cluster_id).set(
                _epoch_seconds(scan.scanned_at)
            )

    return generate_latest(registry)


# ── Scrape authentication ──────────────────────────────────────────────────────

METRICS_TOKEN_ENV = "KAAVAL_METRICS_TOKEN"

_metrics_bearer = HTTPBearer(
    auto_error=False,
    scheme_name="MetricsToken",
    description=f"Dedicated Prometheus scrape token ({METRICS_TOKEN_ENV}).",
)


def _configured_metrics_token() -> Optional[str]:
    """The scrape token, or None when /metrics is disabled.

    Read per request, like KAAVAL_MAX_REQUEST_BODY_MB. Surrounding whitespace
    is ignored, so a token mounted from a Secret file that ends in a newline
    still works, and a blank value counts as unset.
    """
    token = os.environ.get(METRICS_TOKEN_ENV, "").strip()
    return token or None


def require_metrics_token(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_metrics_bearer),
) -> None:
    """Gate for GET /metrics. Runs before the route opens a database session.

    * No token configured: 404, exactly as if the route did not exist.
    * Missing, malformed or wrong ``Authorization: Bearer`` credentials: 401.
    """
    expected = _configured_metrics_token()
    if expected is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    presented = credentials.credentials if credentials is not None else ""
    # Constant-time comparison of bytes, so response timing does not reveal
    # how much of a guessed token was right. Header values arrive decoded as
    # latin-1, so encoding back gives the exact bytes the client sent; a client
    # such as Prometheus sends a configured token as UTF-8.
    if not presented or not secrets.compare_digest(
        presented.encode("latin-1"),
        expected.encode("utf-8", "surrogateescape"),
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
