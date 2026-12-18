"""
Tests for the /metrics collector (#3), against in-memory SQLite — no Docker.

The core requirement: metrics reflect only the *latest persisted* CVE and RBAC
scans, chosen per cluster, so one cluster's new scan never hides another's.
"""

import datetime
import os
import uuid

import pytest

os.environ.setdefault("KAAVAL_ADMIN_PASSWORD", "test-admin-password")

from fastapi.testclient import TestClient
from prometheus_client.parser import text_string_to_metric_families
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import database, models
from app.metrics import CONTENT_TYPE_LATEST, collect_metrics

# Not all-zero: SQLite gives a "UUID" column numeric affinity and would store
# the all-zero hex string as the integer 0, breaking reloads.
TENANT_ID = uuid.UUID("7e3a5b1c-9d2f-4e6a-8b0c-a1b2c3d4e5f6")
T0 = datetime.datetime(2026, 12, 1, 10, 0, 0)


_opened = []  # (session, engine) pairs made by _session(), closed after each test


@pytest.fixture(autouse=True)
def _close_test_databases():
    yield
    while _opened:
        db, engine = _opened.pop()
        db.close()
        engine.dispose()


def _session(threadsafe: bool = False):
    # threadsafe=True is needed by the HTTP route test: FastAPI runs sync
    # handlers in a threadpool, so SQLite needs check_same_thread=False and a
    # StaticPool (otherwise each connection gets its own empty :memory: DB).
    if threadsafe:
        engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
    else:
        engine = create_engine("sqlite:///:memory:")
    models.Base.metadata.create_all(bind=engine)
    db = sessionmaker(bind=engine)()
    db.add(models.Tenant(id=TENANT_ID, name="Default"))
    db.commit()
    _opened.append((db, engine))
    return db


def _finding(severity, score):
    return {"severity": severity, "contextual_score": score, "title": f"{severity} finding"}


def _cluster(db, name, active=True):
    cluster = models.ClusterRegistration(
        id=uuid.uuid4(), tenant_id=TENANT_ID, name=name,
        api_server_url=f"https://{name}.example:6443", bearer_token="x", active=active,
    )
    db.add(cluster)
    db.commit()
    return cluster


def _cluster_scan(db, cluster, scanned_at, findings, status="completed"):
    db.add(models.K8sCVEScanResult(
        id=uuid.uuid4(), cluster_id=cluster.id, tenant_id=TENANT_ID,
        scanned_at=scanned_at, findings=findings, status=status,
        affected_count=len(findings),
    ))
    db.commit()


def _samples(db):
    """Parse the exposition output into {(name, frozenset(labels)): value}."""
    out = {}
    for family in text_string_to_metric_families(collect_metrics(db).decode()):
        for sample in family.samples:
            out[(sample.name, frozenset(sample.labels.items()))] = sample.value
    return out


def _get(samples, name, **labels):
    return samples.get((name, frozenset(labels.items())))


def test_empty_database_renders_valid_exposition_with_no_series():
    samples = _samples(_session())
    assert samples == {}


def test_only_the_latest_rbac_scan_contributes():
    db = _session()
    db.add(models.RBACScanResult(
        id=uuid.uuid4(), scanned_at=T0, status="completed",
        findings=[_finding("HIGH", 80.0), _finding("HIGH", 70.0), _finding("MEDIUM", 40.0)],
    ))
    db.add(models.RBACScanResult(
        id=uuid.uuid4(), scanned_at=T0 + datetime.timedelta(hours=1), status="completed",
        findings=[_finding("MEDIUM", 30.0)],
    ))
    db.commit()

    s = _samples(db)
    assert _get(s, "kaaval_findings", type="rbac", cluster_id="local", severity="HIGH") == 0
    assert _get(s, "kaaval_findings", type="rbac", cluster_id="local", severity="MEDIUM") == 1
    assert _get(s, "kaaval_contextual_score_max", type="rbac", cluster_id="local") == 30.0
    expected_ts = (T0 + datetime.timedelta(hours=1)).replace(tzinfo=datetime.timezone.utc).timestamp()
    assert _get(s, "kaaval_last_scan_timestamp_seconds", type="rbac", cluster_id="local") == expected_ts


def test_only_the_latest_local_cve_scan_contributes():
    db = _session()
    db.add(models.CVEScanResult(
        id=uuid.uuid4(), scanned_at=T0, status="completed",
        findings=[_finding("CRITICAL", 95.0)],
    ))
    db.add(models.CVEScanResult(
        id=uuid.uuid4(), scanned_at=T0 + datetime.timedelta(days=1), status="completed",
        findings=[_finding("LOW", 10.0), _finding("LOW", 12.5)],
    ))
    db.commit()

    s = _samples(db)
    assert _get(s, "kaaval_findings", type="cve", cluster_id="local", severity="CRITICAL") == 0
    assert _get(s, "kaaval_findings", type="cve", cluster_id="local", severity="LOW") == 2
    assert _get(s, "kaaval_contextual_score_max", type="cve", cluster_id="local") == 12.5


def test_two_clusters_new_scan_replaces_only_its_own_cluster():
    """Maintainer's case: two scans in cluster A, one scan in cluster B.
    A's older findings must disappear; B's latest findings must stay visible."""
    db = _session()
    a = _cluster(db, "cluster-a")
    b = _cluster(db, "cluster-b")
    _cluster_scan(db, a, T0, [_finding("CRITICAL", 99.0), _finding("HIGH", 75.0)])
    _cluster_scan(db, b, T0 + datetime.timedelta(minutes=30), [_finding("HIGH", 60.0)])
    _cluster_scan(db, a, T0 + datetime.timedelta(hours=1), [_finding("LOW", 15.0)])

    s = _samples(db)
    a_id, b_id = str(a.id), str(b.id)
    # Cluster A: only its second scan counts.
    assert _get(s, "kaaval_findings", type="cve", cluster_id=a_id, severity="CRITICAL") == 0
    assert _get(s, "kaaval_findings", type="cve", cluster_id=a_id, severity="HIGH") == 0
    assert _get(s, "kaaval_findings", type="cve", cluster_id=a_id, severity="LOW") == 1
    assert _get(s, "kaaval_contextual_score_max", type="cve", cluster_id=a_id) == 15.0
    # Cluster B: untouched by A's newer scan.
    assert _get(s, "kaaval_findings", type="cve", cluster_id=b_id, severity="HIGH") == 1
    assert _get(s, "kaaval_contextual_score_max", type="cve", cluster_id=b_id) == 60.0
    b_ts = (T0 + datetime.timedelta(minutes=30)).replace(tzinfo=datetime.timezone.utc).timestamp()
    assert _get(s, "kaaval_last_scan_timestamp_seconds", type="cve", cluster_id=b_id) == b_ts
    # Fleet-wide sum is the sum of each cluster's latest scan, nothing older.
    fleet_high = sum(v for (name, labels), v in s.items()
                     if name == "kaaval_findings" and ("severity", "HIGH") in labels)
    assert fleet_high == 1


def test_failed_scan_does_not_replace_last_completed_scan():
    db = _session()
    a = _cluster(db, "cluster-a")
    _cluster_scan(db, a, T0, [_finding("HIGH", 70.0)])
    _cluster_scan(db, a, T0 + datetime.timedelta(hours=1), [], status="failed")

    s = _samples(db)
    assert _get(s, "kaaval_findings", type="cve", cluster_id=str(a.id), severity="HIGH") == 1
    t0 = T0.replace(tzinfo=datetime.timezone.utc).timestamp()
    assert _get(s, "kaaval_last_scan_timestamp_seconds", type="cve", cluster_id=str(a.id)) == t0


def test_failed_local_scans_do_not_replace_last_completed_scans():
    db = _session()
    later = T0 + datetime.timedelta(hours=1)
    db.add(models.RBACScanResult(id=uuid.uuid4(), scanned_at=T0, status="completed",
                                 findings=[_finding("HIGH", 70.0)]))
    db.add(models.RBACScanResult(id=uuid.uuid4(), scanned_at=later, status="failed", findings=[]))
    db.add(models.CVEScanResult(id=uuid.uuid4(), scanned_at=T0, status="completed",
                                findings=[_finding("CRITICAL", 90.0)]))
    db.add(models.CVEScanResult(id=uuid.uuid4(), scanned_at=later, status="failed", findings=[]))
    db.commit()

    s = _samples(db)
    t0 = T0.replace(tzinfo=datetime.timezone.utc).timestamp()
    assert _get(s, "kaaval_findings", type="rbac", cluster_id="local", severity="HIGH") == 1
    assert _get(s, "kaaval_findings", type="cve", cluster_id="local", severity="CRITICAL") == 1
    assert _get(s, "kaaval_last_scan_timestamp_seconds", type="rbac", cluster_id="local") == t0
    assert _get(s, "kaaval_last_scan_timestamp_seconds", type="cve", cluster_id="local") == t0


def test_inactive_cluster_is_not_exported():
    db = _session()
    gone = _cluster(db, "decommissioned", active=False)
    _cluster_scan(db, gone, T0, [_finding("CRITICAL", 99.0)])

    s = _samples(db)
    assert not any(("cluster_id", str(gone.id)) in labels for _, labels in s)


def test_unexpected_severity_is_counted_as_unknown_and_labels_carry_no_names():
    db = _session()
    a = _cluster(db, "prod-payments")
    _cluster_scan(db, a, T0, [_finding("weird", 5.0), {"title": "no severity"}])

    s = _samples(db)
    assert _get(s, "kaaval_findings", type="cve", cluster_id=str(a.id), severity="UNKNOWN") == 2
    body = collect_metrics(db).decode()
    assert "prod-payments" not in body
    assert "example:6443" not in body


def test_equal_timestamps_count_one_scan_chosen_by_id():
    db = _session()
    a = _cluster(db, "cluster-a")
    # Hex letters keep SQLite from storing the id as a number (see TENANT_ID).
    low = uuid.UUID("aaaaaaaa-0000-4000-8000-00000000000a")
    high = uuid.UUID("bbbbbbbb-0000-4000-8000-00000000000b")
    for scan_id, sev in ((low, "LOW"), (high, "CRITICAL")):
        db.add(models.K8sCVEScanResult(
            id=scan_id, cluster_id=a.id, tenant_id=TENANT_ID, scanned_at=T0,
            findings=[_finding(sev, 50.0)], status="completed",
        ))
        db.add(models.RBACScanResult(
            id=scan_id, scanned_at=T0, status="completed", findings=[_finding(sev, 50.0)],
        ))
    db.commit()

    s = _samples(db)
    for kind, cluster_id in (("cve", str(a.id)), ("rbac", "local")):
        # One scan, never both, and the same tie-break on both code paths.
        assert _get(s, "kaaval_findings", type=kind, cluster_id=cluster_id, severity="CRITICAL") == 1
        assert _get(s, "kaaval_findings", type=kind, cluster_id=cluster_id, severity="LOW") == 0


def test_malformed_persisted_findings_do_not_break_the_scrape():
    db = _session()
    db.add(models.RBACScanResult(
        id=uuid.uuid4(), scanned_at=T0, status="completed",
        findings=[None, "junk", 7, {"severity": "HIGH", "contextual_score": "N/A"},
                  {"severity": "LOW", "contextual_score": "nan"},
                  {"severity": "MEDIUM", "contextual_score": 42},
                  {"severity": "LOW", "contextual_score": 10 ** 400}],
    ))
    db.commit()

    s = _samples(db)
    assert _get(s, "kaaval_findings", type="rbac", cluster_id="local", severity="HIGH") == 1
    assert _get(s, "kaaval_findings", type="rbac", cluster_id="local", severity="LOW") == 2
    assert _get(s, "kaaval_findings", type="rbac", cluster_id="local", severity="MEDIUM") == 1
    # Non-numeric, NaN and too-large-for-float scores are ignored, not fatal.
    assert _get(s, "kaaval_contextual_score_max", type="rbac", cluster_id="local") == 42.0


def test_non_list_findings_and_boolean_scores_do_not_break_or_skew_the_scrape():
    db = _session()
    a = _cluster(db, "cluster-a")
    _cluster_scan(db, a, T0, [_finding("HIGH", 30.0)])
    db.add(models.RBACScanResult(id=uuid.uuid4(), scanned_at=T0, status="completed", findings=7))
    db.add(models.CVEScanResult(id=uuid.uuid4(), scanned_at=T0, status="completed",
                                findings=[{"severity": "HIGH", "contextual_score": True}]))
    db.commit()

    s = _samples(db)
    # A corrupt scalar findings column counts as no findings; other series survive.
    assert _get(s, "kaaval_findings", type="rbac", cluster_id="local", severity="HIGH") == 0
    assert _get(s, "kaaval_findings", type="cve", cluster_id=str(a.id), severity="HIGH") == 1
    # A JSON boolean is not a score.
    assert _get(s, "kaaval_findings", type="cve", cluster_id="local", severity="HIGH") == 1
    assert _get(s, "kaaval_contextual_score_max", type="cve", cluster_id="local") == 0.0


def test_registered_cluster_with_no_completed_scan_is_still_visible():
    """So the never-scanned alert can fire: the cluster is listed even though
    it has no findings or timestamp series."""
    db = _session()
    a = _cluster(db, "cluster-a")
    _cluster_scan(db, a, T0, [], status="failed")

    s = _samples(db)
    assert _get(s, "kaaval_cluster_registered", cluster_id=str(a.id)) == 1
    assert _get(s, "kaaval_last_scan_timestamp_seconds", type="cve", cluster_id=str(a.id)) is None


# ── HTTP route and scrape authentication ───────────────────────────────────────
#
# /metrics is an operator-wide view across tenants, so it needs a dedicated
# bearer token: no KAAVAL_METRICS_TOKEN means the endpoint is disabled, and a
# missing or wrong token is rejected before the database or the collector is
# touched.

METRICS_TOKEN = "metrics-test-token-" + "t" * 40


@pytest.fixture
def scrape(monkeypatch):
    """The real /metrics route over a seeded DB. Counts how often the DB
    session and the collector are reached, so a rejected request can be shown
    to have read nothing."""
    import app.main as main

    db = _session(threadsafe=True)
    db.add(models.RBACScanResult(
        id=uuid.uuid4(), scanned_at=T0, status="completed", findings=[_finding("HIGH", 55.0)],
    ))
    db.commit()
    reached = {"db": 0, "collect": 0}

    def override_get_db():
        reached["db"] += 1
        yield db

    real_collect = main.collect_metrics

    def counting_collect(session):
        reached["collect"] += 1
        return real_collect(session)

    monkeypatch.delenv("KAAVAL_METRICS_TOKEN", raising=False)
    monkeypatch.setattr(main, "collect_metrics", counting_collect)
    main.app.dependency_overrides[database.get_db] = override_get_db
    # Plain TestClient(app): the context-manager form fires the startup
    # event, which connects to real Postgres outside dependency_overrides.
    client = TestClient(main.app)

    def get(authorization=None):
        headers = {} if authorization is None else {"Authorization": authorization}
        return client.get("/metrics", headers=headers)

    try:
        yield get, reached
    finally:
        main.app.dependency_overrides.clear()


@pytest.mark.parametrize("configured", [None, "", "  \n"])
def test_metrics_endpoint_is_disabled_without_a_configured_token(scrape, monkeypatch, configured):
    get, reached = scrape
    if configured is not None:
        monkeypatch.setenv("KAAVAL_METRICS_TOKEN", configured)

    for authorization in (None, f"Bearer {METRICS_TOKEN}", "Bearer "):
        resp = get(authorization)
        assert resp.status_code == 404
        assert "kaaval_" not in resp.text

    assert reached == {"db": 0, "collect": 0}


def test_metrics_rejects_a_request_without_credentials(scrape, monkeypatch):
    get, reached = scrape
    monkeypatch.setenv("KAAVAL_METRICS_TOKEN", METRICS_TOKEN)

    resp = get()

    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == "Bearer"
    assert "kaaval_" not in resp.text
    assert reached == {"db": 0, "collect": 0}


@pytest.mark.parametrize("authorization", [
    "Bearer wrong-token",
    f"Bearer {METRICS_TOKEN[:-1]}",          # a prefix of the real token
    f"Bearer {METRICS_TOKEN}x",              # the real token plus one character
    f"Bearer {METRICS_TOKEN.upper()}",       # tokens are case-sensitive
    f"Basic {METRICS_TOKEN}",                # right secret, wrong scheme
    METRICS_TOKEN,                           # no scheme at all
    "Bearer",
    "Bearer ",
])
def test_metrics_rejects_incorrect_credentials(scrape, monkeypatch, authorization):
    get, reached = scrape
    monkeypatch.setenv("KAAVAL_METRICS_TOKEN", METRICS_TOKEN)

    resp = get(authorization)

    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == "Bearer"
    assert "kaaval_" not in resp.text
    assert reached == {"db": 0, "collect": 0}


@pytest.mark.parametrize("configured, scheme", [
    (METRICS_TOKEN, "Bearer"),
    (METRICS_TOKEN, "bearer"),               # the auth scheme is case-insensitive
    (METRICS_TOKEN + "\n", "Bearer"),       # secret mounted from a file with a trailing newline
    (METRICS_TOKEN, "Bearer "),              # RFC 6750 allows one or more spaces after the scheme
])
def test_authenticated_scrape_returns_prometheus_content_type_and_real_data(scrape, monkeypatch, configured, scheme):
    get, reached = scrape
    monkeypatch.setenv("KAAVAL_METRICS_TOKEN", configured)

    resp = get(f"{scheme} {METRICS_TOKEN}")

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith(CONTENT_TYPE_LATEST.split(";")[0])
    assert 'kaaval_findings{cluster_id="local",severity="HIGH",type="rbac"} 1.0' in resp.text
    assert reached == {"db": 1, "collect": 1}


def test_non_ascii_token_matches_the_utf8_bytes_a_client_sends(scrape, monkeypatch):
    """Prometheus sends the token file's bytes as-is, so a non-ASCII token
    arrives as UTF-8. Header values reach the app decoded as latin-1; the gate
    must compare the bytes that were actually sent."""
    get, reached = scrape
    token = "metrics-tok\u00e9n-" + "t" * 40
    monkeypatch.setenv("KAAVAL_METRICS_TOKEN", token)

    assert get(b"Bearer " + token.encode("utf-8")).status_code == 200
    assert reached == {"db": 1, "collect": 1}
