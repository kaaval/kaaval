"""
The example Grafana dashboard (#3) must only query series that /metrics
really exposes. The exposed names, labels and label values are taken from a
real collect_metrics() scrape, so renaming a gauge or a label without
updating deploy/observability/grafana-dashboard.json fails here instead of
leaving an empty panel.
"""

import copy
import datetime
import json
import os
import re
import uuid
from pathlib import Path

os.environ.setdefault("KAAVAL_ADMIN_PASSWORD", "test-admin-password")

from prometheus_client.parser import text_string_to_metric_families
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import models
from app.metrics import collect_metrics

DASHBOARD = Path(__file__).resolve().parents[2] / "deploy" / "observability" / "grafana-dashboard.json"
TENANT_ID = uuid.UUID("3c1d2e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f")

# Words a dashboard query may use besides metric names. Extend when a panel
# needs another function.
PROMQL_WORDS = {"sum", "max", "min", "count", "time", "by", "on", "unless", "or"}

_STRING = r'"(?:[^"\\]|\\.)*"'
_SELECTOR = re.compile(r"([A-Za-z_:][A-Za-z0-9_:]*)?\{([^}]*)\}")
_MATCHER = re.compile(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*(=~|!~|!=|=)\s*(" + _STRING + r")\s*(?:,|$)")
_GROUPING = re.compile(r"\b(?:by|on)\s*\(([^)]*)\)")
_BY = re.compile(r"\bby\s*\(([^)]*)\)")
AGGREGATIONS = {"sum", "max", "min", "count"}
_LABEL_VALUES = re.compile(r"^label_values\((.+),\s*([A-Za-z_][A-Za-z0-9_]*)\)$")
# A regex matcher that is only literal alternatives (Prometheus anchors it).
_LITERALS = re.compile(r"[A-Za-z0-9_:-]+(?:\|[A-Za-z0-9_:-]+)*")
PROMETHEUS_VARIABLE = {"type": "prometheus", "uid": "${datasource}"}
_PAIRS = {")": "(", "}": "{", "]": "["}


def _balanced(expr):
    """True if (), {} and [] nest correctly outside string literals."""
    stack = []
    for ch in re.sub(_STRING, '""', expr):
        if ch in "({[":
            stack.append(ch)
        elif ch in _PAIRS and (not stack or stack.pop() != _PAIRS[ch]):
            return False
    return not stack


def _exposed():
    """{metric: {label: {values}}} from one scrape that has every series kind."""
    engine = create_engine("sqlite:///:memory:")
    models.Base.metadata.create_all(bind=engine)
    db = sessionmaker(bind=engine)()
    try:
        now = datetime.datetime(2026, 12, 1, 10, 0, 0)
        findings = [{"severity": "HIGH", "contextual_score": 12.5}]
        db.add(models.Tenant(id=TENANT_ID, name="Default"))
        cluster = models.ClusterRegistration(
            id=uuid.uuid4(), tenant_id=TENANT_ID, name="prod",
            api_server_url="https://prod.example:6443", bearer_token="x", active=True,
        )
        db.add(cluster)
        db.add(models.K8sCVEScanResult(id=uuid.uuid4(), cluster_id=cluster.id, tenant_id=TENANT_ID,
                                       scanned_at=now, findings=findings, status="completed"))
        db.add(models.CVEScanResult(id=uuid.uuid4(), scanned_at=now, findings=findings, status="completed"))
        db.add(models.RBACScanResult(id=uuid.uuid4(), scanned_at=now, findings=findings, status="completed"))
        db.commit()
        text = collect_metrics(db).decode()
    finally:
        db.close()
        engine.dispose()
    exposed = {}
    for family in text_string_to_metric_families(text):
        for sample in family.samples:
            labels = exposed.setdefault(sample.name, {})
            for name, value in sample.labels.items():
                labels.setdefault(name, set()).add(value)
    return exposed


def _selector_problems(where, metric, body, exposed):
    """Check one `metric{...}` selector; return (problems, label names it can carry)."""
    problems, matchers = [], []
    rest = body
    while rest.strip():
        m = _MATCHER.match(rest)
        if not m:
            return [f"{where}: cannot parse selector {{{body}}}"], set()
        matchers.append((m.group(1), m.group(2), json.loads(m.group(3))))
        rest = rest[m.end():]
    names = [metric] if metric else []
    for label, op, value in matchers:
        if label == "__name__" and op in ("=", "=~") and not metric:
            names += value.split("|")
    if not names:
        return [f"{where}: selector {{{body}}} names no metric"], set()
    unknown = [n for n in names if n not in exposed]
    if unknown:
        return [f"{where}: metric {n} is not exposed by /metrics" for n in unknown], set()
    labels = set.intersection(*(set(exposed[n]) for n in names))
    for label, op, value in matchers:
        if label == "__name__":
            continue
        if label not in labels:
            problems.append(f"{where}: label {label} does not exist on {'/'.join(names)}")
        elif "$" not in value and (op == "=" or (op == "=~" and _LITERALS.fullmatch(value))):
            for literal in value.split("|") if op == "=~" else [value]:
                if not any(literal in exposed[n][label] for n in names):
                    problems.append(f"{where}: {label} value {literal!r} never occurs on {'/'.join(names)}")
    return problems, labels


def expression_problems(where, expr, exposed, legend=""):
    """Metric, label, label-value and legend problems in one PromQL expression.

    These are regular-expression checks of selectors, groupings, label values,
    legends and bracket balance, not a PromQL parser.
    """
    if not _balanced(expr):
        return [f"{where}: unbalanced brackets in {expr!r}"]
    problems, labels = [], set()

    def selector(match):
        found, carried = _selector_problems(where, match.group(1), match.group(2), exposed)
        problems.extend(found)
        labels.update(carried)
        return " "

    bare = _SELECTOR.sub(selector, expr)
    groupings = _GROUPING.findall(bare)
    words = re.findall(r"[A-Za-z_:][A-Za-z0-9_:]*", _GROUPING.sub(" ", bare))
    for word in words:
        if word in exposed:
            labels.update(exposed[word])
        elif word not in PROMQL_WORDS:
            problems.append(f"{where}: {word} is neither an exposed metric nor an allowed PromQL word")
    for group in groupings:
        for label in filter(None, (s.strip() for s in group.split(","))):
            if label not in labels:
                problems.append(f"{where}: grouping label {label} does not exist on the queried metrics")
    # A legend label must survive the query: an aggregation keeps only its
    # `by (...)` labels, a plain selector keeps the metric's labels.
    kept = {s.strip() for group in _BY.findall(bare) for s in group.split(",") if s.strip()}
    if not kept and not AGGREGATIONS.intersection(words):
        kept = labels
    for label in re.findall(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}", legend):
        if label not in kept:
            problems.append(f"{where}: legend uses {{{{{label}}}}}, which the query result does not carry")
    return problems


def dashboard_problems(dashboard, exposed):
    problems = []
    variables = {v["name"] for v in dashboard["templating"]["list"]}
    for variable in dashboard["templating"]["list"]:
        if variable["type"] != "query":
            continue
        where = f"variable {variable['name']}"
        if variable.get("datasource") != PROMETHEUS_VARIABLE:
            problems.append(f"{where}: datasource must be the ${{datasource}} variable")
        m = _LABEL_VALUES.match(variable["query"].strip())
        if not m:
            problems.append(f"{where}: expected label_values(<selector>, <label>)")
            continue
        selector = _SELECTOR.fullmatch(m.group(1).strip())
        if not selector:
            problems.append(f"{where}: cannot parse {m.group(1)}")
            continue
        found, labels = _selector_problems(where, selector.group(1), selector.group(2), exposed)
        problems += found
        if not found and m.group(2) not in labels:
            problems.append(f"{where}: label {m.group(2)} does not exist on the queried metrics")
    for panel in dashboard["panels"]:
        for t in panel.get("targets", []):
            where = f"panel {panel['title']!r} query {t['refId']}"
            if t.get("datasource") != PROMETHEUS_VARIABLE:
                problems.append(f"{where}: datasource must be the ${{datasource}} variable")
            problems += expression_problems(where, t["expr"], exposed, t.get("legendFormat", ""))
            for name in re.findall(r"\$\{?(\w+)", t["expr"]):
                if name not in variables:
                    problems.append(f"{where}: uses undefined variable ${name}")
        if panel.get("datasource") != PROMETHEUS_VARIABLE:
            problems.append(f"panel {panel['title']!r}: datasource must be the ${{datasource}} variable")
    return problems


def test_dashboard_queries_only_use_exposed_metrics_and_labels():
    dashboard = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    assert dashboard["panels"], "dashboard has no panels"
    assert dashboard_problems(dashboard, _exposed()) == []


def test_the_check_catches_a_renamed_metric_label_and_value():
    exposed = _exposed()
    assert set(exposed) == {
        "kaaval_findings", "kaaval_contextual_score_max",
        "kaaval_last_scan_timestamp_seconds", "kaaval_cluster_registered",
    }
    good = 'sum by (severity) (kaaval_findings{cluster_id=~"$cluster_id", severity="HIGH"})'
    assert expression_problems("q", good, exposed, "{{severity}}") == []
    assert expression_problems("q", "sum by (severity) (kaaval_findings)", exposed, "{{severity}}") == []
    assert expression_problems("q", good.replace('severity="HIGH"', 'severity=~"HIGH|CRITICAL"'), exposed) == []
    for bad in (
        good.replace("kaaval_findings", "kaaval_findings_total"),
        good.replace("cluster_id=~", "cluster=~"),
        good.replace('"HIGH"', '"high"'),
        good.replace("by (severity)", "by (namespace)"),
        good.replace("sum by", "avg by"),
        good.replace('severity="HIGH"', 'severity=~"HIGH|SEVERE"'),
    ):
        assert expression_problems("q", bad, exposed, "{{severity}}"), bad
    assert expression_problems("q", good, exposed, "{{type}}")
    assert expression_problems("q", 'sum(kaaval_findings{severity="HIGH"})', exposed, "{{severity}}")


def test_the_check_catches_a_hard_coded_query_data_source_and_unbalanced_brackets():
    exposed = _exposed()
    dashboard = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    hard_coded = copy.deepcopy(dashboard)
    hard_coded["panels"][0]["targets"][0]["datasource"] = {"type": "prometheus", "uid": "prometheus-prod"}
    assert dashboard_problems(hard_coded, exposed)
    variable = copy.deepcopy(dashboard)
    next(v for v in variable["templating"]["list"] if v["name"] == "cluster_id")["datasource"] = {
        "type": "prometheus", "uid": "prometheus-prod"}
    assert dashboard_problems(variable, exposed)
    for bad in ("sum(kaaval_findings))", "sum(kaaval_findings", "sum(kaaval_findings{severity=\"HIGH\")"):
        assert expression_problems("q", bad, exposed), bad
    # a bracket inside a string literal does not count
    assert expression_problems("q", 'sum(kaaval_findings{cluster_id=~"(local|x"})', exposed) == []
