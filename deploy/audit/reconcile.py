"""Preview or reconcile explicitly scoped Kaaval reports from a completed audit Job."""

import argparse
import hashlib
import json
import re
import subprocess
from datetime import datetime, timedelta, timezone

import yaml

DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
CLUSTER = "<cluster>"
API = "wgpolicyk8s.io/v1alpha2"
MANAGED = {"app.kubernetes.io/managed-by": "kaaval"}
OWNER = "kaaval.io/audit-source"
FINISHED = "kaaval.io/scan-completed"
JOB_UID = "kaaval.io/job-uid"


def review(data: bytes) -> dict[str, dict]:
    reports: dict[str, dict] = {}
    for doc in yaml.safe_load_all(data):
        if not isinstance(doc, dict) or set(doc) != {
            "apiVersion",
            "kind",
            "metadata",
            "summary",
            "results",
        }:
            raise ValueError("Unexpected document shape")
        kind = doc["kind"]
        if doc["apiVersion"] != API or kind not in {
            "PolicyReport",
            "ClusterPolicyReport",
        }:
            raise ValueError("Unexpected API or kind")
        meta = doc["metadata"]
        namespaced = kind == "PolicyReport"
        keys = {"name", "labels", "namespace"} if namespaced else {"name", "labels"}
        if (
            set(meta) != keys
            or meta["name"] != "kaaval-rbac"
            or meta["labels"] != MANAGED
        ):
            raise ValueError("Unexpected report identity or metadata")
        target = meta.get("namespace", CLUSTER)
        if (
            not isinstance(target, str)
            or (namespaced and not DNS_LABEL.fullmatch(target))
            or target in reports
        ):
            raise ValueError("Invalid or repeated destination")
        results = doc["results"]
        if not isinstance(results, list) or any(
            row["source"] != "Kaaval"
            or row["category"] != "rbac"
            or row["result"] != "fail"
            for row in results
        ):
            raise ValueError("Unexpected result")
        if doc["summary"] != {
            "pass": 0,
            "fail": len(results),
            "warn": 0,
            "error": 0,
            "skip": 0,
        }:
            raise ValueError("Summary does not match results")
        reports[target] = doc
    if CLUSTER not in reports or list(reports)[-1] != CLUSTER:
        raise ValueError("Missing final cluster report")
    return reports


def instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def verified_scan(k, namespace, release, job_name):
    def get(*args):
        return json.loads(k("-n", namespace, "get", *args, "-o", "json"))

    job = get("job", job_name)
    status = job.get("status", {})
    if not any(
        c["type"] == "Complete" and c["status"] == "True"
        for c in status.get("conditions", [])
    ):
        raise ValueError("Job has not completed")
    uid = job["metadata"]["uid"]
    pods = get(
        "pods",
        "-l",
        f"batch.kubernetes.io/controller-uid={uid}",
        "--field-selector=status.phase=Succeeded",
    )["items"]
    if len(pods) != 1:
        raise ValueError("Expected exactly one successful pod")
    pod = pods[0]
    meta = pod["metadata"]
    spec = pod["spec"]
    if not any(
        ref.get("controller") and ref["uid"] == uid for ref in meta["ownerReferences"]
    ):
        raise ValueError("Unexpected pod owner")
    expected = get("cronjob", release + "-audit")["spec"]["jobTemplate"]["spec"][
        "template"
    ]
    containers = spec["containers"]
    if (
        spec["serviceAccountName"] != release + "-audit"
        or meta["labels"].get("app.kubernetes.io/instance") != release
        or meta["labels"].get("app.kubernetes.io/name") != "kaaval-scanner"
        or len(containers) != 1
        or spec.get("initContainers")
        or any(
            containers[0].get(key) != expected["spec"]["containers"][0].get(key)
            for key in ("image", "command", "args", "name")
        )
    ):
        raise ValueError("Unexpected scan workload")
    terminated = pod["status"]["containerStatuses"][0]["state"]["terminated"]
    completed = terminated["finishedAt"]
    age = datetime.now(timezone.utc) - instant(completed)
    if terminated["exitCode"] != 0 or not timedelta(0) <= age <= timedelta(hours=24):
        raise ValueError("Unsuccessful, future-dated or stale run")
    data = k(
        "-n", namespace, "logs", "pod/" + meta["name"], "-c", "kaaval", "--tail=-1"
    )
    if hashlib.sha256(data).hexdigest() != terminated["message"].strip():
        raise ValueError("Report digest mismatch. Check for log rotation or truncation")
    annotations = {OWNER: f"{namespace}/{release}", JOB_UID: uid, FINISHED: completed}
    return review(data), annotations, instant(terminated["startedAt"])


def desired(target, report, existing, annotations, started, clear_missing):
    """Return an owned replacement, or None when no write is needed."""
    if existing:
        meta = existing["metadata"]
        ann = meta.get("annotations", {})
        if (
            meta.get("labels", {}).get("app.kubernetes.io/managed-by") != "kaaval"
            or ann.get(OWNER) != annotations[OWNER]
            or meta.get("ownerReferences")
            or meta.get("deletionTimestamp")
            or existing.get("scope")
            or existing.get("scopeSelector")
            or any(
                row.get("source") != "Kaaval" or row.get("category") != "rbac"
                for row in existing.get("results", [])
            )
        ):
            raise ValueError("Existing report is not exclusively owned by this audit")
        if ann.get(JOB_UID) == annotations[JOB_UID]:
            return None
        if instant(ann[FINISHED]) >= started:
            raise ValueError("Refusing an older or overlapping scan")
    if not report:
        if not existing:
            return None
        if not clear_missing:
            raise ValueError(
                "Missing namespace report. Review coverage before --clear-missing"
            )
        report = {
            "apiVersion": API,
            "kind": "PolicyReport",
            "metadata": {"namespace": target, "name": "kaaval-rbac", "labels": MANAGED},
            "results": [],
            "summary": dict.fromkeys(("pass", "fail", "warn", "error", "skip"), 0),
        }
    if existing:
        # Preserve UID and resourceVersion for optimistic concurrency.
        report = {
            **existing,
            "summary": report["summary"],
            "results": report["results"],
        }
    metadata = report["metadata"]
    return {
        **report,
        "metadata": {
            **metadata,
            "annotations": {**metadata.get("annotations", {}), **annotations},
        },
    }


def reconcile(k, args):
    reports, annotations, started = verified_scan(
        k, args.namespace, args.release, args.job
    )
    targets = set(args.target)
    if args.cluster:
        targets.add(CLUSTER)
    print(
        "Scan completed",
        annotations[FINISHED],
        "Out-of-scope reports",
        len(reports.keys() - targets),
    )
    writes = []
    for target in sorted(targets):
        if target == CLUSTER:
            resource = ["clusterpolicyreports.wgpolicyk8s.io"]
        else:
            resource = ["-n", target, "policyreports.wgpolicyk8s.io"]
        raw = k("get", *resource, "kaaval-rbac", "--ignore-not-found", "-o", "json")
        existing = json.loads(raw) if raw.strip() else None
        obj = desired(
            target,
            reports.get(target),
            existing,
            annotations,
            started,
            args.clear_missing,
        )
        if obj is None:
            print(target, "unchanged")
            continue
        verb = "replace" if existing else "create"
        print(target, verb, len(obj["results"]), "findings")
        writes.append((verb, json.dumps(obj).encode()))
    if not args.apply:
        print("Preview only")
        return
    if not args.allow_create and any(verb == "create" for verb, _ in writes):
        raise ValueError("First publication requires --allow-create")
    # Preflight the whole batch. Each real write is still a separate API request.
    for flags in (["--dry-run=server"], []):
        for verb, body in writes:
            k(verb, *flags, "--validate=strict", "-f", "-", body=body)
    print("Published", len(writes), "reports")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("context", "namespace", "release", "job"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="Approved report namespace, repeatable",
    )
    parser.add_argument(
        "--cluster", action="store_true", help="Include the cluster report"
    )
    parser.add_argument(
        "--apply", action="store_true", help="Write after server-side dry run"
    )
    parser.add_argument(
        "--allow-create", action="store_true", help="Allow first publication"
    )
    parser.add_argument(
        "--clear-missing",
        action="store_true",
        help="Empty owned reports absent from a verified scan",
    )
    args = parser.parse_args()
    if not args.cluster and not args.target:
        parser.error("Choose --target or --cluster")
    if not args.context.strip() or not all(
        DNS_LABEL.fullmatch(v)
        for v in [args.namespace, args.release, args.job, *args.target]
    ):
        parser.error("Use an explicit context and valid DNS label names")

    def k(*command, body=None):
        return subprocess.check_output(
            ["kubectl", "--context=" + args.context, "--request-timeout=30s", *command],
            input=body,
            timeout=45,
            stderr=subprocess.PIPE,
        )

    try:
        reconcile(k, args)
    except (subprocess.SubprocessError, OSError) as exc:
        raise SystemExit(
            "kubectl failed. Check access, CRDs and partial writes privately."
        ) from exc
    except (
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        yaml.YAMLError,
        json.JSONDecodeError,
    ):
        raise SystemExit(
            "Unexpected or incomplete scan data. Inspect the Job privately."
        ) from None
    except ValueError as exc:
        raise SystemExit(str(exc)) from None


if __name__ == "__main__":
    main()
