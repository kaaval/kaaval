# Kaaval documentation

Start with [Getting started](getting-started.md) to run a sample scan and interpret its result. The [project README](../README.md) covers capabilities and deployment status.

| Doc | What it covers |
|---|---|
| [architecture.md](architecture.md) | Components, data flow, the pure-function core, DB models, cluster permissions, licensing |
| [contextual-risk-score.md](contextual-risk-score.md) | The scoring formula, exact weights, worked examples, how to set the risk context, design rationale |
| [rbac-rules.md](rbac-rules.md) | Every RBAC rule: triggers, severities, CIS v1.12.0 mappings, suppression logic, expected-finding notes |
| [api.md](api.md) | REST reference: auth flow, every endpoint, request/response examples |
| [chart-release.md](chart-release.md) | Manual Helm OCI publication, signature verification and recovery |
| [audit-pilot.md](audit-pilot.md) | Independent Helm validation, timing and feedback for existing staging clusters |
| [rbac-audit.md](rbac-audit.md) | Standalone Helm audit, network isolation, report reconciliation and migration |
| [ci-integration.md](ci-integration.md) | The headless CLI, `kaaval.yaml` risk-context-as-code, exit-code gating, GitHub Actions / GitLab / Jenkins / Argo CD recipes |
| [trivy-grype-integration.md](trivy-grype-integration.md) | CLI and authenticated API for importing native Trivy/Grype JSON, contextual scoring, CI gates, and supported output formats |
| [design/zero-trust-rbac.md](design/zero-trust-rbac.md) | Design (RFC): identity-centric Zero-Trust RBAC analysis, anchored to NIST SP 800-207A — the Effective Access Graph and beyond |
| [design/architecture-blueprint.md](design/architecture-blueprint.md) | Design (RFC): Hexagonal core, uv-workspace packages, decoupled Action/Helm repos, contract-first TS types, path-filtered CI — phased & non-breaking |
| [integration_standard.md](integration_standard.md) | Extension-pack standard (design intent, partially implemented) |
| [sig-security-intro.md](sig-security-intro.md) | Draft introduction for the Kubernetes SIG Security Tooling community |

Related, outside this directory:

- [`policies/kyverno/`](../policies/kyverno/README.md) — admission-time
  counterparts of the RBAC rules, with an honest map of what the upstream
  Kyverno library already covers and the two policies we're contributing.
- The dashboard's `/docs` page — in-app copy of the extension standard.
