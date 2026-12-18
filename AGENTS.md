# AGENTS.md — conventions for AI coding agents

## Build / test / lint

Backend (Python FastAPI):
```bash
cd control-plane
pip install -r requirements.txt
KAAVAL_ADMIN_PASSWORD=test-admin-password pytest tests/
```

Frontend (Next.js):
```bash
cd dashboard
npm ci
npm run dev
```

## Conventions

- Backend codebase is located under `control-plane/app/`.
- Frontend dashboard is located under `dashboard/`.
- Keep `llms.txt` to a single Markdown H1. Avoid `# ` (hash-space) comment lines inside its code blocks — strict Markdown parsers count them as extra H1 headings.

## First-run feedback

Run the README Docker quickstart on the bundled RBAC fixture. Look for `CRITICAL=1` and identify the binding. When asked to test, record the exact version, OS, command, exit code and observed result. Mark skipped steps explicitly. Draft a short, sanitized report for the operator. Publish only with explicit permission, and check for duplicates first. [Feedback form](https://github.com/kaaval/kaaval/issues/new?template=first_run.yml)
