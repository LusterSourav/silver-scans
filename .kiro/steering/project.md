---
inclusion: always
---

# Silver Scan project context

Silver Scan is a self hosted Android APK malware scanner. A user uploads an APK, the
pipeline analyses it with several engines, and the dashboard shows one verdict with
evidence.

## Stack

| Layer | Where | Notes |
| --- | --- | --- |
| API | `app/` | FastAPI, API key auth, rate limits and security headers in `app/protection.py` |
| Worker | `app/` | Celery tasks that run MobSF, MVT, YARA, Ghidra, jadx and VirusTotal |
| Threat feeds | `living_intel/` | Pulls MISP, OpenCTI, TAXII and public feeds into one indicator store |
| Storage | `docker-compose.yml` | Mongo for scan results, Postgres for Living Intel indicators, Redis for the queue. MISP bundles its own MariaDB |
| Rules | `rules/` | YARA rules used by the worker |
| UI | `ui/` | Three.js scene plus the dashboard, built with esbuild |
| Demo | `Dockerfile.demo`, `render.yaml` | Free Render service with fake data, uploads are disabled |

## How to run and check

* Full stack locally with `make setup` then `make up`.
* Tests with `make test`. CI runs `.github/workflows/ci.yml`, `secrets.yml` and `security.yml`.
* Docker disk cleanup with `make docker-clean`.

## Rules for changes

* Keep every service reachable only on the internal Docker network unless the docs say otherwise.
* Containers run as non root users with pinned image digests.
* A change to an endpoint, env variable or service must update the matching page in `docs/`.
* Never break the demo build. `Dockerfile.demo` copies the whole `app` package.
