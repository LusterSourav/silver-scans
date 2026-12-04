# Overview

Silver Scan is a self hosted scanner for Android APK files. You upload an APK in the web UI or through the API. A Celery worker runs the scan steps, scores the risk, and stores the result in MongoDB. By default no sample file and no hash leaves your machine. See [Privacy](privacy.md).

## What a scan does

The worker runs these steps on each APK, in order. See [Scan pipeline](scan-pipeline.md) for limits and scoring.

* Validates the APK archive against zip bombs and extracts its DEX files.
* Decodes the APK with apktool and decompiles it with jadx.
* Checks Flutter artifacts in the APK.
* Matches YARA rules from `rules/mobile.yar` against the APK and its DEX files.
* Matches the APK hash, package name, and signing certificate against the public MVT spyware indicators.
* Looks up or uploads to VirusTotal, only if you set `VT_API_KEY` and allow it.
* Sends the APK to MobSF for static analysis.
* Analyzes up to three DEX files with Ghidra.
* Enriches indicators with the Living Intel threat feed service.

## Components

* **API.** FastAPI service that accepts uploads, reports status, and serves the web UI at `/` on port 8000. It runs as the user with id 10001 on a read only file system.
* **Worker and scheduler.** Celery worker for scans, and Celery beat for the retention purge and the daily MVT indicator refresh.
* **Living Intel.** Threat feed and enrichment service in `living_intel/`.
* **MISP.** Local MISP instance built from `Dockerfile.misp-arm64`.
* **MobSF.** Mobile Security Framework container.
* **Databases.** MongoDB for scans, PostgreSQL for Living Intel, and Redis for the queue.

## Versions

Versions come from the repository files that pin them.

* Python 3.12, FastAPI 0.165.1, Starlette 1.10.0, and Celery 5.4.0 (`requirements.txt`, `Dockerfile.api`).
* MVT 2026.11.30 (`requirements.txt`).
* MongoDB 7.0.48, PostgreSQL 16.16, and Redis 7.4.12 (`docker-compose.yml`).
* MobSF v4.6.9 (`docker-compose.yml`).
* jadx 1.5.1 and OpenJDK 21 in the worker image (`Dockerfile.worker`).
* Ghidra 11.3.1 in the worker image and in the `re` profile image (`Dockerfile.worker`, `Dockerfile.ghidra`). Both builds check the download against a SHA 256 value.
* pytest 9.2.0 for the tests (`requirements-dev.txt`).

Compose pins every image by version and digest. See [Deployment](deployment.md) to upgrade.

## Start Silver Scan

1. Create `.env` and generate local secrets.

   ```bash
   make setup
   ```

2. Optional. Edit `.env` to add `VT_API_KEY` or other integration keys. See [Environment variables](environment.md). `API_KEYS` holds `key` for an administrator or `key=owner` for a key bound to one owner.
3. Start the core stack.

   ```bash
   make up
   ```

   The command runs `make check` first and stops if a required setting is missing.
4. Open `http://127.0.0.1:8000` and enter one of the keys from `API_KEYS` in `.env`.
5. Check that the services run.

   ```bash
   make status
   ```

To scan from the command line, see [API service](services/api.md).

## Next steps

* [Architecture](architecture.md)
* [Services overview](services/index.md)
* [Quick reference](quick-reference.md)
* [Troubleshooting](troubleshooting/index.md)
