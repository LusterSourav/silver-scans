# Silver Scan documentation

Silver Scan is a self hosted scanner for Android APK files. Use these pages to install it, operate it, and understand how it works.

## Start here

1. [Overview](overview.md) describes what Silver Scan does and how to start it.
2. [Quick reference](quick-reference.md) lists the everyday `make` targets and checks.
3. [Environment variables](environment.md) explains every setting in `.env`.
4. [Deployment](deployment.md) shows the free demo on Render, remote access, edge protection, backups, and how to upgrade an existing install.

## How it works

* [Architecture](architecture.md) shows the services, ports, volumes, and data flow.
* [Scan pipeline](scan-pipeline.md) lists the scan steps, limits, and risk scoring.
* [Web UI](dashboard.md) describes the three result pages and the Results view.
* [Privacy](privacy.md) covers what stays local, retention, and data deletion.

## Services

* [Services overview](services/index.md)
* [API](services/api.md)
* [Worker](services/worker.md)
* [Living Intel](services/living-intel.md)
* [MISP](services/misp.md)
* [MobSF](services/mobsf.md)
* [Databases](services/databases.md)

## Threat intelligence

* [Batch feeds](threat-intelligence/batch-feeds.md)
* [Live feeds](threat-intelligence/live-feeds.md)
* [Enrichment](threat-intelligence/enrichment.md)

## Operations

* [Backup and recovery](backup-recovery.md)
* [Security checklist](security-checklist.md)
* [Logs](logs/index.md)
* [Worker logs](logs/worker.md)

## Troubleshooting

* [Troubleshooting index](troubleshooting/index.md)
* [API health](troubleshooting/api-health.md)
* [Worker scan failures](troubleshooting/worker-scan-failures.md)
* [Living Intel feed failures](troubleshooting/living-intel-feed-failures.md)
* [MISP connection](troubleshooting/misp-connection.md)
* [Ghidra on ARM64](troubleshooting/ghidra-arm64.md)

## Project files

* [README](../README.md)
* [Security policy](../SECURITY.md)
* [Contributing](../CONTRIBUTING.md)
* [Code of conduct](../CODE_OF_CONDUCT.md)
* [License](../LICENSE)
