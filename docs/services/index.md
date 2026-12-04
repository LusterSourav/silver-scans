# Services

`docker-compose.yml` defines the services below. Run `make status` to see which ones are running on your machine.

## Core services (`intel` profile)

* **`api`.** FastAPI service and web UI. Host port `127.0.0.1:8000`. Health check `GET /health`. See [API](api.md).
* **`worker`.** Celery worker that runs scans. No published port. See [Worker](worker.md).
* **`scheduler`.** Celery beat. It queues the retention purge every 6 hours and the MVT indicator refresh every 24 hours. No published port. See [Worker](worker.md).
* **`living-intel`.** Threat feed and enrichment service. Host port `127.0.0.1:8080`. Health check `GET /api/v1/health`. See [Living Intel](living-intel.md).
* **`misp`.** Local MISP instance built from `Dockerfile.misp-arm64`. Host port `127.0.0.1:8443`. See [MISP](misp.md).
* **`mobsf`.** MobSF image `opensecurity/mobile-security-framework-mobsf` at version `v4.6.9`, pinned by digest. Host port `127.0.0.1:8001`. See [MobSF](mobsf.md).
* **`mongo`, `postgres`, and `redis`.** Databases with no published ports, on the internal `data` network. See [Databases](databases.md).
* **`geoip-updater`.** Downloads MaxMind GeoIP databases when you set `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY`. It does not restart.

## Networks and hardening

* The `data` network is internal and has no route to the internet. `mongo`, `postgres`, and `redis` join only this network. `api`, `worker`, `scheduler`, and `living-intel` join it to reach them.
* The `edge` network has outbound access. `api`, `worker`, `living-intel`, `mobsf`, `misp`, and `geoip-updater` join it. `scheduler` does not.
* Every service except `misp` drops all Linux capabilities and sets `no-new-privileges`. Every long running service has memory and process limits.
* Images are pinned by version and digest.

## Optional profiles

* The `tools` profile starts scanner containers such as `grype`, `trivy`, `trufflehog`, `gitleaks`, `yara`, `jadx`, and `apktool`. Start it with `make up-tools`. Tools that only read local files, such as `gitleaks`, `trufflehog`, and `radare2`, have no network. Tools that install packages at start add back only the few capabilities that the installer needs.
* The `re` profile starts `ghidra` for manual reverse engineering. It has no network. Start it with `make up-re`.

## Check health

```bash
make status
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8080/api/v1/health
```

## Dependencies

Compose starts services in this order.

* `api` waits for `redis`, `mongo`, `mobsf`, and `living-intel`. An unhealthy `mobsf` only produces a warning, because MobSF starts slowly and a scan can run without it.
* `worker` waits for the same services, with the same exception for `mobsf`.
* `scheduler` waits for `redis`, `mongo`, and `living-intel`.
* `living-intel` waits for a healthy `postgres` and a healthy `redis`.

For the data flow between services, see [Architecture](../architecture.md).
