# Silver Scan

![The Threats page of the Silver Scan web UI, a crimson 3D scene with the robot, the Results and Scan APK buttons, and the page thumbnails](docs/images/page-threats.webp)

Silver Scan is a self hosted scanner for Android APK files. You upload an APK to the API. A Celery worker scans it and stores the result in MongoDB. You read the verdict in a web UI or through the API.

The scan runs these modules, and the result shows what each one found.

* Static checks of the APK.
* MVT (Mobile Verification Toolkit) indicator matching.
* YARA rules from the `rules/` folder.
* VirusTotal, when you set `VT_API_KEY`.
* MobSF static analysis.
* Ghidra analysis of native code.

The Living Intel service collects threat feeds and enriches indicators. A local MISP instance is part of the stack.

Silver Scan treats every APK as hostile. The API checks each upload, the worker validates the archive before it unpacks it, and every service runs with the fewest rights it needs. See [Security policy](SECURITY.md).

## Requirements

* Docker Desktop, or Docker Engine with Compose v2.
* At least 12 GB of memory for Docker. In Docker Desktop, open **Settings**, then **Resources**, set **Memory**, and select **Apply and restart**. With 8 GB, a large APK can make Docker restart in the middle of a scan.
* About 35 GB of free disk space. The images take about 29 GB and the data volumes about 3 GB. Run `make docker-clean` after rebuilds to clear old layers.
* `make`.

On a Mac with Apple silicon and 12 GB for Docker, a 10 MB APK takes about 10 minutes with every module, and the whole stack peaks near 5.3 GB of memory.

## Quick start

Run these commands on the machine that will host Silver Scan.

1. Clone the repository and open it.

   ```bash
   git clone https://github.com/LusterSourav/silver-scans.git
   cd silver-scans
   ```

2. Create `.env` and generate local secrets. The command never overwrites a value you already set.

   ```bash
   make setup
   ```

3. Start the core stack.

   ```bash
   make up
   ```

4. Check that the services run.

   ```bash
   make status
   ```

5. Open `http://127.0.0.1:8000` in a browser. Enter one of the keys listed in `API_KEYS` in `.env` when the page asks for it.

Run `make check` at any time to list missing or placeholder settings and guessable keys. It never prints secret values. You can add optional keys, such as `VT_API_KEY`, `OTX_API_KEY`, `MAXMIND_ACCOUNT_ID`, or `MAXMIND_LICENSE_KEY`, to `.env` later. Then run `make restart s=api` so the change applies.

## Create the MISP key

After MISP is healthy, create its API key once. Then restart Living Intel so it reads the key.

```bash
make misp-key
make restart s=living-intel
```

## Trust the MISP certificate

MISP creates its own certificate. Living Intel always verifies TLS, so it rejects that certificate until you trust it. Copy the certificate out of the container and point `MISP_CA_CERT` at it.

```bash
mkdir -p certs
docker compose --profile intel exec -T misp cat /etc/apache2/ssl/misp.crt > certs/misp-ca.pem
```

Set `MISP_CA_CERT=/certs/misp-ca.pem` in `.env`, then recreate the two services that read it.

```bash
make restart s="api living-intel"
```

The `certs/` folder is mounted read only at `/certs` and Git ignores it. The certificate names `misp`, `localhost`, and `127.0.0.1`, and it stays the same when you recreate the container. See [MISP service](docs/services/misp.md).

## Submit a scan

Replace `YOUR_API_KEY` with a key from `API_KEYS` in `.env`. A key can be bound to one owner with `key=owner` in `API_KEYS`. See [API service](docs/services/api.md).

```bash
curl -X POST http://127.0.0.1:8000/scan/upload \
  -H "X-API-Key: YOUR_API_KEY" \
  -F "file=@/path/to/app.apk"
```

The response contains a job ID. Request the status and result with the job ID.

```bash
curl -H "X-API-Key: YOUR_API_KEY" http://127.0.0.1:8000/scan/JOB_ID
```

The API accepts only `.apk` files that start with the zip signature and end with a complete zip record. `MAX_UPLOAD_MB` sets the size limit, 200 MB by default. The API answers 507 when the disk is full and 503 when the scan queue is down.

## Ports

Docker Compose binds every published port to `127.0.0.1`, so the services are not reachable from other machines.

* `8000` is the API and the web UI.
* `8001` is MobSF.
* `8080` is Living Intel.
* `8443` is MISP, over HTTPS.

MongoDB, PostgreSQL, and Redis publish no ports. They sit on the `data` network, which is internal and has no route to the internet. Services that call the internet, such as the worker, MobSF, and MISP, also join the `edge` network.

The API serves no `/docs`, `/redoc`, or `/openapi.json` page. Interactive API documentation is disabled.

## Common commands

Run `make help` to list all targets.

* `make logs s=api` shows the last 100 lines of one service. Leave out `s` for all services. Add `f=1` to follow the log.
* `make errors` shows only warnings and errors from the last 10 minutes.
* `make restart s=api` recreates a service so changed `.env` values apply. Quote several names, for example `make restart s="api worker scheduler"`.
* `make rebuild` rebuilds images without cache after code changes.
* `make mongo-app-user` creates the MongoDB user that can read and write only the `forensics` database. See [Deployment](docs/deployment.md).
* `make up-tools` starts the scanner tools one by one. A tool that fails to start is skipped.
* `make up-re` starts the reverse engineering profile with Ghidra.
* `make down` stops everything and keeps the data volumes.
* `make purge` runs the retention purge now.
* `make backup` saves the scan results and the threat intel database to `backups/`. `make restore d=backups/FOLDER` puts one back.
* `make docker-clean` frees disk space Docker no longer needs, such as old build cache and leftover image layers. It never touches your data. See [Free disk space](docs/quick-reference.md#free-disk-space).
* `make test` runs the tests that need no Docker. It needs the packages in `requirements.txt` and `requirements-dev.txt`.
* `make lint` runs `ruff` for real errors only.
* `make security` runs `bandit` and `pip-audit` when installed, then the secret and privacy check.

## Web UI

The web UI shows every scan by verdict. It has three pages, and each page is a 3D scene. Switch pages with the robot thumbnails at the top right.

| Suspicious | Clear | Threats |
| --- | --- | --- |
| ![Suspicious page, a dark scene](docs/images/page-suspicious.webp) | ![Clear page, a light scene](docs/images/page-clear.webp) | ![Threats page, a crimson scene](docs/images/page-threats.webp) |
| Risk score 40 to 69, or no score | Risk score under 40 | Risk score 70 or more |

The `Results` button opens every scan of the current page as a grid of tiles. Each tile shows the risk score in a ring and one dot per scan module. A solid dot means that module found something. Hover over a tile to see why the app scored that way.

![Results for the Threats page, two tiles with risk 82 and 91, and the reasons for the first one](docs/images/results-threats.webp)

Click a tile to see the full result, including every module's raw output.

![Scan detail with the verdict, risk score, SHA 256, the reasons, and each module](docs/images/scan-detail.webp)

`Scan APK` uploads a file. The scan runs on this machine, and the page moves to the matching verdict when it finishes.

![The Scan an APK dialog with a drop area and the Start scan button](docs/images/upload.webp)

See the [Web UI guide](docs/dashboard.md) for every screen, and [the UI folder](ui/README.md) for how it is built.

To try the UI without Docker, run `python3 scripts/demo_dashboard.py` from the repository root. Open `http://127.0.0.1:8099` and use the key `demo`. The demo shows fake scans.

## Threat intelligence

Living Intel runs 12 batch feeds, 12 live feeds, and 11 enrichment plugins. The `X-API-Key` header with `LIVING_INTEL_API_KEY` is required on every route except `/api/v1/health`. The scanner sends that key for you. Living Intel refuses URLs that point to private addresses, verifies TLS, and keeps external plugins and remote updates off until you turn them on. See the [Living Intel guide](living_intel/README.md).

## Security

* The API fails closed. Protected routes return 503 until you set `API_KEYS`, unless you set `ALLOW_OPEN_DEV=true` for local development.
* The API refuses to start when `SECRET_KEY` is shorter than 16 characters or is a placeholder.
* `make setup` generates the secrets. Keep `.env` out of version control.
* The API limits requests per client, locks out a client after too many wrong API keys, checks the `Host` header, refuses oversized requests, and sends security headers on every response. See [Deployment](docs/deployment.md).
* Databases sit on an internal network. Containers drop all Linux capabilities, set `no-new-privileges`, and run with memory and process limits. Images are pinned by version and digest.
* See [Security policy](SECURITY.md) to report a vulnerability and for hardening steps.

## Deploy

The core stack reserves about 7.5 GB of memory, and the Compose limits add up to about 17.5 GB, so it runs on your own computer or server with Docker Compose. A free public demo with fake scans runs on Render from `render.yaml`. See [Deployment](docs/deployment.md) for remote access with Tailscale or Cloudflare Tunnel, free edge protection, and how to upgrade an existing install.

## Documentation

* [Overview](docs/overview.md)
* [Deployment](docs/deployment.md)
* [Architecture](docs/architecture.md)
* [Services](docs/services/index.md)
* [Scan pipeline](docs/scan-pipeline.md)
* [Dashboard](docs/dashboard.md)
* [Environment variables](docs/environment.md)
* [Batch feeds](docs/threat-intelligence/batch-feeds.md)
* [Live feeds](docs/threat-intelligence/live-feeds.md)
* [Enrichment](docs/threat-intelligence/enrichment.md)
* [Logs](docs/logs/index.md)
* [Troubleshooting](docs/troubleshooting/index.md)
* [Backup and recovery](docs/backup-recovery.md)
* [Security checklist](docs/security-checklist.md)
* [Privacy](docs/privacy.md)
* [Quick reference](docs/quick-reference.md)

## Contributing

See [Contributing](CONTRIBUTING.md) and the [Code of conduct](CODE_OF_CONDUCT.md).

## License

Silver Scan uses the MIT License. See [LICENSE](LICENSE).
