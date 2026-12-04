# Living Intel service

Living Intel is the threat feed and enrichment service in `living_intel/`. It is an aiohttp application that downloads threat feeds, stores indicators in PostgreSQL, and enriches indicators for the worker. It listens on port 8080 and publishes it on `127.0.0.1:8080`. The container runs as the user with id 10001 on a read only root file system, and it joins both the `data` and `edge` networks.

## Authenticate

Every route except `GET /api/v1/health` needs the `X-API-Key` header with the value of `LIVING_INTEL_API_KEY`. Without that variable, the service returns 503 unless `ALLOW_OPEN_DEV` is `true` in the container environment. Compose does not set it.

```bash
export LI_KEY='<your Living Intel key>'
curl -H "X-API-Key: $LI_KEY" http://127.0.0.1:8080/api/v1/feeds
```

## Endpoints

Routes are registered in `living_intel/api.py`.

* Health and metrics. `GET /api/v1/health` and `GET /api/v1/metrics`.
* Indicators. `POST /api/v1/threat-intel/query`, `GET /api/v1/threat-intel/search/{ioc_type}/{value}`, and `GET /api/v1/threat-intel/stats`.
* Batch feeds. `GET`, `POST`, `PUT`, and `DELETE` on `/api/v1/feeds` and `/api/v1/feeds/{name}`, plus `POST` to `/enable`, `/disable`, and `/refresh` under a feed.
* Live feeds. `GET /api/v1/live-feeds`, `GET /api/v1/live-feeds/{name}`, `GET /api/v1/live-feeds/metrics`, `POST /api/v1/live-feeds`, and `DELETE /api/v1/live-feeds/{name}`.
* Enrichment. `POST /api/v1/enrich`, `POST /api/v1/enrich/bulk`, and `GET /api/v1/enrich/plugins`.
* Updates. `GET /api/v1/updates`, `GET /api/v1/updates/status`, and `POST /api/v1/updates/{component}`. The `POST` route answers 403 until you set `LIVING_INTEL_ALLOW_API_UPDATES=true`, and it accepts only the data components `cve_database`, `threat_intel_feeds`, and `geoip_database`.
* Plugins. `GET /api/v1/plugins`, `GET /api/v1/plugins/{name}`, and `POST` to `/enable`, `/disable`, and `/reload` under a plugin.
* Hunting and export. `POST /api/v1/hunt`, `GET /api/v1/export/stix`, `GET /api/v1/export/misp`, and `GET /api/v1/export/csv`.

## Enrich an indicator

```bash
curl -X POST http://127.0.0.1:8080/api/v1/enrich \
  -H "X-API-Key: $LI_KEY" \
  -H "Content-Type: application/json" \
  -d '{"type": "sha256", "value": "<hash>"}'
```

The body needs both `type` and `value`, and the pair must pass the checks in `living_intel/ioc.py`. The worker uses `POST /api/v1/enrich/bulk` with batches of 20 indicators. A bulk call takes at most `LIVING_INTEL_MAX_BULK_ENRICH` indicators, 50 by default, and answers 413 above that.

## Feeds and plugins

The feed lists and plugin behavior are documented in these pages, so this page does not repeat them.

* [Batch feeds](../threat-intelligence/batch-feeds.md)
* [Live feeds](../threat-intelligence/live-feeds.md)
* [Enrichment](../threat-intelligence/enrichment.md)

Feeds and plugins that need a key stay inactive until you set it in `.env`.

## Security behavior

The defaults are the safe choice. See [Environment variables](../environment.md) and `living_intel/.env.example` for every setting.

* Outbound requests are checked against server side request forgery. The service accepts only `http` and `https` URLs without credentials, resolves the name itself, and refuses private, loopback, link local, and cloud metadata addresses. It follows redirects by hand, up to three, and checks every hop. Add a host to `LIVING_INTEL_ALLOWED_HOSTS` only when a feed must reach a private address. The hosts in `MISP_URL`, `OPENCTI_URL`, and `TAXII_URL` are allowed automatically.
* TLS verification is always on. Set `MISP_CA_CERT` to trust a private certificate authority. `LIVING_INTEL_ALLOW_INSECURE_TLS=true` turns verification off for MISP only and logs a warning each time. A feed setting `verify_ssl` of `false` has no effect without it. See [MISP connection](../troubleshooting/misp-connection.md).
* External plugins are off. `LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS=true` loads Python files from `LIVING_INTEL_PLUGIN_DIRS`, which runs code from disk.
* Updates through the API are off. The automatic updater refreshes data only and never downloads or runs code.
* A feed created through the API cannot use `${VAR}` placeholders unless `LIVING_INTEL_ALLOW_API_ENV_AUTH=true`. Only an allow list of variable names resolves, so a feed cannot read `DATABASE_URL` or the service key.
* Request bodies stop at `LIVING_INTEL_MAX_BODY_BYTES` (1 MiB) and downloads stop at `LIVING_INTEL_MAX_FEED_BYTES` (64 MiB). A gzip download is also capped after it is unpacked. A query returns at most 5000 rows, and an export accepts `limit` up to 5000.
* Every indicator passes `living_intel/ioc.py`, which rejects control characters, oversized values, and values of the wrong shape.
* The CSV export prefixes a cell that starts with `=`, `+`, `-`, or `@` with a quote, so a spreadsheet does not run it as a formula.
* A STIX pattern from a TAXII server becomes a plain indicator, for example `[ipv4-addr:value = '1.2.3.4']` becomes the address `1.2.3.4`.
* If GitHub rejects `GITHUB_TOKEN` with 401, the advisory feeds log one warning and continue without the token. See [Living Intel feed failures](../troubleshooting/living-intel-feed-failures.md).

## Configuration

Compose passes these settings to the container. See [Environment variables](../environment.md) for what each one does.

* `LIVING_INTEL_API_KEY`, `LIVING_INTEL_CORS_ORIGINS`, and `POSTGRES_PASSWORD`
* The security settings `LIVING_INTEL_ALLOWED_HOSTS`, `MISP_CA_CERT`, `LIVING_INTEL_ALLOW_INSECURE_TLS`, `LIVING_INTEL_ALLOW_API_UPDATES`, `LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS`, `LIVING_INTEL_PLUGIN_DIRS`, `LIVING_INTEL_PLUGIN_ALLOWLIST`, and `LIVING_INTEL_ALLOW_API_ENV_AUTH`
* The limits `LIVING_INTEL_MAX_BODY_BYTES`, `LIVING_INTEL_MAX_FEED_BYTES`, `LIVING_INTEL_MAX_BULK_ENRICH`, and `LIVING_INTEL_CONNECT_ATTEMPTS`
* Feed keys `VT_API_KEY`, `OTX_API_KEY`, `GITHUB_TOKEN`, `NVD_API_KEY`, and `URLHAUS_API_KEY`
* `MISP_URL` and `MISP_KEY`
* `OPENCTI_URL` and `OPENCTI_TOKEN`
* `TAXII_URL`, `TAXII_USER`, `TAXII_PASS`, and `TAXII_COLLECTIONS`
* `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY`
* `HYBRID_ANALYSIS_API_KEY`, `GREYNOISE_API_KEY`, `SHODAN_API_KEY`, `PASSIVETOTAL_USERNAME`, and `PASSIVETOTAL_API_KEY`

Compose builds `DATABASE_URL` for PostgreSQL and `REDIS_URL` for Redis database 1. The container mounts `./living_intel/data` at `/app/data`, `./living_intel/data/GeoIP` at `/usr/share/GeoIP` read only, the folder that `geoip-updater` writes to, and `./certs` at `/certs` read only. It has tmpfs mounts at `/tmp` and `/var/log/living_intel`, and limits of 2 GB of memory and 256 processes.

`living_intel/requirements.txt` lists only the packages that the code imports. Living Intel talks to MISP, OpenCTI, and TAXII over plain HTTPS with `aiohttp`.

## Logs and troubleshooting

```bash
make logs s=living-intel
```

Every log line passes through the filter in `living_intel/log_redact.py`, which masks API keys, tokens, and passwords. See [Privacy](../privacy.md).

* [Living Intel feed failures](../troubleshooting/living-intel-feed-failures.md)
* [MISP connection](../troubleshooting/misp-connection.md)

## Source files

* `living_intel/api.py`
* `living_intel/platform.py`
* `living_intel/feeds.py`
* `living_intel/live_feeds.py`
* `living_intel/enrichment.py`
* `living_intel/security.py`
* `living_intel/ioc.py`
* `living_intel/log_redact.py`
