# Living Intel

Living Intel is the threat intelligence service of Silver Scan. It is an `aiohttp` application that polls batch feeds and live feeds, stores indicators in PostgreSQL, caches data in Redis, and enriches indicators through plugins. The scanner API calls it, and you can call its REST API directly.

## What it runs

* 12 batch feeds. These are `alienvault_otx`, `abuse_ch_sslbl`, `abuse_ch_feodotracker`, `abuse_ch_urlhaus`, `blocklist_de`, `spamhaus_drop`, `spamhaus_edrop`, `emerging_threats`, `tor_exit_nodes`, `cisa_known_exploited`, `nvd_recent`, and `github_advisories`.
* 12 live feeds. These are `alienvault_otx_pulses`, `urlhaus_recent`, `abuse_ch_sslbl_live`, `blocklist_de_live`, `emerging_threats_live`, `tor_exit_nodes_live`, `cisa_kev_live`, `nvd_recent_live`, `github_advisories_live`, `misp_live`, `opencti_live`, and `taxii_live`.
* 11 enrichment plugin classes in `enrichment.py`. These are GeoIP, VirusTotal, ThreatFox, MISP, Abuse.ch, Hybrid Analysis, GreyNoise, Shodan, PassiveTotal, AlienVault OTX, and CIRCL. The plugin manager loads all of them at startup.
* An auto updater that refreshes the CVE database daily, the threat feeds hourly, and the GeoIP databases weekly. It also checks daily whether a newer platform or plugin release exists, but it only reports that. It never downloads or runs code.

A live feed that needs a key or a server you did not configure stays disabled.

## Start the service

The service starts with the rest of Silver Scan. Run these commands from the repository root.

1. Generate the secrets, including `LIVING_INTEL_API_KEY`.

   ```bash
   make setup
   ```

2. Start the stack.

   ```bash
   make up
   ```

3. Check the health route. It is the only route that needs no key.

   ```bash
   curl http://127.0.0.1:8080/api/v1/health
   ```

The service listens on `127.0.0.1:8080`. Add optional keys, such as `VT_API_KEY`, `OTX_API_KEY`, `GITHUB_TOKEN`, `NVD_API_KEY`, or `URLHAUS_API_KEY`, to `.env` in the repository root. Then run `make restart s=living-intel`. The file `living_intel/.env.example` lists the service settings, including every security setting. `NVD_API_KEY`, `URLHAUS_API_KEY`, and `TAXII_COLLECTIONS` are read too but only appear in `env.example` in the repository root. For GeoIP databases, set `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` in `.env`. The `geoip-updater` service reads them. The `GeoIP.conf` file in the repository root is a template with placeholders and the updater does not use it.

To run the service alone, use `living_intel/docker-compose.yml`. It needs `LIVING_INTEL_DB_PASSWORD` and `LIVING_INTEL_API_KEY` in a `.env` file next to it, and it binds PostgreSQL to `127.0.0.1:5432` and Redis to `127.0.0.1:6379`. That file does not apply the network and container hardening of the root `docker-compose.yml`, so use it for development only.

## Authenticate

Every route except `GET /api/v1/health` needs the `X-API-Key` header. The value is `LIVING_INTEL_API_KEY` from `.env`.

* A wrong or missing key returns 401.
* An empty `LIVING_INTEL_API_KEY` returns 503, unless you set `ALLOW_OPEN_DEV=true` for local development.
* Cross origin requests are allowed only from the origins in `LIVING_INTEL_CORS_ORIGINS`.
* `log_redact.py` masks API keys, tokens, and passwords in every log line. The service logs no request headers.

## Query the API

Replace `YOUR_LIVING_INTEL_API_KEY` with your key in each command.

Search for an IP address.

```bash
curl -H "X-API-Key: YOUR_LIVING_INTEL_API_KEY" \
  "http://127.0.0.1:8080/api/v1/threat-intel/search/ipv4/1.2.3.4"
```

Query with filters. The body accepts `type`, `value`, `source`, `severity`, `tags`, and `since`.

```bash
curl -X POST http://127.0.0.1:8080/api/v1/threat-intel/query \
  -H "X-API-Key: YOUR_LIVING_INTEL_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"type": "ipv4", "severity": "HIGH"}'
```

Enrich an indicator.

```bash
curl -X POST http://127.0.0.1:8080/api/v1/enrich \
  -H "X-API-Key: YOUR_LIVING_INTEL_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"type": "domain", "value": "example.com"}'
```

## API routes

All routes start with `/api/v1`.

Health and metrics

* `GET /health` returns the platform status. It needs no key.
* `GET /metrics` returns platform metrics.

Threat intelligence

* `POST /threat-intel/query` queries with filters.
* `GET /threat-intel/search/{ioc_type}/{value}` searches for one indicator.
* `GET /threat-intel/stats` returns database statistics.

Batch feeds

* `GET /feeds` lists the feeds.
* `GET /feeds/{name}` returns one feed.
* `POST /feeds` creates a feed.
* `PUT /feeds/{name}` updates a feed.
* `DELETE /feeds/{name}` deletes a feed.
* `POST /feeds/{name}/enable` enables a feed.
* `POST /feeds/{name}/disable` disables a feed.
* `POST /feeds/{name}/refresh` refreshes a feed now.

Live feeds

* `GET /live-feeds` lists the live feeds.
* `GET /live-feeds/{name}` returns one live feed.
* `GET /live-feeds/metrics` returns live feed metrics.
* `POST /live-feeds` creates a live feed.
* `DELETE /live-feeds/{name}` deletes a live feed.

Enrichment

* `POST /enrich` enriches one indicator.
* `POST /enrich/bulk` enriches up to `LIVING_INTEL_MAX_BULK_ENRICH` indicators, 50 by default. The body is `{"iocs": [{"type": "domain", "value": "example.com"}]}`. The response lists `results`, `count`, `skipped`, and `truncated`.
* `GET /enrich/plugins` lists the enrichment plugins.

Updates

* `GET /updates` checks for updates.
* `POST /updates/{component}` applies a data update. It answers 403 until you set `LIVING_INTEL_ALLOW_API_UPDATES=true`. Add `?force=true` to force it.
* `GET /updates/status` returns the update status.

Plugins

* `GET /plugins` lists the plugins.
* `GET /plugins/{name}` returns one plugin.
* `POST /plugins/{name}/enable` enables a plugin.
* `POST /plugins/{name}/disable` disables a plugin.
* `POST /plugins/{name}/reload` reloads a plugin.

Hunting and export

* `POST /hunt` runs a threat hunt query.
* `GET /export/stix` exports a STIX 2.1 bundle.
* `GET /export/misp` exports in MISP format.
* `GET /export/csv` exports as CSV.

The export routes accept the query parameters `limit` and `since`.

## Add a feed

Send a `POST` request to `/api/v1/feeds` with a body like this one. The service checks the URL against the outbound rules in [Security settings](#security-settings) before it saves the feed.

```json
{
  "name": "custom_feed",
  "url": "https://example.com/feed.json",
  "type": "json",
  "parser": "auto",
  "auth": {"api_key": "your_key"},
  "headers": {},
  "enabled": true,
  "interval": 3600,
  "tlp": "WHITE",
  "tags": ["custom", "threat_intel"],
  "filters": {}
}
```

Send a `POST` request to `/api/v1/live-feeds` to add a live feed. The `protocol` field takes one of these values.

* `http_poll` polls a URL on an interval. This is the default.
* `http_long_poll` uses HTTP long polling.
* `sse` reads Server Sent Events.
* `websocket` opens a WebSocket connection.
* `taxii` reads a TAXII server.

The enum also lists `mqtt`, but the live feed manager has no MQTT handler yet.

```json
{
  "name": "custom_live_feed",
  "url": "wss://example.com/ws",
  "protocol": "websocket",
  "auth": {"token": "your_token"},
  "parser": "auto",
  "enabled": true,
  "interval": 60,
  "tlp": "WHITE",
  "tags": ["live", "realtime"]
}
```

## Write an enrichment plugin

1. Create a class that extends `ThreatIntelPlugin`.

   ```python
   from living_intel.platform import ThreatIntelPlugin, ThreatIntelItem

   class CustomEnrichmentPlugin(ThreatIntelPlugin):
       def __init__(self, platform):
           super().__init__(platform)
           self.name = "CustomEnrichment"
           self.version = "1.0.0"
           self.description = "Custom enrichment plugin"

       async def initialize(self):
           pass

       async def enrich(self, item: ThreatIntelItem) -> ThreatIntelItem:
           item.context["custom"] = {"data": "enriched"}
           return item

       async def cleanup(self):
           pass
   ```

2. Add the class to the `ENRICHMENT_PLUGINS` dictionary in `living_intel/enrichment.py`. To load a plugin from a folder instead, set `LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS=true` and `LIVING_INTEL_PLUGIN_DIRS`. This runs code from disk, so use it only for folders you control.

## Database schema

`living_intel/init.sql` creates these tables.

* `threat_intel.threat_intel` holds the indicators.
* `threat_intel.enrichment_results` holds plugin output.
* `feeds.feed_sources` holds the feed settings.
* `feeds.feed_items` holds raw feed data.
* `feeds.live_feed_events` holds live feed events.
* `feeds.plugins` holds the plugin registry.
* `audit.updater_status` holds the auto updater status.
* `audit.audit_log` holds the audit trail.
* `audit.metrics` holds time series metrics.

The file also has commented out statements for partitioned tables. Enable them if you need table partitioning for large volumes.

## Test

Install the service packages and the test tools, then run the tests from the repository root.

```bash
pip install -r living_intel/requirements.txt pytest==9.2.0 pytest-asyncio==1.5.0
python3 -m pytest living_intel -q
```

The tests are in `living_intel/test_api_security.py`, `living_intel/test_feed_edge_cases.py`, `living_intel/test_hardening.py`, `living_intel/test_log_redact.py`, and `living_intel/test_platform.py`. The file `living_intel/requirements-dev.txt` lists extra development tools and is not part of the image.

## Related pages

* [Living Intel service](../docs/services/living-intel.md)
* [Batch feeds](../docs/threat-intelligence/batch-feeds.md)
* [Live feeds](../docs/threat-intelligence/live-feeds.md)
* [Enrichment](../docs/threat-intelligence/enrichment.md)
* [Feed failures](../docs/troubleshooting/living-intel-feed-failures.md)
* [Security policy](../SECURITY.md)

## Security settings

Every route except `GET /api/v1/health` needs the `X-API-Key` header (`LIVING_INTEL_API_KEY`). Risky features are off by default. `living_intel/.env.example` lists every setting below, and Compose passes them to the container.

| Setting | Default | Effect |
| --- | --- | --- |
| `LIVING_INTEL_CORS_ORIGINS` | local UI only | Allowed browser origins. `*` is ignored. |
| `LIVING_INTEL_ALLOWED_HOSTS` | empty | Host names allowed to resolve to private addresses. The hosts in `MISP_URL`, `OPENCTI_URL`, and `TAXII_URL` are allowed automatically. |
| `MISP_CA_CERT` | empty | CA bundle for a self signed MISP, as a path inside the container such as `/certs/misp-ca.pem`. TLS verification stays on. |
| `LIVING_INTEL_ALLOW_INSECURE_TLS` | `false` | Turns TLS verification off for MISP only. Logs a warning on every use. Prefer `MISP_CA_CERT`. |
| `LIVING_INTEL_ALLOW_API_UPDATES` | `false` | Enables `POST /api/v1/updates/{component}` for the data components `cve_database`, `threat_intel_feeds`, and `geoip_database`. Code is never updated. |
| `LIVING_INTEL_LEGACY_CVE_FEED` | `false` | Turns on the daily download of the retired NVD 1.1 CVE feed. NVD now answers that address with 403, and CVEs already arrive through the NVD API 2.0 feeds `nvd_recent` and `nvd_recent_live`. |
| `LIVE_FEED_AUTH_RETRY_SECONDS` | `3600` | How long a live feed waits after the service rejects its key or token. The feed warns once, then checks again at this pace, and logs when the key works again. |
| `VT_REQUESTS_PER_MINUTE` and `VT_REQUESTS_PER_DAY` | `4` and `500` | The VirusTotal lookup budget for enrichment, matching the free API. Lookups past the budget are skipped, not queued. A 429 reply pauses lookups for the time VirusTotal asks, or one hour when the daily quota is used up. |
| `LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS` | `false` | Loads Python plugins from `LIVING_INTEL_PLUGIN_DIRS`. `LIVING_INTEL_PLUGIN_ALLOWLIST` limits the names. |
| `LIVING_INTEL_ALLOW_API_ENV_AUTH` | `false` | Lets feeds created through the API use `${VAR}` placeholders in `auth`. Only allow listed variable names resolve. |
| `LIVING_INTEL_MAX_BODY_BYTES` | 1048576 | Largest request body, 1 MiB. |
| `LIVING_INTEL_MAX_FEED_BYTES` | 67108864 | Largest feed download, 64 MiB. A gzip file is also capped after it is unpacked. |
| `LIVING_INTEL_MAX_BULK_ENRICH` | 50 | Indicators per `POST /api/v1/enrich/bulk` call. More returns 413. |
| `LIVING_INTEL_CONNECT_ATTEMPTS` | 10 | Start up connection attempts to PostgreSQL and Redis. |

### Outbound requests

Feed and live feed URLs must use `http` or `https` (`ws` or `wss` for a WebSocket), carry no credentials, and resolve to public addresses. The check covers loopback, private, link local, and cloud metadata addresses, and it runs on the address that the connection really uses, so a DNS answer cannot change between check and use. Redirects are followed by hand, at most three, and each hop is checked again. A redirect from `https` to `http` is refused, and custom headers such as an API key are dropped when a redirect leaves the original site. The code is in `living_intel/security.py`.

### TLS

Certificate verification is always on. To trust a self signed MISP, copy its certificate and set `MISP_CA_CERT`.

```bash
mkdir -p certs
docker compose --profile intel exec -T misp cat /etc/apache2/ssl/misp.crt > certs/misp-ca.pem
```

Set `MISP_CA_CERT=/certs/misp-ca.pem` in `.env`, then run `make restart s="api living-intel"`. A `verify_ssl` value of `false` on a feed is ignored with a warning unless `LIVING_INTEL_ALLOW_INSECURE_TLS` is `true`. See [MISP connection](../docs/troubleshooting/misp-connection.md).

### Plugins and updates

External plugins and API driven updates are off. With the defaults, the service loads only the 11 built in enrichment plugins, and `POST /api/v1/updates/{component}` answers 403. The automatic updater still refreshes data on its schedule.

### Limits and validation

* A query returns at most 5000 rows, and the export routes accept `limit` up to 5000 with a default of 1000.
* The service holds at most 200 batch feeds.
* Every indicator passes `living_intel/ioc.py`. It rejects control characters, values over 2048 characters, and values of the wrong shape for their type, such as a bad IP address or domain.
* The CSV export prefixes a cell that starts with `=`, `+`, `-`, or `@` with a quote, so a spreadsheet does not run it as a formula.
* A STIX pattern from a TAXII server, such as `[ipv4-addr:value = '1.2.3.4']`, becomes a plain indicator of type `ipv4`, `ipv6`, `domain`, `url`, `email`, or a hash type. A pattern that the parser does not recognize is stored as type `stix_pattern`.

### GitHub token

The GitHub advisory feeds send `GITHUB_TOKEN` when you set it. If GitHub answers 401 because the token is expired or wrong, the feed logs one warning and repeats the request without the token. It then runs with the lower anonymous rate limit of 60 requests per hour. Replace the token in `.env` and run `make restart s=living-intel`.

### Dependencies

`living_intel/requirements.txt` lists only packages that the code imports. The service uses `aiohttp` for MISP, OpenCTI, and TAXII, so the `pymisp`, `stix2`, `taxii2-client`, `aioredis`, `aiofiles`, `psycopg2-binary`, `PyYAML`, `python-dotenv`, and `semver` packages are gone.
