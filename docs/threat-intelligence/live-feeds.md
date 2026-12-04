# Live feeds

The `living-intel` service registers 12 live feeds. Each feed polls its source over HTTP, or over TAXII for `taxii_live`, and queues the results for ingestion and enrichment. The definitions are in `_register_live_feeds` in `living_intel/live_feeds.py`.

Batch feeds are a separate set. See [Batch feeds](batch-feeds.md).

## Feeds

Each entry lists the URL, the poll interval, and the authentication. Unless stated otherwise, the feed uses `GET`. Every feed verifies TLS certificates and follows the download rules in [Batch feeds](batch-feeds.md#download-rules).

### `alienvault_otx_pulses`

* URL is `https://otx.alienvault.com/api/v1/pulses/subscribed`.
* Interval is 300 seconds.
* Authentication is `Authorization: Bearer` with `OTX_API_KEY`.

### `urlhaus_recent`

* URL is `https://urlhaus-api.abuse.ch/v1/urls/recent/`.
* Interval is 300 seconds.
* Authentication is the `Auth-Key` header with `URLHAUS_API_KEY`.

### `abuse_ch_sslbl_live`

* URL is `https://sslbl.abuse.ch/blacklist/sslipblacklist.csv`.
* Interval is 600 seconds.
* No authentication.

### `blocklist_de_live`

* URL is `https://lists.blocklist.de/lists/all.txt`.
* Interval is 600 seconds.
* No authentication.

### `emerging_threats_live`

* URL is `https://rules.emergingthreats.net/blockrules/compromised-ips.txt`.
* Interval is 600 seconds.
* No authentication.

### `tor_exit_nodes_live`

* URL is `https://check.torproject.org/torbulkexitlist`.
* Interval is 3600 seconds.
* No authentication.

### `cisa_kev_live`

* URL is `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
* Interval is 86400 seconds.
* No authentication.

### `nvd_recent_live`

* URL is `https://services.nvd.nist.gov/rest/json/cves/2.0`.
* Interval is 3600 seconds.
* Authentication is the `apiKey` header with `NVD_API_KEY`.

### `github_advisories_live`

* URL is `https://api.github.com/advisories`.
* Interval is 3600 seconds.
* Authentication is the `Authorization` header with `GITHUB_TOKEN` as a Bearer token. Without the token, the feed sends no credentials and GitHub allows 60 requests per hour. With the token, the limit is 5000 requests per hour. If GitHub rejects the token with 401, the feed logs one warning and continues without it.

### `misp_live`

* URL is `${MISP_URL}/events/restSearch`.
* Method is `POST` with a JSON body that requests up to 100 events from the last 7 days.
* Interval is 300 seconds.
* Authentication is the `Authorization` header with `MISP_KEY`.
* Requires `MISP_URL` and `MISP_KEY`.
* TLS verification is always on. The bundled MISP uses a certificate that it signed itself, so set `MISP_CA_CERT` to that certificate, for example `/certs/misp-ca.pem`. Without it, the feed fails with `CERTIFICATE_VERIFY_FAILED`. See [MISP connection](../troubleshooting/misp-connection.md).

### `opencti_live`

* URL is `${OPENCTI_URL}/graphql`.
* Method is `POST` with a GraphQL query for indicators.
* Interval is 300 seconds.
* Authentication is `Authorization: Bearer` with `OPENCTI_TOKEN`.
* Requires `OPENCTI_URL` and `OPENCTI_TOKEN`.

### `taxii_live`

* URL is the value of `TAXII_URL`.
* Protocol is TAXII 2.1. The feed runs discovery, finds the API root, lists collections, and reads objects.
* Interval is 300 seconds.
* Authentication is HTTP Basic with `TAXII_USER` and `TAXII_PASS`.
* Requires `TAXII_URL`, `TAXII_USER`, and `TAXII_PASS`. Set `TAXII_COLLECTIONS` to a comma separated list of collection IDs to read only those collections.
* The feed turns a STIX pattern into a plain indicator. For example `[ipv4-addr:value = '1.2.3.4']` becomes the IPv4 address `1.2.3.4`. It handles IPv4 and IPv6 addresses, domains, URLs, email addresses, and file hashes. It stores a pattern that it cannot read as type `stix_pattern`.

## Feeds that start disabled

The feeds `misp_live`, `opencti_live`, and `taxii_live` need credentials. If a required variable is empty or still holds a template value from `env.example`, the service disables the feed at startup and logs `Live feed <name> disabled, not configured: <variables>`. Set real values in `.env`, then run `make restart s=living-intel`.

## Create a live feed

A live feed that you create through `POST /api/v1/live-feeds` must pass the same URL rules as a batch feed. Its protocol is `http_poll`, `http_long_poll`, `sse`, `websocket`, or `taxii`, and a WebSocket URL uses `ws` or `wss`. A `verify_ssl` value of `false` has no effect unless `LIVING_INTEL_ALLOW_INSECURE_TLS` is `true`. See [Living Intel](../../living_intel/README.md).

## Manage live feeds

Every route except `/api/v1/health` needs the `X-API-Key` header with the value of `LIVING_INTEL_API_KEY`. Replace `$KEY` with that value.

```bash
curl -H "X-API-Key: $KEY" http://127.0.0.1:8080/api/v1/live-feeds
curl -H "X-API-Key: $KEY" http://127.0.0.1:8080/api/v1/live-feeds/metrics
```

## Read the logs

The service logs `Live Feed Manager started with N feeds` at startup. Live feed failures appear at `WARNING` level. To show them, run this command.

```bash
make errors s=living-intel
```

## Related pages

* [Living Intel feed failures](../troubleshooting/living-intel-feed-failures.md)
* [MISP connection](../troubleshooting/misp-connection.md)
* [Enrichment plugins](enrichment.md)
