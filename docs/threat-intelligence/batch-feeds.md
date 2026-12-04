# Batch feeds

The `living-intel` service ships with 12 batch feeds. Each feed downloads a source on a fixed interval, parses it, and ingests the indicators. The definitions are in `_load_feed_sources` in `living_intel/platform.py`, and the loop is in `living_intel/feeds.py`.

All 12 feeds are enabled by default. Rows in the `feed_sources` database table that are enabled add to this list and take precedence over the defaults with the same name.

Live feeds are a separate set. See [Live feeds](live-feeds.md).

## Download rules

Every download follows the same safe rules. The code is in `living_intel/security.py`.

* The URL must use `http` or `https`, carry no credentials, and resolve to public addresses. A private, loopback, link local, or cloud metadata address is refused, unless the host is in `LIVING_INTEL_ALLOWED_HOSTS`. The hosts in `MISP_URL`, `OPENCTI_URL`, and `TAXII_URL` are allowed automatically.
* Redirects are followed by hand, at most three. Each hop passes the same check. A redirect from `https` to `http` is refused, and API keys are dropped when a redirect leaves the original site.
* A download stops at `LIVING_INTEL_MAX_FEED_BYTES`, 64 MiB by default. A gzip file is also capped after it is unpacked.
* TLS verification is always on.
* Every indicator passes the checks in `living_intel/ioc.py`. A bad value is dropped.
* Feeds that you create through the API cannot use `${VAR}` placeholders in their `auth` unless `LIVING_INTEL_ALLOW_API_ENV_AUTH=true`, and then only the variable names on the allow list resolve. The service holds at most 200 batch feeds.

## Feeds

Each entry lists the URL, the format, the parser, the interval, and the authentication.

### `alienvault_otx`

* URL is `https://otx.alienvault.com/api/v1/pulses/subscribed`.
* Format is `json`. Parser is `alienvault_otx`.
* Interval is 3600 seconds.
* Authentication is `Authorization: Bearer` with `OTX_API_KEY`.

### `abuse_ch_sslbl`

* URL is `https://sslbl.abuse.ch/blacklist/sslipblacklist.csv`.
* Format is `csv`. Parser is `abuse_ch_sslbl`.
* Interval is 3600 seconds.
* No authentication.

### `abuse_ch_feodotracker`

* URL is `https://feodotracker.abuse.ch/downloads/ipblocklist.csv`.
* Format is `csv`. Parser is `abuse_ch_feodo`.
* Interval is 3600 seconds.
* No authentication.

### `abuse_ch_urlhaus`

* URL is `https://urlhaus-api.abuse.ch/v1/urls/recent/`.
* Format is `json`. Parser is `urlhaus_api`.
* Interval is 1800 seconds.
* Authentication is the `Auth-Key` header with `URLHAUS_API_KEY`.

### `blocklist_de`

* URL is `https://lists.blocklist.de/lists/all.txt`.
* Format is `txt`. Parser is `blocklist_de`.
* Interval is 3600 seconds.
* No authentication.

### `spamhaus_drop`

* URL is `https://www.spamhaus.org/drop/drop.txt`.
* Format is `txt`. Parser is `spamhaus_drop`.
* Interval is 86400 seconds.
* No authentication.

### `spamhaus_edrop`

* URL is `https://www.spamhaus.org/drop/edrop.txt`.
* Format is `txt`. Parser is `spamhaus_edrop`.
* Interval is 86400 seconds.
* No authentication.

### `emerging_threats`

* URL is `https://rules.emergingthreats.net/blockrules/compromised-ips.txt`.
* Format is `txt`. Parser is `emerging_threats`.
* Interval is 3600 seconds.
* No authentication.

### `tor_exit_nodes`

* URL is `https://check.torproject.org/torbulkexitlist`.
* Format is `txt`. Parser is `tor_exit_nodes`.
* Interval is 3600 seconds.
* No authentication.

### `cisa_known_exploited`

* URL is `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
* Format is `json`. Parser is `cisa_kev`.
* Interval is 86400 seconds.
* No authentication.

### `nvd_recent`

* URL is `https://services.nvd.nist.gov/rest/json/cves/2.0`.
* Format is `json`. Parser is `nvd_cve_api`.
* Interval is 3600 seconds.
* Authentication is the `apiKey` header with `NVD_API_KEY`.

### `github_advisories`

* URL is `https://api.github.com/advisories`.
* Format is `json`. Parser is `github_advisories`.
* Interval is 3600 seconds.
* Authentication is the `Authorization` header with `GITHUB_TOKEN` as a Bearer token. Without the token, the feed sends no credentials and GitHub allows 60 requests per hour. With the token, the limit is 5000 requests per hour. If GitHub rejects the token with 401, the feed logs one warning and repeats the request without the token. See [Living Intel feed failures](../troubleshooting/living-intel-feed-failures.md).

## Manage feeds

The `living-intel` service listens on `127.0.0.1:8080`. Every route except `/api/v1/health` needs the `X-API-Key` header with the value of `LIVING_INTEL_API_KEY`. Replace `$KEY` with that value.

1. List the feeds.

   ```bash
   curl -H "X-API-Key: $KEY" http://127.0.0.1:8080/api/v1/feeds
   ```

2. Refresh one feed. Replace `abuse_ch_sslbl` with a feed name.

   ```bash
   curl -X POST -H "X-API-Key: $KEY" http://127.0.0.1:8080/api/v1/feeds/abuse_ch_sslbl/refresh
   ```

You can also call `POST /api/v1/feeds/{name}/enable`, `POST /api/v1/feeds/{name}/disable`, and `DELETE /api/v1/feeds/{name}`.

## Read the logs

A feed logs `Feed <name>: ingested N items` at `INFO` level when it ingests new items. To follow these lines, run this command.

```bash
make logs s=living-intel f=1
```

## Related pages

* [Living Intel feed failures](../troubleshooting/living-intel-feed-failures.md)
* [Live feeds](live-feeds.md)
* [Enrichment plugins](enrichment.md)
* [Living Intel service](../services/living-intel.md)
