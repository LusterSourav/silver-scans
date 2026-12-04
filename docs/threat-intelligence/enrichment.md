# Enrichment plugins

Enrichment plugins add context to an indicator, for example a reputation or a location. The `living-intel` service enriches indicators from live feeds automatically. You can also enrich one indicator or a list through the API. The `worker` service uses the same service to enrich finished scans.

Each plugin sends the indicator value to the third party service it names.

## Plugins

The registry `ENRICHMENT_PLUGINS` in `living_intel/enrichment.py` defines 11 plugins. The route `GET /api/v1/enrich/plugins` returns these names.

* `geoip` handles IP addresses. It reads the `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` files from `/usr/share/GeoIP`. It needs no key, but it needs those database files. The `geoip-updater` service downloads them when you start the `intel` profile. It reads `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` from `.env`. The `GeoIP.conf` file in the repository is a template that the service does not use. The compose file mounts `./living_intel/data/GeoIP` at `/usr/share/GeoIP` in `living-intel`. This is the same folder that `geoip-updater` writes to, so the service finds the databases without extra steps.
* `virustotal` handles IP addresses, domains, URLs, and file hashes. It needs `VT_API_KEY`. It spends at most `VT_REQUESTS_PER_MINUTE` lookups a minute and `VT_REQUESTS_PER_DAY` a day, 4 and 500 by default to match the free API. Indicators past the budget skip VirusTotal, and a 429 reply pauses lookups.
* `threatfox` handles IP addresses, domains, URLs, and file hashes. It needs no key.
* `misp` handles IP addresses, domains, URLs, file hashes, email addresses, and CIDR ranges. It needs `MISP_URL` and `MISP_KEY`. It verifies TLS, so a self signed MISP needs `MISP_CA_CERT`. See [MISP connection](../troubleshooting/misp-connection.md).
* `abuse_ch` handles IP addresses, domains, and URLs. It queries the abuse.ch services for Feodo Tracker, SSLBL, and URLhaus. It needs no key.
* `hybrid_analysis` handles file hashes. It needs `HYBRID_ANALYSIS_API_KEY`.
* `greynoise` handles IP addresses. It needs `GREYNOISE_API_KEY`.
* `shodan` handles IP addresses. It needs `SHODAN_API_KEY`.
* `passivetotal` handles domains and IP addresses. It needs `PASSIVETOTAL_USERNAME` and `PASSIVETOTAL_API_KEY`.
* `alienvault_otx` handles IP addresses, domains, URLs, and file hashes. It needs `OTX_API_KEY`.
* `circl` handles file hashes (`md5`, `sha1`, and `sha256`) and CVE identifiers. It needs no key. Hashes go to CIRCL hashlookup at `https://hashlookup.circl.lu`, which reports whether the hash belongs to a known file. CVE identifiers go to `https://cve.circl.lu`. The plugin does not use CIRCL passive DNS, because that service needs an account.

A plugin that needs a key logs a `WARNING` such as `Shodan API key not configured` at startup and then skips every indicator.

## Plugins the service loads

The plugin manager in `living_intel/plugins.py` loads every plugin in `ENRICHMENT_PLUGINS`, so all 11 plugins start with the service. A plugin that fails to start is logged and skipped.

External plugins are off. The manager loads Python files from other folders only when you set `LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS=true` and list the folders in `LIVING_INTEL_PLUGIN_DIRS`. This runs code from disk, so use it only for folders you control. `LIVING_INTEL_PLUGIN_ALLOWLIST` limits the plugin names. The service never downloads plugin code.

Set the keys in `.env`, then run `make restart s=living-intel`. For where each variable comes from, see [Environment variables](../environment.md).

## Enrich an indicator

Every route except `/api/v1/health` needs the `X-API-Key` header with the value of `LIVING_INTEL_API_KEY`. Replace `$KEY` with that value.

1. List the plugins.

   ```bash
   curl -H "X-API-Key: $KEY" http://127.0.0.1:8080/api/v1/enrich/plugins
   ```

2. Enrich one indicator. The `type` field accepts `ipv4`, `ipv6`, `ip`, `domain`, `url`, `hash`, `md5`, `sha1`, `sha256`, `sha512`, and `cve`. The `cve` type applies to `circl` only.

   ```bash
   curl -X POST http://127.0.0.1:8080/api/v1/enrich \
     -H "X-API-Key: $KEY" \
     -H "Content-Type: application/json" \
     -d '{"type": "domain", "value": "example.com"}'
   ```

   The response has the fields `type`, `value`, and `context`. Each plugin that found data adds its result to `context`.

3. Enrich several indicators. A call takes at most `LIVING_INTEL_MAX_BULK_ENRICH` indicators, 50 by default, and answers `413` above that. The service skips an indicator that fails validation. The response has `results`, `count`, `skipped`, and `truncated`. `truncated` is `true` when the call ran past its time budget, 120 seconds by default.

   ```bash
   curl -X POST http://127.0.0.1:8080/api/v1/enrich/bulk \
     -H "X-API-Key: $KEY" \
     -H "Content-Type: application/json" \
     -d '{"iocs": [{"type": "domain", "value": "example.com"}]}'
   ```

## Related pages

* [Batch feeds](batch-feeds.md)
* [Live feeds](live-feeds.md)
* [Living Intel service](../services/living-intel.md)
* [Enrichment source file](../../living_intel/enrichment.py)
