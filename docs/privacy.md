# Privacy

Silver Scan runs on your machine. With the default settings no sample file and no hash leaves it. This page lists what can leave, what is stored, how long it is kept, and how to delete it.

## Defaults

| Setting | Default | Meaning |
| --- | --- | --- |
| `SHARE_SAMPLES_EXTERNALLY` | `false` | Sample files are never uploaded to third parties |
| `HASH_LOOKUPS_ENABLED` | `false` | No SHA 256 hash is sent to any service |
| `DELETE_AFTER_SCAN` | `true` | The sample and decompiler output are securely deleted when the scan ends |
| `RETENTION_DAYS` | `30` | Uploads and artifacts older than this are purged, 0 turns the purge off |
| `SCAN_RETENTION_DAYS` | `90` | Scan records older than this are deleted, 0 turns it off |
| `AUDIT_RETENTION_DAYS` | `365` | Audit log entries older than this are deleted, 0 turns it off |

The `scripts/setup.sh init` command, which `make setup` runs, writes these defaults to `.env` when they are missing. `make check` reports whether sharing is on.

## What leaves the machine, per service

| Service | Sent by default | Sent when you opt in |
| --- | --- | --- |
| Local MobSF (Compose service) | Nothing leaves, the sample goes to a container on your own host. The worker deletes the scan from MobSF when `DELETE_AFTER_SCAN` is `true` | Same |
| Remote MobSF (a `MOBSF_URL` that is not local) | Blocked | The full sample, needs `SHARE_SAMPLES_EXTERNALLY=true` |
| YARA, MVT, apktool, jadx, Ghidra | Nothing, all run locally | Same |
| MVT indicator download | Download only, at image build and every 24 hours. No scan data is sent | Same |
| VirusTotal scan | Skipped | With `HASH_LOOKUPS_ENABLED=true` the SHA 256 hash only. With `SHARE_SAMPLES_EXTERNALLY=true` the full sample, which VirusTotal shares with its community. The key goes in a request header, never in an address |
| Cuckoo sandbox (remote URL) | Blocked | The full sample, needs `SHARE_SAMPLES_EXTERNALLY=true` |
| Living Intel enrichment (VirusTotal, Hybrid Analysis, GreyNoise, Shodan, OTX, PassiveTotal, ThreatFox, MISP) | Indicator values (hashes, IPs, domains) found in a scan, only for services where you configured an API key. File content is never sent | Same |
| Living Intel CIRCL plugin | File hashes (MD5, SHA 1, SHA 256) go to CIRCL hashlookup and CVE identifiers go to the CIRCL vulnerability lookup. It needs no API key. File content is never sent | Same |
| Threat feeds (OTX, URLhaus, NVD, GitHub advisories, TAXII, MISP, OpenCTI) | Download only. Requests carry your API key and your IP address | Same |
| GeoIP updater | Your MaxMind account ID and license key, to download databases | Same |
| Telemetry or analytics | None. The code contains no telemetry | Not available |

To stop indicator enrichment, remove the API keys for the services you do not want from `.env`.

## What is stored

| Data | Where | Kept for |
| --- | --- | --- |
| Uploaded APK | `/data/uploads/<file id>.apk`, mode 0600 | Until the scan ends, or `RETENTION_DAYS` if `DELETE_AFTER_SCAN=false` |
| Owner record (owner ID, SHA 256 hash, time) | `/data/uploads/<file id>.json`, mode 0600 | Removed together with the upload |
| Decompiler output and extracted DEX files | A private folder in the `/tmp` tmpfs of the worker, with mode 0700. The name starts with `apktool`, `jadx`, or `ghidra` and holds the job ID | Removed when the job ends, and the purge removes leftovers after `RETENTION_DAYS` |
| MVT indicator files | The `worker_home` volume | Replaced by the daily refresh |
| Scan results | MongoDB `scans`, with the owner ID | `SCAN_RETENTION_DAYS` |
| Audit entries | MongoDB `audit_logs` and `deletion_logs` | `AUDIT_RETENTION_DAYS` |

Deletion entries hold a keyed hash of the user ID (HMAC SHA 256 with `SECRET_KEY`). They hold no free text, so the reason sent with a deletion request is never stored.

## Owners and user IDs

Pass an optional `user_id` form field with `POST /scan/upload`. It accepts 1 to 64 letters, digits, and the characters `. _ @ -`. Without it the owner is `default`. The ID links the upload and the scan record, and the privacy endpoints use it to find your data.

An API key decides which owners it may reach. An unbound key in `API_KEYS` is an administrator key, and it reaches every owner. A key written as `key=owner` is bound to that owner. It uploads only for that owner, so an upload with another `user_id` returns 403. It lists, reads, exports, and deletes only that owner's data, and a request for another owner's data returns 404. See [Access model](#access-model).

## Retention and deletion

A Celery beat job (task `app.tasks.purge_expired`) runs every 6 hours. It overwrites expired files with zeros, flushes them to disk, then unlinks them. Run it by hand with `make purge`.

Secure overwrite is best effort. On SSDs, copy on write file systems, and snapshots, overwritten blocks can survive. For strong guarantees, use full disk encryption on the host.

## Your rights

All privacy endpoints need the `X-API-Key` header. A key bound to an owner may use them only for that owner. For any other `user_id` the endpoints answer 404.

```
POST /privacy/export    {"user_id": "alice"}
GET  /privacy/inventory/alice
POST /privacy/delete    {"user_id": "alice", "confirm": true}
```

Export returns the scan records and the upload list (file ID, SHA 256 hash, time). Delete removes scans, uploads, and owner records, then anonymizes audit entries. The intel database stores indicators only and never user IDs, so nothing is held there.

The API writes an `audit_event` log line for each export and delete, with the actions `privacy_export`, `privacy_delete_requested`, and `privacy_delete_done`. The line holds a short hash of the API key and a keyed hash of the user ID, never the ID itself.

## Logs

Logs pass through a redaction filter in `app/log_filters.py`. It masks API keys, tokens, passwords, bearer headers, database URLs with credentials, and long hex secrets. File names are shortened to the first two characters plus the extension, for example `ba***.apk`. The API and the worker use this filter. Living Intel has its own filter in `living_intel/log_redact.py`, installed in `living_intel/main.py`. It masks the value of every environment variable whose name marks it as a secret, plus Authorization headers, key and value pairs, and passwords in URLs, in every log line. Living Intel no longer logs request headers for live feeds.

## How to opt in

1. Set `HASH_LOOKUPS_ENABLED=true` in `.env` to allow hash only VirusTotal lookups. Set `VT_API_KEY` too.
2. Set `SHARE_SAMPLES_EXTERNALLY=true` only if you accept that sample files go to the services in the table above.
3. Apply it with `make restart s=api`, `make restart s=worker`, and `make restart s=scheduler`.

## Access model

Access follows the key, not the `user_id` that the caller sends.

* A key without an owner is an administrator key. Its holder can read, export, and erase the data of any user ID. Issue these keys only to trusted operators.
* A key with an owner (`key=owner` in `API_KEYS`) reaches that owner's data only. The dashboard lists only that owner's scans, and the status route answers 404 for a job of another owner, so the API does not confirm that the job exists.
* The API limits requests per client and locks out a client after repeated wrong keys. See [Deployment](deployment.md).

The API logs `authz_denied` when a bound key asks for another owner's data.

## Secrets

`SECRET_KEY`, `REDIS_PASSWORD`, and `POSTGRES_PASSWORD` are required. Compose refuses to start when they are unset, and the API refuses to start with a `SECRET_KEY` that is empty, shorter than 16 characters, or a placeholder. Living Intel always verifies TLS. Set `MISP_CA_CERT` to trust the MISP certificate. Without it, the API status probe skips verification only for the hosts `misp`, `localhost`, and `127.0.0.1`. The Living Intel stack uses `LIVING_INTEL_DB_PASSWORD` in its own Compose file, and the root stack uses `POSTGRES_PASSWORD`.
