# Security checklist

Use this checklist before you rely on a Silver Scan installation. Each item matches a feature in the repository. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Secrets

* [ ] Run `make setup` so every secret is random, and run `make check` until it reports no missing settings.
* [ ] Keep `.env` out of version control and shared backups. The file has mode 600 after `make setup`.
* [ ] Give each client its own key in `API_KEYS`. Remove a key from the list to revoke it.
* [ ] Bind a key to one owner with `key=owner` for every client that does not need to see other owners' data. Keep unbound keys for administrators.
* [ ] Keep every key at least 24 characters long. `make check` warns about short or guessable keys.
* [ ] Confirm that `SECRET_KEY` is at least 16 characters long and not a placeholder. The API refuses to start with a weak value.
* [ ] Keep `STRICT_APK_CHECK` at `true`.
* [ ] Run `make security` to scan for bandit findings, vulnerable dependencies, and leaked secrets.

## Authentication

* [ ] Leave `ALLOW_OPEN_DEV` at `false`. With `API_KEYS` empty, the API then returns 503 instead of opening every route.
* [ ] Leave `LIVING_INTEL_API_KEY` set. Living Intel returns 503 without it.
* [ ] Send keys only in the `X-API-Key` header.

The API compares keys in constant time. An unbound key can export or erase the data of any user ID, so share it only with people you trust with all stored data. A bound key reaches only its own owner. See [Privacy](privacy.md).

Watch the log for `auth_failed` and `authz_denied` events. They show wrong keys and attempts to reach another owner's data. See [Logs](logs/index.md).

## Network exposure

* [ ] Run `make status` and confirm that published ports show `127.0.0.1`. Compose binds `8000` (API), `8001` (MobSF), `8080` (Living Intel), and `8443` (MISP) to `127.0.0.1`.
* [ ] Confirm that MongoDB, PostgreSQL, and Redis publish no ports.
* [ ] If you expose the API to other machines, put a reverse proxy with TLS in front of it. Port 8000 has no TLS. See [Deployment](deployment.md).
* [ ] Confirm that `ALLOWED_HOSTS` lists the host names you serve and still contains `localhost`. The API answers 400 to any other `Host` header.
* [ ] Keep rate limiting on. `RATE_LIMIT_PER_MINUTE` and `UPLOAD_LIMIT_PER_HOUR` limit each client, and the API answers with `429` when a client goes over. After `AUTH_FAIL_LIMIT` wrong keys, the client is locked out for `AUTH_LOCKOUT_SECONDS`.
* [ ] Set `TRUST_PROXY_HEADERS=true` only behind a proxy you control, and set `TRUSTED_PROXY_HOPS` to the number of proxies. Otherwise a client can fake its address to avoid the limits.
* [ ] Set `MISP_CA_CERT` to the MISP certificate, as described in [MISP service](services/misp.md). Living Intel always verifies TLS, so without the setting it cannot read from the bundled MISP.
* [ ] Leave `LIVING_INTEL_ALLOW_INSECURE_TLS`, `LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS`, `LIVING_INTEL_ALLOW_API_UPDATES`, and `LIVING_INTEL_ALLOW_API_ENV_AUTH` at `false`. `make check` warns when one is `true`.
* [ ] Add a host to `LIVING_INTEL_ALLOWED_HOSTS` only when a feed really needs a private address.
* [ ] Confirm that the `data` network is internal. Databases must not join `edge`.

## Uploads

* [ ] Keep the upload limit as small as your APKs allow. The API rejects files that are not `.apk`, do not start with the ZIP signature, lack a ZIP end record, are empty, or exceed `MAX_UPLOAD_MB`.
* [ ] Keep the scan limits `SCAN_MAX_UNCOMPRESSED_MB`, `SCAN_MAX_ENTRY_MB`, and `SCAN_MAX_COMPRESSION_RATIO` at their defaults unless your APKs need more. They stop zip bombs.
* [ ] Keep `DELETE_AFTER_SCAN` at `true` unless you need the sample later.
* [ ] Confirm that retention values suit your policy. `make purge` runs the purge on demand.

## Containers

* [ ] Every service except `misp` drops all Linux capabilities and sets `no-new-privileges`. Do not remove these settings.
* [ ] The API, worker, scheduler, Living Intel, and database containers use a read only root file system.
* [ ] The API, worker, and Living Intel images run as the user with id 10001. On Linux, `./data` and `./living_intel/data` belong to that user.
* [ ] Compose sets memory, CPU, and process limits for each long running service. Adjust them for your host.
* [ ] Neither the API image nor the worker image contains a Docker client, and Compose does not mount the Docker socket. Do not add the socket.
* [ ] Every image in `docker-compose.yml` is pinned by version and digest. Update them by hand and keep the digest.
* [ ] The application connects to MongoDB as the least privilege user. Run `make mongo-app-user` if `make check` says the app still uses the admin login.
* [ ] The `misp` container does not drop capabilities. Keep its port on `127.0.0.1`.

## Data sharing

* [ ] Leave `SHARE_SAMPLES_EXTERNALLY` at `false` unless you accept that sample files go to third parties.
* [ ] Leave `HASH_LOOKUPS_ENABLED` at `false` unless you accept that SHA 256 hashes go to VirusTotal.
* [ ] Remove API keys for enrichment services you do not want to receive indicator values.

## Monitoring

* [ ] Use `make status` to check health, and `make errors` to find recent warnings and errors.
* [ ] Check the disk space of `./data` and of the Docker volumes.
* [ ] Logs of the API, worker, and Living Intel pass through redaction filters that mask keys, tokens, passwords, and database URLs. Still review a log before you share it.

Related pages are [Architecture](architecture.md) and [Backup and recovery](backup-recovery.md).
