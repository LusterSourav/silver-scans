# Environment variables

Silver Scan reads its settings from `.env` in the repository root. Docker Compose substitutes these values into `docker-compose.yml`. `.gitignore` excludes `.env` and every `.env.*` file except the example files, so none of them is committed. It also excludes `living_intel/data/` and `*.mmdb`.

## Create `.env`

1. Run the setup target.

   ```bash
   make setup
   ```

   The script copies `env.example` to `.env`, sets mode 600, and generates random values for every local secret. It never overwrites a real value.
2. Check the result.

   ```bash
   make check
   ```

   The command reports missing or placeholder settings and never prints a secret value. It also warns about guessable or short keys, a `.env` file that others can read, an `ALLOWED_HOSTS` list without `localhost`, `STRICT_APK_CHECK=false`, and any security flag that you switched on.

To generate a value yourself, run `openssl rand -hex 24`.

## Required settings

`make up` stops until all of these are set. `make setup` generates every one except `MISP_ADMIN_EMAIL`, which keeps the value from `env.example` until you change it.

* `SECRET_KEY`. Key for the keyed hash of user ids. The API refuses to start if it is empty, shorter than 16 characters, or a placeholder such as the development default, `changeme`, or `secret`.
* `API_KEYS`. Comma separated keys that clients send in the `X-API-Key` header. An entry is `key` for an administrator or `key=owner` for a key bound to one owner. See [Deployment](deployment.md).
* `MOBSF_API_KEY`. Key that the worker and API use to call MobSF.
* `LIVING_INTEL_API_KEY`. Key that the API and worker send to Living Intel.
* `POSTGRES_PASSWORD`. Password for the PostgreSQL database that Living Intel uses.
* `MONGO_PASSWORD`. Password for the MongoDB `admin` user. Use hex, because the password goes into a connection URL.
* `REDIS_PASSWORD`. Password for Redis.
* `MISP_ADMIN_EMAIL`. Login email of the MISP admin user.
* `MISP_ADMIN_PASSWORD`. Password of the MISP admin user.
* `MISP_DB_PASSWORD`. Password of the MariaDB `misp` user inside the MISP container.
* `LIVING_INTEL_DB_PASSWORD`. Used by the separate `docker-compose.yml` in `living_intel/`. The root stack uses `POSTGRES_PASSWORD`.

Compose builds `REDIS_URL`, `MONGO_URL`, and `MONGO_DB` for the containers from the passwords above. You do not need to set them. If `MONGO_URL` in `.env` points at a hosted database, `make check` warns you. The `MONGO_URL` that Compose builds carries timeouts, so a dead database fails in 10 seconds and does not hang a request.

## MongoDB least privilege user

By default the application connects as `admin`. These settings switch it to a user that can read and write only the `forensics` database.

* `MONGO_APP_USER`. Name of the user. `make setup` sets `silverscan_app` on a new install. Leave it empty to keep the admin login.
* `MONGO_APP_PASSWORD`. Password of that user. Use hex.
* `MONGO_AUTH_DB`. Database that holds the user. The script creates the user in `forensics`.

A new install gets the user on the first start of MongoDB. On an install with data, run `make mongo-app-user`, then `make restart s="api worker scheduler"`. The command fills the three settings in `.env`. The `admin` login stays valid. To go back, empty all three settings in `.env` and recreate the same three services. Compose then builds the `admin` login again. Emptying only `MONGO_APP_USER` leaves the other two values in place, and the login fails. See [Deployment](deployment.md).

## Privacy settings

`make setup` writes these defaults when they are missing. See [Privacy](privacy.md) for what each one allows.

* `SHARE_SAMPLES_EXTERNALLY`. Default `false`.
* `HASH_LOOKUPS_ENABLED`. Default `false`.
* `DELETE_AFTER_SCAN`. Default `true`.
* `RETENTION_DAYS`. Default `30`.
* `SCAN_RETENTION_DAYS`. Default `90`.
* `AUDIT_RETENTION_DAYS`. Default `365`.

## Optional integrations

Each feature stays off until you set its key. `make check` lists which are set.

* `VT_API_KEY`. VirusTotal in the scan pipeline and in Living Intel.
* `OTX_API_KEY`. AlienVault OTX feeds and enrichment.
* `GITHUB_TOKEN`. GitHub advisory feeds. Both feeds send it as a Bearer token. Without it, GitHub allows 60 requests per hour. With it, the limit is 5000 requests per hour. If GitHub rejects the token with 401, the feed logs a warning and continues without it.
* `NVD_API_KEY`. NVD CVE feed.
* `URLHAUS_API_KEY`. URLhaus feed. Create the key at `auth.abuse.ch`.
* `MISP_URL` and `MISP_KEY`. MISP connection for Living Intel. For the bundled container, use `https://misp:443` as the URL and run `make misp-key` to store the key.
* `MISP_CA_CERT`. Path inside the container to a CA file that signs the MISP certificate, for example `/certs/misp-ca.pem`. Put the file in `./certs`, which Compose mounts read only at `/certs` in the `api` and `living-intel` containers. Living Intel always verifies TLS, so a self signed MISP needs this setting. See [MISP service](services/misp.md).
* `OPENCTI_URL` and `OPENCTI_TOKEN`. OpenCTI connection.
* `TAXII_URL`, `TAXII_USER`, `TAXII_PASS`, and `TAXII_COLLECTIONS`. TAXII 2.1 feed. `TAXII_COLLECTIONS` is an optional list of collection IDs.
* `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY`. GeoIP database downloads by the `geoip-updater` service, which reads them from `.env`. The `GeoIP.conf` file in the repository is only a template with placeholder values, and no service uses it.
* `HYBRID_ANALYSIS_API_KEY`, `GREYNOISE_API_KEY`, `SHODAN_API_KEY`, `PASSIVETOTAL_USERNAME`, and `PASSIVETOTAL_API_KEY`. Living Intel enrichment plugins.
* `LIVING_INTEL_CORS_ORIGINS`. Origins that may call Living Intel from a browser. The default allows `http://127.0.0.1:8000` and `http://localhost:8000`.

## Living Intel security settings

Compose passes these settings to the `living-intel` container. `living_intel/.env.example` describes each one. The defaults are the safe choice.

* `LIVING_INTEL_ALLOWED_HOSTS`. Extra host names that may resolve to private addresses. Default empty. The hosts in `MISP_URL`, `OPENCTI_URL`, and `TAXII_URL` are allowed without it.
* `LIVING_INTEL_ALLOW_INSECURE_TLS`. Default `false`. Set it to `true` only to turn TLS verification off for MISP. Prefer `MISP_CA_CERT`. A feed setting `verify_ssl` has no effect without it.
* `LIVING_INTEL_ALLOW_API_UPDATES`. Default `false`. Lets `POST /api/v1/updates/{component}` refresh data.
* `LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS`. Default `false`. Loads Python plugins from `LIVING_INTEL_PLUGIN_DIRS`. That runs code from disk. `LIVING_INTEL_PLUGIN_ALLOWLIST` limits the plugin names.
* `LIVING_INTEL_ALLOW_API_ENV_AUTH`. Default `false`. Lets feeds created through the API use `${VAR}` placeholders.
* `LIVING_INTEL_MAX_BODY_BYTES`. Default `1048576`. Largest request body.
* `LIVING_INTEL_MAX_FEED_BYTES`. Default `67108864`. Largest feed download.
* `LIVING_INTEL_MAX_BULK_ENRICH`. Default `50`. Indicators per bulk enrich call.
* `LIVING_INTEL_CONNECT_ATTEMPTS`. Default `10`. Start up connection attempts to the databases.

## Upload and access settings

Compose passes these settings to the `api` container.

* `MAX_UPLOAD_MB`. Largest APK the API accepts. Default `200`. The API keeps one upload in a 512 MB tmpfs, so stay below about 400.
* `ALLOWED_HOSTS`. Host names the API accepts in the `Host` header, separated by commas. `*.example.com` matches subdomains. The Compose default is `localhost,127.0.0.1`. Keep `localhost`, because the container health check uses it. Add your domain when you use a proxy or tunnel. An empty value accepts any well formed host.
* `STRICT_APK_CHECK`. Default `true`. Rejects an upload of 1 KB or more that has no zip end record, such as a truncated or crafted file.
* `ALLOW_OPEN_DEV`. Default `false`. Set it to `true` only for local development, because it leaves every route unauthenticated when `API_KEYS` is empty.

## Request protection

`app/protection.py` reads these settings. See [Deployment](deployment.md) for how they work with an edge service, and [API service](services/api.md) for the responses. `env.example` lists them, and Compose passes them to the `api` container.

* `RATE_LIMIT_PER_MINUTE`. Requests per minute for each client across all API routes. Default `120`.
* `UPLOAD_LIMIT_PER_HOUR`. Uploads per hour for each API key and client address. Default `20`.
* `AUTH_FAIL_LIMIT`. Wrong API keys allowed before the client is locked out. Default `10`.
* `AUTH_LOCKOUT_SECONDS`. Length of the lockout in seconds. Default `900`.
* `TRUST_PROXY_HEADERS`. Set it to `true` only behind a proxy you control, so the API reads the client address from the proxy headers. Default `false`.
* `TRUSTED_PROXY_HOPS`. Number of trusted proxies in front of the API. Default `1`.
* `DASHBOARD_CACHE_SECONDS`. Seconds the dashboard reuses one service health check for every viewer. Default `10`. A value of `0` turns the cache off.
* `RATE_LIMIT_ENABLED`. Default `true`. Set it to `false` to turn off the rate limits and the lockout. Use it only for load tests on a private machine.
* `BLOCK_EMPTY_USER_AGENT`. Default `true`. Set it to `false` to accept API calls without a `User-Agent` header.

All of these settings are in `env.example`, and Compose passes them to the `api` service. IPv6 clients count by their `/64` network.

## Scan limits

The worker reads these settings. They stop zip bombs and runaway tools. `env.example` lists them with their defaults, and Compose passes them to the `worker` container. `SCAN_SOFT_TIME_LIMIT`, `SCAN_HARD_TIME_LIMIT`, and `RESULT_EXPIRES_SECONDS` also reach the `api` and `scheduler` containers, because all three read `app/celery_app.py` and must agree.

* `SCAN_MAX_UNCOMPRESSED_MB`. Default `1024`. Total unpacked size of one archive.
* `SCAN_MAX_ENTRY_MB`. Default `128`. Largest single file inside an archive.
* `SCAN_MAX_COMPRESSION_RATIO`. Default `200`. Largest allowed unpacked size divided by packed size, checked for entries over 1 MB.
* `SCAN_MAX_TOOL_DIR_MB`. Default `2048`. Largest decompiler output folder. The worker `/tmp` tmpfs is 2 GB.
* `SCAN_JAVA_OPTS`. Default `-Xmx1536m`. Java options for the decompilers.
* `SCAN_SOFT_TIME_LIMIT`. Default `3300`. Seconds before a scan gets a soft warning and can save a failed result.
* `SCAN_HARD_TIME_LIMIT`. Default `3600`. Seconds before the worker kills the scan.
* `WORKER_MAX_MEMORY_KB`. Default `1536000`. A worker process restarts after it uses this much memory.
* `RESULT_EXPIRES_SECONDS`. Default `86400`. Seconds Celery keeps task results in Redis.

The worker `/tmp` is a 2 GB tmpfs that counts toward the worker memory limit of 6 GB. It holds the extracted DEX files and the output of apktool, jadx, and Ghidra for every running scan. The default of `SCAN_MAX_TOOL_DIR_MB` equals the whole tmpfs, so lower it, for example to `1024`, if you want one tool to stop before the tmpfs fills. See [Scan pipeline](scan-pipeline.md) and [Worker scan failures](troubleshooting/worker-scan-failures.md).

## Java for Ghidra

You do not set Java variables in `.env`. `Dockerfile.worker` links `/usr/lib/jvm/default-java` to the installed OpenJDK 21 and sets both `JAVA_HOME` and `GHIDRA_JAVA_HOME` to that path. `docker-compose.yml` sets `JAVA_HOME` again for the worker and scheduler.

## Apply changes

Containers read `.env` only when they are created. After you edit it, recreate the affected service.

```bash
make restart s=api
```

Replace `api` with `worker`, `scheduler`, or `living-intel` as needed.
