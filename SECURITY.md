# Security policy

## Report a vulnerability

Report vulnerabilities privately. Do not open a public issue.

1. Open the [Security tab](https://github.com/LusterSourav/silver-scans/security) of the repository.
2. Select **Report a vulnerability**. If you do not see the button, open an issue that asks for a private contact route and does not describe the problem.
3. Include a description, the steps to reproduce, the impact, and a suggested fix if you have one.

## Authentication and secrets

Authentication fails closed.

* The scanner API returns 503 on protected routes when `API_KEYS` is empty. Set `ALLOW_OPEN_DEV=true` only for local development. It removes authentication from every route.
* Each entry in `API_KEYS` is either `key` or `key=owner`. A plain key is an administrator key and sees every owner's data. A key with an owner is bound to that owner. It can list, read, export, and delete only that owner's data. Data of another owner answers 404, so the API never confirms that it exists. An upload for another `user_id` answers 403. See [API service](docs/services/api.md).
* The API compares keys in constant time, and a wrong key and a missing key get the same 401 answer.
* The API refuses to start when `SECRET_KEY` is empty, shorter than 16 characters, or a placeholder such as `changeme`.
* The Living Intel service requires an `X-API-Key` header on every route except `/api/v1/health`. The key is `LIVING_INTEL_API_KEY`. The scanner sends it for you.
* Run `make setup` (which runs `scripts/setup.sh init`) to generate `SECRET_KEY`, `API_KEYS`, `LIVING_INTEL_API_KEY`, and the other local secrets. The script never overwrites an existing value.
* Run `make check` (which runs `scripts/setup.sh check`) to list missing or placeholder settings. It also warns about guessable or short keys, a `.env` file that others can read, an `ALLOWED_HOSTS` list without `localhost`, and settings that weaken a safe default. It warns when `.env` holds a hosted MongoDB `MONGO_URL`. Remove that variable. The compose file builds the URL from `MONGO_PASSWORD`.

## Audit events

The API writes security events to its log. Secrets never appear in them. A key shows as a short hash called `key_id`, and an owner shows as a keyed hash.

* `auth_failed` means a request had a missing or wrong key. The line holds the reason, the client address, the method, and the path.
* `authz_denied` means a bound key asked for another owner's data.
* `audit_event` lines carry an `action` field. The actions are `upload`, `privacy_export`, `privacy_delete_requested`, and `privacy_delete_done`.

Run `make errors s=api` to see the warnings. Run `make logs s=api` to see everything.

## Network exposure

* Docker Compose binds the published ports `8000`, `8001`, `8080`, and `8443` to `127.0.0.1`.
* MongoDB, PostgreSQL, and Redis publish no ports and require a password. They live on the `data` network, which is internal and has no route to the internet. Only `api`, `worker`, `scheduler`, and `living-intel` join it. Services that need the internet, or that publish a port, use the `edge` network.
* The API checks the `Host` header. A malformed host returns 400. Set `ALLOWED_HOSTS` to the names you serve, and keep `localhost` in the list because the container health check uses it.
* Living Intel allows cross origin requests only from the origins in `LIVING_INTEL_CORS_ORIGINS`. The default is `http://127.0.0.1:8000,http://localhost:8000`.

## Container hardening

* Every service except `misp` drops all Linux capabilities and sets `no-new-privileges`. A tool container adds back only the few capabilities that its package installer needs.
* The API, worker, scheduler, Living Intel, PostgreSQL, Redis, MongoDB, and Ghidra containers use a read only root file system. Writable paths are tmpfs mounts or named volumes.
* The API, worker, Living Intel, and Ghidra images run as the user with id 10001. PostgreSQL and MongoDB start as their own service users.
* Compose sets memory and process limits on every long running service.
* Redis runs with an access control list that removes the dangerous commands, such as `FLUSHALL`, `KEYS`, `CONFIG`, and `SHUTDOWN`. PostgreSQL hashes new passwords with SCRAM.
* The `misp` container is the exception. It starts services as root and uses `sudo`, so Compose does not apply `cap_drop` or `no-new-privileges` to it. Keep its port bound to `127.0.0.1`.
* Neither the API image nor the worker image contains a Docker client, and Compose does not mount the Docker socket.

## MongoDB least privilege user

By default the application connects to MongoDB as `admin`. You can switch to a user that can read and write only the `forensics` database. A new install gets this user on the first start of MongoDB. An existing install needs one command.

```bash
make mongo-app-user
make restart s="api worker scheduler"
```

The command stores `MONGO_APP_USER`, `MONGO_APP_PASSWORD`, and `MONGO_AUTH_DB` in `.env`. The `admin` login stays valid, and the backup script still uses it. To go back, empty `MONGO_APP_USER`, `MONGO_APP_PASSWORD`, and `MONGO_AUTH_DB` in `.env` and recreate the same three services. Compose then builds the `admin` login again. Emptying only the user name leaves the other two values in place, and the login fails. See [Deployment](docs/deployment.md).

## Request limits

`app/protection.py` guards every API route. Each client gets `RATE_LIMIT_PER_MINUTE` requests per minute and `UPLOAD_LIMIT_PER_HOUR` uploads per hour. After `AUTH_FAIL_LIMIT` wrong API keys, the client is locked out for `AUTH_LOCKOUT_SECONDS`. Requests with no `User-Agent` are refused, and every response carries security headers. Set `TRUST_PROXY_HEADERS=true` only behind a proxy you control. See [Deployment](docs/deployment.md) for the matching Cloudflare edge settings.

* The API counts the bytes that arrive, so a chunked body or a false `Content-Length` cannot get past the size cap. An upload over `MAX_UPLOAD_MB` plus 1 MB, or any other body over 1 MB, gets 413.
* The API groups IPv6 clients by their `/64` network, so one host cannot rotate addresses to avoid a limit. An IPv4 mapped IPv6 address counts as its IPv4 address.
* The dashboard list route caps `skip` at 10000.

## Uploads

The API accepts only `.apk` files that start with the zip signature. When `STRICT_APK_CHECK` is `true`, which is the default, it also rejects a file of 1 KB or more that has no zip end record, because such a file is truncated or crafted. It streams each upload to disk with mode `0600` and rejects files larger than `MAX_UPLOAD_MB`. It answers 507 when the disk is full and 503 when the scan queue is down, and it removes the partial file in both cases.

## Untrusted APK handling

The worker treats every APK as hostile.

* It validates the zip before it unpacks anything. It refuses an archive with too many entries, duplicate names, an unpacked size above `SCAN_MAX_UNCOMPRESSED_MB`, one entry above `SCAN_MAX_ENTRY_MB`, or a compression ratio above `SCAN_MAX_COMPRESSION_RATIO`. It never uses an entry name as a file name, so a crafted path cannot write outside the work folder.
* Each job gets its own private temporary folder with mode `0700`, and the worker removes it when the job ends.
* Each external tool runs in its own process group with a timeout. On a timeout, the worker kills the tool and its children. It kills a tool whose output folder grows beyond `SCAN_MAX_TOOL_DIR_MB`. `SCAN_JAVA_OPTS` caps the Java heap.
* Celery accepts JSON only. A forged message on the broker cannot run code through `pickle`.
* A scan has a soft time limit of `SCAN_SOFT_TIME_LIMIT` seconds and a hard limit of `SCAN_HARD_TIME_LIMIT` seconds. The worker process restarts after it uses `WORKER_MAX_MEMORY_KB`.
* A repeated task returns the stored result instead of scanning twice, and a task retries only after a transient error such as a lost database connection.
* YARA rules compile once with a 60 second match timeout, and they also run on the DEX files taken out of the APK.
* The worker sends the VirusTotal key and the MobSF key in request headers, never in a URL. It deletes the scan from MobSF after the scan when `DELETE_AFTER_SCAN` is `true`.

See [Scan pipeline](docs/scan-pipeline.md) for the full list of limits.

## Living Intel hardening

* The service blocks server side request forgery. It accepts only `http` and `https` URLs without credentials. It checks every address that a name resolves to, and it refuses private, loopback, link local, and cloud metadata addresses. It follows redirects by hand and checks each hop. List a private host in `LIVING_INTEL_ALLOWED_HOSTS` only when you need it. The hosts in `MISP_URL`, `OPENCTI_URL`, and `TAXII_URL` are allowed automatically.
* TLS verification is always on. Set `MISP_CA_CERT` to trust a private certificate authority. `LIVING_INTEL_ALLOW_INSECURE_TLS=true` turns verification off for MISP only and logs a warning each time. A feed setting `verify_ssl` of `false` has no effect unless `LIVING_INTEL_ALLOW_INSECURE_TLS` is `true`.
* External plugins are off. Set `LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS=true` to load Python files from `LIVING_INTEL_PLUGIN_DIRS`. This runs code from disk, so enable it only for folders you control.
* Remote updates are off. `POST /api/v1/updates/{component}` works only when `LIVING_INTEL_ALLOW_API_UPDATES=true`, and it updates data, never code.
* A feed created through the API cannot use `${VAR}` placeholders unless `LIVING_INTEL_ALLOW_API_ENV_AUTH=true`. Even then, only an allow list of variable names resolves.
* Downloads stop at `LIVING_INTEL_MAX_FEED_BYTES`, and request bodies stop at `LIVING_INTEL_MAX_BODY_BYTES`. A bulk enrich call takes at most `LIVING_INTEL_MAX_BULK_ENRICH` indicators, 50 by default.
* Every indicator passes the validation in `living_intel/ioc.py`. The CSV export neutralizes cells that start with `=`, `+`, `-`, or `@`, so a spreadsheet does not run them as formulas.
* Living Intel masks API keys, tokens, and passwords in every log line through `living_intel/log_redact.py`. It does not log request headers.

## MISP certificate

The `misp` container creates a certificate that names `misp`, `localhost`, and `127.0.0.1`. It keeps the certificate in the `misp_certs` volume, so the certificate survives a recreate. Living Intel verifies it only when you trust it.

1. Copy the certificate out of the container.

   ```bash
   mkdir -p certs
   docker compose --profile intel exec -T misp cat /etc/apache2/ssl/misp.crt > certs/misp-ca.pem
   ```

2. Set `MISP_CA_CERT=/certs/misp-ca.pem` in `.env`.
3. Recreate the services that read it.

   ```bash
   make restart s="api living-intel"
   ```

The API status probe for MISP skips verification only when the host in `MISP_URL` is `misp`, `localhost`, or `127.0.0.1` and `MISP_CA_CERT` is empty. Any other host is verified with the system trust store.

## Privacy and data retention

* Samples and hashes stay on the machine by default. See [Privacy](docs/privacy.md).
* The worker deletes the uploaded sample and decompiler output after the scan when `DELETE_AFTER_SCAN` is `true`, which is the default.
* `RETENTION_DAYS`, `SCAN_RETENTION_DAYS`, and `AUDIT_RETENTION_DAYS` set how long uploads, scan results, and audit entries are kept. Run `make purge` to apply them now.

## Container images and dependencies

* Compose pins every image by version and digest, for example `redis:7.4.12-alpine3.22@sha256:...`. The Dockerfiles pin the Python base image by digest. Dependabot proposes updates for the Dockerfiles, so you update the images in `docker-compose.yml` by hand. To read the digest of a tag, run `docker buildx imagetools inspect IMAGE:TAG`.
* The Ghidra 11.3.1 and jadx 1.5.1 downloads in `Dockerfile.worker` and `Dockerfile.ghidra` are checked against a SHA 256 value, and the build fails on a mismatch.
* The worker image has multiple stages. The compiler and the download tools stay in the build stages, and the final image runs as the user with id 10001.
* The main pinned versions are `fastapi==0.165.1`, `starlette==1.10.0`, and `mvt==2026.11.30`. The test tools are `pytest==9.2.0` and `pytest-asyncio==1.5.0`.
* Living Intel installs only the packages it imports. It talks to MISP, OpenCTI, and TAXII over plain HTTPS with `aiohttp`, so it no longer needs `pymisp`, `stix2`, or `taxii2-client`.
* Dependabot watches the `pip`, `github-actions`, `docker`, and `npm` ecosystems. It waits three days after each release before it suggests the update.
* The workflow `.github/workflows/security.yml` runs a Trivy scan when dependencies or Dockerfiles change, and every Monday.
* The workflow `.github/workflows/secrets.yml` runs Gitleaks on every push, so a committed key fails the check. Pull requests run it only when they come from a fork.
* Every workflow action is pinned to a full commit SHA, so a moved tag cannot change the code that runs.
* `.gitignore` excludes `.env.*` files except the example files, `living_intel/data/`, `certs/`, `*.mmdb`, `*.sarif`, and key files such as `*.p12`, `*.pfx`, and `id_rsa*`.
* `GeoIP.conf` is a template with placeholders. The `geoip-updater` service reads `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` from `.env`.
* Run `make security` to run `bandit`, `pip-audit`, and the secret and privacy check locally.

## Rotate the Mongo password

The setup script never changes `MONGO_PASSWORD`. MongoDB reads `MONGO_INITDB_ROOT_PASSWORD` only when it creates the data volume. To rotate the password, follow these steps.

1. Back up the data. The command writes a folder under `backups/`. See [Backup and recovery](docs/backup-recovery.md).

   ```bash
   make backup
   ```

2. Change the password inside MongoDB.

   ```bash
   docker compose exec mongo mongosh -u admin -p "$MONGO_PASSWORD" --authenticationDatabase admin --eval 'db.getSiblingDB("admin").changeUserPassword("admin", passwordPrompt())'
   ```

3. Set `MONGO_PASSWORD` in `.env` to the new value.
4. Recreate the dependent services.

   ```bash
   docker compose --profile intel up -d api worker scheduler
   ```

5. Confirm that the dashboard shows MongoDB as up. Then delete the backup folder when you no longer need it.

To rotate the password of the least privilege user, delete `MONGO_APP_PASSWORD` from `.env` and run `make mongo-app-user` again. The command sets a new password and saves it. Then run `make restart s="api worker scheduler"`.

If a hosted MongoDB credential was ever stored in `.env` or in a backup of it, treat the credential as exposed. Rotate it in the provider console, delete the old `.env.bak` files, and remove `MONGO_URL` from `.env`.
