# API service

The `api` service is a FastAPI application in `app/main.py`. It accepts APK uploads, reports scan status, and serves the web UI. The container listens on port 8000 and publishes it on `127.0.0.1:8000`.

The built in `/docs`, `/redoc`, and `/openapi.json` pages are disabled. Use this page as the endpoint reference.

## Authenticate

Send one of the keys from `API_KEYS` in the `X-API-Key` header. Set it once in your shell. If an entry reads `key=owner`, send only the part before the `=`.

```bash
export KEY='<your API key>'
curl -H "X-API-Key: $KEY" http://127.0.0.1:8000/scan/<job_id>
```

The API returns these status codes for authentication errors.

* `401` means the key is invalid or missing. A wrong key and a missing key get the same answer.
* `503` means `API_KEYS` is empty and `ALLOW_OPEN_DEV` is not `true`.

### Keys and owners

`API_KEYS` is a comma separated list. Each entry is one of these.

* `key` is an administrator key. It reaches the data of every owner.
* `key=owner` is a key bound to one owner, which is the `user_id` that you use at upload. The owner is the text after the last `=`. It has 1 to 64 letters, digits, and the characters `. _ @ -`. An entry with an invalid owner is ignored and logged as `auth_key_entry_ignored`, so a typo never turns a bound key into an administrator key. An entry such as `abc==`, where nothing follows the last `=`, counts as a plain key.

A bound key behaves like this.

* An upload with it always belongs to its owner. If you send a `user_id` that differs from the owner, the API returns `403`. Without `user_id`, the owner is the one bound to the key.
* It lists, reads, exports, and deletes only its owner's scans, uploads, and privacy data. A request for another owner's data returns `404`, the same answer as for data that does not exist.
* `GET /api/dashboard/scans` and the dashboard overview show only its owner's scans.

The API logs a warning at startup when a key is shorter than 16 characters. Use keys of at least 24 characters, for example from `openssl rand -hex 24`.

## Request limits

`app/protection.py` checks every request to `/api/`, `/scan`, and `/privacy` before the route runs. See [Deployment](../deployment.md) for how to tune it behind a proxy or edge service.

* `429` means the client sent more than `RATE_LIMIT_PER_MINUTE` requests in a minute, or more than `UPLOAD_LIMIT_PER_HOUR` uploads in an hour. The response has a `Retry-After` header with the seconds to wait.
* `429` also means the client is locked out. After `AUTH_FAIL_LIMIT` wrong API keys, the API refuses every request from that client address for `AUTH_LOCKOUT_SECONDS`, even with a right key.
* `403` means the request has no `User-Agent` header. Set `BLOCK_EMPTY_USER_AGENT=false` to allow it.
* `413` means the body is larger than the limit. Uploads can be about `MAX_UPLOAD_MB` plus 1 MB, and every other body can be 1 MB. The API counts the bytes that arrive, so a chunked body or a false `Content-Length` header gets the same answer.
* `400` with `Invalid host` means the `Host` header is malformed or not in `ALLOWED_HOSTS`. See [Host header check](../deployment.md#host-header-check).

The API groups IPv6 clients by their `/64` network and counts an IPv4 mapped IPv6 address as its IPv4 address. A client behind a proxy needs `TRUST_PROXY_HEADERS`, or every request shares the address of the proxy.

The API serves `/robots.txt` with `Disallow: /`, and sends `X-Robots-Tag: noindex, nofollow` on every response, so search engines stay out. Every response also carries security headers, and API responses use `Cache-Control: no-store`. Set `RATE_LIMIT_ENABLED=false` to turn the rate limits and the lockout off.

## Endpoints

Every route except `/health` and the UI files needs the `X-API-Key` header.

* `POST /scan/upload` uploads an APK. Form fields are `file` (required) and `user_id` (optional).
* `GET /scan/{job_id}` returns the scan status and result.
* `GET /health` returns `{"status": "healthy"}`. It needs no key.
* `POST /privacy/export` exports the data held for a user ID.
* `POST /privacy/delete` erases the data held for a user ID. The body needs `"confirm": true`.
* `GET /privacy/inventory/{user_id}` shows what the service holds for a user ID.
* `GET /api/dashboard/overview` returns services, scan statistics, recent scans, and intel in one response. The `recent` query parameter accepts 0 to 50.
* `GET /api/dashboard/services` returns the health and latency of each service.
* `GET /api/dashboard/intel` returns Living Intel status.
* `GET /api/dashboard/scans` lists scans. Query parameters are `limit` (1 to 100), `skip` (0 to 10000), and `verdict` (`clear`, `suspicious`, `critical`, `pending`, or `failed`). A `skip` above 10000 returns `422`, because a deep page makes MongoDB walk every skipped row.
* `GET /api/dashboard/scans/{job_id}` returns one stored scan.
* `GET /` and the files `styles.css`, `main.js`, `app.js`, and `/assets/...` serve the web UI. See [Web UI](../dashboard.md).

For the privacy request bodies and behavior, see [Privacy](../privacy.md).

## Upload a scan

```bash
curl -X POST http://127.0.0.1:8000/scan/upload \
  -H "X-API-Key: $KEY" \
  -F "file=@/path/to/app.apk" \
  -F "user_id=alice"
```

The API accepts only `.apk` files that start with the ZIP signature. It rejects empty files and files larger than `MAX_UPLOAD_MB` (default 200). When `STRICT_APK_CHECK` is `true`, which is the default, it also rejects a file of 1 KB or more that has no zip end record, because the file is truncated or crafted. The `user_id` value has 1 to 64 letters, digits, or the characters `. _ @ -`, and defaults to `default`. A key bound to an owner may leave it out or send its own owner.

The upload route answers with these codes.

* `400` for a bad file name, a file that is not `.apk`, an empty file, a missing ZIP signature, a truncated file, or a bad `user_id`.
* `403` when a bound key sends a different `user_id`.
* `413` when the file exceeds `MAX_UPLOAD_MB`.
* `503` when the scan queue is down. The API waits up to 15 seconds for the queue, removes the stored file, and asks you to try again.
* `507` when the disk is full. The API checks for free space equal to the declared size plus 64 MB, and it also handles a full disk while it writes. It removes the partial file.

The API writes each upload under a name it generates, with mode `0600`. It never uses the name that the client sends.

The response confirms the scan is queued.

```json
{"job_id": "<uuid>", "status": "queued", "message": "Scan queued"}
```

## Check a scan

```bash
curl -H "X-API-Key: $KEY" http://127.0.0.1:8000/scan/<job_id>
```

The `status` field is a Celery state. When the task finishes, `result` holds the scan output, or `{"error": "Scan failed"}` after a failure. See [Scan pipeline](../scan-pipeline.md) for the result shape.

## Configuration

`app/config.py` reads settings from the environment and `.env`. See [Environment variables](../environment.md) for the full list. Compose passes these variables to the `api` container.

* `REDIS_URL`, `MONGO_URL`, and `MONGO_DB`. The MongoDB login is the least privilege user when `MONGO_APP_USER` is set, and `admin` otherwise.
* `SECRET_KEY` and `API_KEYS`. The API refuses to start when `SECRET_KEY` is shorter than 16 characters or a placeholder.
* `VT_API_KEY`, `MOBSF_URL`, `MOBSF_API_KEY`, `LIVING_INTEL_URL`, and `LIVING_INTEL_API_KEY`
* `MISP_URL` and `MISP_CA_CERT`
* The privacy settings `RETENTION_DAYS`, `SCAN_RETENTION_DAYS`, `AUDIT_RETENTION_DAYS`, `DELETE_AFTER_SCAN`, `SHARE_SAMPLES_EXTERNALLY`, and `HASH_LOOKUPS_ENABLED`
* `MAX_UPLOAD_MB`, `STRICT_APK_CHECK`, `ALLOWED_HOSTS`, and `ALLOW_OPEN_DEV`
* The request protection settings `RATE_LIMIT_PER_MINUTE`, `UPLOAD_LIMIT_PER_HOUR`, `AUTH_FAIL_LIMIT`, `AUTH_LOCKOUT_SECONDS`, `TRUST_PROXY_HEADERS`, `TRUSTED_PROXY_HOPS`, `RATE_LIMIT_ENABLED`, and `BLOCK_EMPTY_USER_AGENT`
* `DASHBOARD_CACHE_SECONDS`
* `SCAN_SOFT_TIME_LIMIT`, `SCAN_HARD_TIME_LIMIT`, and `RESULT_EXPIRES_SECONDS`, which the API shares with the worker

## Container

The image builds in two stages, so the compiler stays out of the final image. It runs as the user with id 10001 and starts `uvicorn` with `--no-server-header`, so responses do not reveal the server version. The root file system is read only. The API gets a 512 MB tmpfs at `/tmp`, because Starlette keeps uploads above 1 MB there before the API moves them to `/data`. The tmpfs counts toward the 1.5 GB memory limit. The container has a limit of 256 processes. The health check calls `http://localhost:8000/health`, so `ALLOWED_HOSTS` must keep `localhost`.

## Logs and troubleshooting

```bash
make logs s=api
```

The access log leaves out `/health` and `/api/dashboard` requests. `app/log_filters.py` masks secrets and shortens file names in every API log line. If the API does not start, see [API health](../troubleshooting/api-health.md).

### Audit events

The API writes these events to the log. A key shows as a short hash called `key_id`, and an owner shows as a keyed hash. Secrets never appear.

* `auth_failed` (warning) means a missing or wrong key. It carries `reason` (`missing` or `invalid`), `client`, `method`, and `path`.
* `authz_denied` (warning) means a bound key asked for another owner's data. It carries `key_id` and `bound_owner`.
* `auth_lockout` (warning) means a client reached `AUTH_FAIL_LIMIT` wrong keys. It carries `client` and `seconds`.
* `audit_event` (info) carries an `action` of `upload`, `privacy_export`, `privacy_delete_requested`, or `privacy_delete_done`, plus the `outcome`, the `key_id`, and counts such as `size`.

Run `make errors s=api` to read the warnings.

## Source files

* `app/main.py`
* `app/auth.py`
* `app/config.py`
* `app/dashboard.py`
* `app/protection.py`
* `app/log_filters.py`
* `app/api/privacy.py`
