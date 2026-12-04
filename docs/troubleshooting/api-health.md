# API health

Use this page if the `api` service does not answer on port `8000`, or if it rejects requests.

## The health check does not respond

### Symptom

`curl http://127.0.0.1:8000/health` times out, is refused, or returns an error.

### Cause

The `api` service is not running, or it exited at startup. The compose file requires `REDIS_PASSWORD`, `SECRET_KEY`, and `LIVING_INTEL_API_KEY`. If one is missing, `docker compose` refuses to start the stack. The API also exits when `SECRET_KEY` is shorter than 16 characters or is a placeholder such as `changeme`. The log then says `SECRET_KEY is empty or a placeholder` or `SECRET_KEY is shorter than 16 characters`. Run `make setup` after you clear the value, so it generates a new one. A changed `SECRET_KEY` changes the keyed hashes of user ids in new audit entries.

### Fix

1. Check for missing or placeholder settings.

   ```bash
   make check
   ```

2. Check the state of the services.

   ```bash
   make status
   ```

3. Read the `api` log.

   ```bash
   make logs s=api
   ```

4. Test the endpoint. A healthy service returns `{"status":"healthy"}`. The `/health` endpoint needs no key.

   ```bash
   curl http://127.0.0.1:8000/health
   ```

If port `8000` is already in use on your host, stop the other process. The compose file publishes the `api` service on `127.0.0.1:8000`.

## The API starts but a dependency is unhealthy

### Symptom

`make status` shows `redis`, `postgres`, `mobsf`, or `misp` as unhealthy, or the `api` service restarts.

### Fix

1. Read the log of the unhealthy service. Replace `redis` with the service name.

   ```bash
   make logs s=redis
   ```

2. If the log shows an authentication error, compare the password in `.env` with the one in use. The settings are `REDIS_PASSWORD`, `MONGO_PASSWORD`, and `POSTGRES_PASSWORD`. The `mongo` and `postgres` services set their password when they first create their data volume. A later change in `.env` does not update an existing volume.

3. Recreate the service after you fix `.env`.

   ```bash
   make restart s=redis
   ```

## Requests return 401 or 503

### Symptom

* A request returns `401` with `Invalid API key`.
* A request returns `503` with `API authentication is not configured`.

### Cause

The `api` service reads the `X-API-Key` header and compares it with the values in `API_KEYS`, which is a comma separated list. If `API_KEYS` is empty, protected routes return `503` unless `ALLOW_OPEN_DEV` is `true`. The `api` service logs `auth_fail_closed` at startup in that case.

### Fix

1. Check that `API_KEYS` has a value in `.env`. Run `make setup` to generate one. The command never overwrites real values.

2. Send one of the values in the header.

   ```bash
   curl -H "X-API-Key: $KEY" http://127.0.0.1:8000/scan/<job_id>
   ```

3. Apply the setting.

   ```bash
   make restart s=api
   ```

Set `ALLOW_OPEN_DEV=true` only on a local development machine. It makes every route unauthenticated.

If `API_KEYS` holds an entry such as `key=owner`, send only the part before the `=`. An entry whose owner is not a valid user id is ignored, and the log shows `auth_key_entry_ignored`.

## Requests return 404 for data that exists

### Symptom

A scan or a user's data that you know exists returns `404`.

### Cause

The key is bound to one owner (`key=owner` in `API_KEYS`). It reaches only that owner's data, and a request for another owner's data returns `404` so the API never confirms that the data exists. The log shows `authz_denied` for privacy routes.

### Fix

Use the key of the owner who uploaded the scan, or use an unbound administrator key. An upload with a bound key and a different `user_id` returns `403`.

## Requests return 429 after wrong keys

### Symptom

Every request returns `429` with `Too many wrong API keys, try again later`, even with the right key. The response has a `Retry-After` header.

### Cause

The client sent `AUTH_FAIL_LIMIT` wrong or missing keys, 10 by default. The API refuses every request from that address for `AUTH_LOCKOUT_SECONDS`, 900 seconds by default, even with a correct key. The window starts at the first wrong key. The log shows `auth_lockout` with the client address.

Other `429` answers have different texts. `Too many requests` means the client passed `RATE_LIMIT_PER_MINUTE`. `Upload limit reached, try again later` means it passed `UPLOAD_LIMIT_PER_HOUR`.

### Fix

1. Read the wait time in seconds from the `Retry-After` header.

   ```bash
   curl -i -H "X-API-Key: $KEY" http://127.0.0.1:8000/scan/test
   ```

2. Stop the clients that send the wrong key. A script with an old key keeps the lockout alive, because every new wrong key counts. The web UI also stops sending after a `429` until the wait is over.
3. Wait for the time in `Retry-After`. The lockout ends on its own.
4. To end it sooner, delete the counter in Redis. Replace `172.18.0.1` with the address from the `auth_lockout` log line. For an IPv6 client use the `/64` form that the log shows.

   ```bash
   make errors s=api
   docker compose --profile intel exec redis sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli DEL "rl:authfail:172.18.0.1"'
   ```

   The Redis `DEL` command is allowed, while `FLUSHALL` and `KEYS` are not. If Redis was down, each API process counted in memory. Restart the API with `make restart s=api` to clear that.

5. Set the right key, then try again. If you run behind a proxy and every user shares one address, set `TRUST_PROXY_HEADERS=true` and `TRUSTED_PROXY_HOPS`, so one user cannot lock out all the others. See [Deployment](../deployment.md).

## Requests return 400 with Invalid host

### Symptom

A request returns `400` with `{"detail": "Invalid host"}`. The container health check may fail too.

### Cause

The `Host` header is malformed, or the name in it is not on `ALLOWED_HOSTS`. This happens when you reach the API through a new domain, a tunnel, a reverse proxy, or a LAN address, for example `scan.example.com` or `192.168.1.20`.

### Fix

1. Add the name that your client uses to `ALLOWED_HOSTS` in `.env`. Keep `localhost` and `127.0.0.1`, because the container health check calls `http://localhost:8000/health`. An entry such as `*.example.com` matches every subdomain, and the port is ignored.

   ```bash
   ALLOWED_HOSTS=localhost,127.0.0.1,scan.example.com
   ```

2. Apply the setting.

   ```bash
   make restart s=api
   ```

3. Test with an explicit header.

   ```bash
   curl -H "Host: scan.example.com" http://127.0.0.1:8000/health
   ```

`make check` warns when `ALLOWED_HOSTS` has no `localhost`. An empty `ALLOWED_HOSTS` accepts any well formed host.

## Uploads fail with 400, 413, 503, or 507

### Symptom

`POST /scan/upload` returns an error.

### Cause and fix

* `400` with `Only .apk files are accepted`, `Empty file`, or `File is not a valid APK (zip) archive` means the file is not an APK. `File is not a complete APK (zip) archive, it looks truncated` means the upload ended early or the file is damaged. Upload the file again. Set `STRICT_APK_CHECK=false` only if you must accept such files, which `make check` reports as a weakening.
* `413` means the file is larger than `MAX_UPLOAD_MB` plus 1 MB, or another body is larger than 1 MB.
* `503` with `Scan queue unavailable, try again later` means Redis did not accept the job within 15 seconds. Check `make status` and `make logs s=redis`. The API removes the stored file, so upload it again when Redis is healthy.
* `507` means there is not enough disk space for the upload. The API needs free space equal to the file size plus 64 MB in `./data`. Free space or remove old uploads, then run `make purge`.

## Related pages

* [API service](../services/api.md)
* [Logs](../logs/index.md)
