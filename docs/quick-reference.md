# Quick reference

Use `make` targets for daily work. Run `make help` to list them. Targets use `docker compose` when it is installed, and `docker-compose` otherwise.

## Make targets

* `make setup` creates `.env` and generates local secrets.
* `make check` reports missing or placeholder settings, guessable keys, and settings that weaken a safe default.
* `make up` starts the core stack (`intel` profile).
* `make up-tools` starts the scanner tool containers one at a time.
* `make up-re` builds and starts the `ghidra` container (`re` profile).
* `make down` stops everything and keeps data volumes.
* `make status` shows running services.
* `make logs s=api` prints the last 100 lines. Add `f=1` to follow.
* `make errors` prints warning and error lines from the last 10 minutes. Add `s=worker` to limit it to one service.
* `make restart s=api` recreates a service so new `.env` values apply. Quote several names, for example `make restart s="api worker scheduler"`.
* `make rebuild s=worker` rebuilds an image without cache and recreates the service.
* `make misp-key` generates a MISP admin API key and stores it as `MISP_KEY` in `.env`.
* `make mongo-app-user` creates the MongoDB user that reaches only the `forensics` database and stores it in `.env`. See [Deployment](deployment.md).
* `make purge` runs the retention purge now.
* `make backup` saves MongoDB and PostgreSQL to a new folder in `backups/` and keeps the newest 7. See [Backup and recovery](backup-recovery.md).
* `make docker-clean` frees disk space that Docker no longer needs. See [Free disk space](#free-disk-space).
* `make restore d=backups/FOLDER` restores one of those folders after you confirm.
* `make test` runs the tests that need no Docker. See [Contributing](../CONTRIBUTING.md) for the packages.
* `make lint` runs `ruff` for real errors only.
* `make security` runs `bandit`, `pip-audit`, and the secret and privacy check, when installed.

## Ports

All ports bind to `127.0.0.1`.

* API and web UI on `8000`
* MobSF on `8001`
* Living Intel on `8080`
* MISP on `8443` (HTTPS)

MongoDB, PostgreSQL, and Redis publish no ports.

## Health checks

```bash
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8080/api/v1/health
curl http://127.0.0.1:8001/
curl -k https://127.0.0.1:8443/
```

The `-k` option skips verification of the self signed MISP certificate. To check the databases, run `make status` and look for healthy services. The API answers 400 when the `Host` header is not in `ALLOWED_HOSTS`, so use `127.0.0.1` or `localhost` for these checks.

## Scan an APK

1. Set your key. Use one of the values in `API_KEYS` in `.env`.

   ```bash
   export KEY='<your API key>'
   ```

   A key that you wrote as `key=owner` in `API_KEYS` is bound to that owner. Send only the part before the `=`.
2. Upload the file.

   ```bash
   curl -X POST http://127.0.0.1:8000/scan/upload \
     -H "X-API-Key: $KEY" \
     -F "file=@/path/to/app.apk"
   ```

   The response holds a `job_id`.
3. Poll for the result.

   ```bash
   curl -H "X-API-Key: $KEY" http://127.0.0.1:8000/scan/<job_id>
   ```

See [API service](services/api.md) for all endpoints, and [Scan pipeline](scan-pipeline.md) for the result.

## Query Living Intel

Living Intel needs its own key, `LIVING_INTEL_API_KEY`.

```bash
export LI_KEY='<your Living Intel key>'
curl -X POST http://127.0.0.1:8080/api/v1/enrich \
  -H "X-API-Key: $LI_KEY" \
  -H "Content-Type: application/json" \
  -d '{"type": "domain", "value": "example.com"}'
```

## Related pages

* [Environment variables](environment.md)
* [Backup and recovery](backup-recovery.md)
* [Troubleshooting](troubleshooting/index.md)

## Free disk space

Docker keeps build cache and old image layers after every rebuild, and they add up fast. Run this to clear them.

```bash
make docker-clean
```

The script `scripts/docker-clean.sh` removes only these items, and Docker rebuilds or recreates each one when needed.

* Build cache older than one day. Set `CLEAN_CACHE_AGE` to change the age, for example `CLEAN_CACHE_AGE=0h make docker-clean` clears all of it right after a rebuild.
* Dangling images, the old layers a rebuild leaves behind.
* Stopped Silver Scan containers older than a day, such as finished one off tools.

It never removes volumes, running containers, or images that a container uses. Your scans, threat intel data, and MISP data stay safe.

### Clean up every week on a Mac

A launch agent can run the cleanup every Sunday at 03.00 and once at login. macOS does not let background jobs read the Documents folder, so the agent runs a copy of the script from `~/Library/Application Support/silver-scan`.

1. Copy the script.

   ```bash
   mkdir -p ~/Library/Application\ Support/silver-scan
   cp scripts/docker-clean.sh ~/Library/Application\ Support/silver-scan/
   ```

2. Create `~/Library/LaunchAgents/com.silverscan.docker-clean.plist` that runs that copy with `StartCalendarInterval` set to `Weekday 0`, `Hour 3`, `Minute 0`, and `RunAtLoad` set to `true`.
3. Load it.

   ```bash
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.silverscan.docker-clean.plist
   ```

Each run writes one line to `~/Library/Logs/silver-scan-docker-clean.log` with the space it freed. To stop it, run `launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.silverscan.docker-clean.plist`.

On Linux, add `0 3 * * 0 cd /path/to/silver-scan && make docker-clean` with `crontab -e`.
