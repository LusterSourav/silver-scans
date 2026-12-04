# Worker scan failures

Use this page if a scan does not finish, or if one scanner reports an error.

## Read the job result

If a scanner fails, the worker stores the reason in the job result and does not always log it. Request the job and look under `result.scans`.

```bash
curl -H "X-API-Key: $KEY" http://127.0.0.1:8000/scan/<job_id>
```

Replace `$KEY` with one value from `API_KEYS` in your `.env` file. Each scanner entry has one of these shapes.

* `{"error": "..."}` means the scanner failed.
* `{"skipped": "..."}` means the worker did not run the scanner on purpose.

If the whole task failed, the `result` field is `{"error": "Scan failed"}`. Read the `worker` log for the `scan_failed` event, which names the exception class. The task retries only after a transient error, such as a lost connection to MongoDB or Redis. It retries up to 3 times, after about 60, 120, and 240 seconds. Any other error fails the scan at once, because a retry would fail again. A scan that runs past `SCAN_SOFT_TIME_LIMIT` fails with `scan exceeded its time limit`.

## The scan stays queued

### Symptom

The job status stays at `PENDING`.

### Cause

The `worker` service is not running, or it cannot reach `redis`.

### Fix

1. Check the services.

   ```bash
   make status
   ```

2. Read the worker log.

   ```bash
   make logs s=worker
   ```

3. List the tasks that Celery is running and holding.

   ```bash
   docker compose --profile intel exec worker celery -A app.celery_app inspect active
   docker compose --profile intel exec worker celery -A app.celery_app inspect reserved
   ```

## JADX fails

### Symptom

`result.scans.static.jadx` has an `error` entry.

### Cause

JADX produced no Java sources. The worker gives it 300 seconds, and it stops a tool whose output folder grows beyond `SCAN_MAX_TOOL_DIR_MB`. The Java heap is capped by `SCAN_JAVA_OPTS`, `-Xmx1536m` by default. The `worker` service has a memory limit of `6G` in `docker-compose.yml`, and a large APK can exceed it.

### Fix

1. Read the text in the `error` entry.
2. If the text points to a memory problem, see [The worker runs out of memory or tmpfs space](#the-worker-runs-out-of-memory-or-tmpfs-space). The 300 second limit is set in `app/tasks.py` and has no setting.
3. Recreate the service.

   ```bash
   make restart s=worker
   ```

## The archive is rejected as unsafe

### Symptom

`result.scans.static.error` or `result.scans.ghidra.error` starts with `unsafe archive`. The `mvt` step still matches file hashes.

### Cause

The worker checks the zip index before it unpacks anything, and it refuses an archive that looks like a zip bomb or a parser trick. The reason follows the text `unsafe archive`.

* `too many entries` means more than 20000 entries.
* `duplicate entry names` means two entries share one name. Different tools would read different copies.
* `declared uncompressed size too large` means the total passes `SCAN_MAX_UNCOMPRESSED_MB`, 1024 by default.
* `entry too large` means one file passes `SCAN_MAX_ENTRY_MB`, 128 by default.
* `suspicious compression ratio` means an entry over 1 MB unpacks to more than `SCAN_MAX_COMPRESSION_RATIO` times its size, 200 by default.
* `entry expanded beyond its limit` means an entry held more data than its header said.
* `corrupt or invalid zip archive` means the file is not a readable zip.

### Fix

A real APK rarely trips these limits. Treat the file as hostile first. If you trust the file and need a higher limit, raise the matching setting in `.env`, then run `make restart s=worker`. Keep the values below what the 2 GB `/tmp` tmpfs and the 6 GB memory limit can hold.

## The worker runs out of memory or tmpfs space

### Symptom

* A scan fails with `[Errno 28] No space left on device`, or a tool such as jadx stops with an `error` in `result.scans`.
* `make status` shows the `worker` restarting, or `docker inspect` shows the container as `OOMKilled`.
* The log shows `Worker exited prematurely: signal 9`, or Celery reports `WorkerLostError` and the scan starts again.

### Cause

The worker keeps decompiler output and extracted DEX files in `/tmp`, which is a tmpfs of 2 GB. A tmpfs lives in memory, so it counts toward the 6 GB memory limit of the container, together with the Java heap and the two scan processes. A large APK, or two big scans at once, can fill the tmpfs or the memory.

* When the tmpfs is full, writes fail with `No space left on device`.
* When memory runs out, Docker kills the process. Celery then restarts the pool process. The worker also restarts a pool process when it uses `WORKER_MAX_MEMORY_KB`, 1536000 KB by default, after the current task.

### Fix

1. Check the memory and the tmpfs while a scan runs.

   ```bash
   docker stats --no-stream
   docker compose --profile intel exec worker df -h /tmp
   ```

2. Check whether the container was killed for memory.

   ```bash
   docker inspect --format '{{.State.OOMKilled}} {{.RestartCount}}' $(docker compose --profile intel ps -q worker)
   ```

3. Lower the load. Set a smaller `SCAN_MAX_TOOL_DIR_MB`, for example `1024`, so one tool stops before it fills the tmpfs. Lower `SCAN_JAVA_OPTS` if the Java heap is the problem, for example `-Xmx1024m`. Set both in `.env`.
4. Raise the room if your host has it. In `docker-compose.yml`, raise `deploy.resources.limits.memory` of the `worker` service above 6G, and raise the `/tmp` tmpfs `size=2g` of the same service. Raise the memory by at least as much as the tmpfs.
5. Remove leftovers that a crash left in `/tmp`, and recreate the worker.

   ```bash
   make purge
   make restart s=worker
   ```

   A tmpfs also empties when the container restarts.
6. Upload fewer big files at a time. The worker runs two tasks at once.

The API has its own 512 MB tmpfs for uploads. If the API fails to store an upload, see [API health](api-health.md).

## The scan stays started

**Symptom.** A scan shows `started` for more than an hour, then `failed` with the message that the scan was interrupted.

**Cause.** The worker stopped in the middle of the scan. A common reason is Docker Desktop restarting itself when it runs out of memory. The stack sets memory limits of about 15 GB in total, and Ghidra on a large APK uses a lot of it, so a Docker Desktop with 8 GB can restart under load. Every container then starts again at the same moment, with a restart count of 0.

**Fix.**

1. Give Docker Desktop more memory. Open **Settings**, then **Resources**, and set memory to at least 12 GB, then select **Apply and restart**.
2. Upload the file again. The job `app.tasks.recover_stale_scans` marks interrupted scans as failed within 10 minutes of the hard time limit, so none stays started forever. It also deletes the sample of each interrupted scan when `DELETE_AFTER_SCAN` is on, because that scan never reached its own cleanup.
3. To check whether Docker restarted, compare start times. Run `docker inspect silver-scan-worker-1 --format '{{.State.StartedAt}} {{.RestartCount}}'`. A recent start time with a restart count of 0 points to a Docker restart.

## Ghidra fails

If `result.scans.ghidra` has an `error` entry, or the log shows `Ghidra: Return code=` with a nonzero value, see [Ghidra on ARM64](ghidra-arm64.md).

## VirusTotal is skipped or fails

### Symptom

`result.scans.virustotal` has a `skipped` or `error` entry.

### Cause

* `no api key` means `VT_API_KEY` is empty.
* `external sharing disabled, see docs/privacy.md` means both `SHARE_SAMPLES_EXTERNALLY` and `HASH_LOOKUPS_ENABLED` are `false`. This is the default.
* `virustotal rate limit reached` means VirusTotal answered 429 three times. The public API allows 4 requests a minute. The worker already waited for the `Retry-After` time between tries.
* `virustotal rejected the API key or the request` means VirusTotal answered 401 or 403. Check `VT_API_KEY`.
* `virustotal returned no upload url` means a file over 32 MB needed a one time upload address and VirusTotal sent none.
* An `error` entry carries the exception message from the VirusTotal client.

### Fix

1. Set `VT_API_KEY` in `.env`.
2. Set `HASH_LOOKUPS_ENABLED=true` to send only the SHA 256 hash. Set `SHARE_SAMPLES_EXTERNALLY=true` to upload the file. Read [Privacy](../privacy.md) first.
3. Apply the settings.

   ```bash
   make restart s=worker
   ```

## MobSF is skipped or fails

### Symptom

`result.scans.mobsf` has a `skipped` or `error` entry.

### Cause

* `no mobsf api key` means `MOBSF_API_KEY` is empty.
* `remote MobSF needs SHARE_SAMPLES_EXTERNALLY` means `MOBSF_URL` points outside the compose network and sharing is off.
* `upload failed`, `scan failed`, or `report failed` comes with the HTTP status code that MobSF returned.
* `report timeout` means MobSF did not finish the report within 10 minutes.
* `upload returned no valid hash` means MobSF answered without a scan hash.
* A `401` or `403` status in `upload failed` means MobSF rejected the key. The worker sends `MOBSF_API_KEY` in the `X-Mobsf-Api-Key` header.
* Any other `error` text is an exception message, for example a failed connection from the worker to `mobsf`.

### Fix

1. Check the health of the `mobsf` service. The compose health check allows 60 seconds at startup. An unhealthy `mobsf` does not stop the `api` and `worker` from starting, so a scan can reach the step before MobSF is ready.

   ```bash
   make status
   make logs s=mobsf
   ```

2. Check that `MOBSF_API_KEY` is set in `.env`. The `api`, `worker`, and `mobsf` services all read it.
3. Recreate the service.

   ```bash
   make restart s=mobsf
   ```

## MVT is skipped

MVT checks `.apk` files only. For any other file, `result.scans.mvt.skipped` reads `MVT checks APK files only`. No fix is needed.

If `result.scans.mvt.skipped` reads `no MVT indicators downloaded, run mvt-android download-iocs in the worker`, the worker has no indicator files. The download at image build can fail without failing the build, for example when the build has no network access. To fix it, run the download in the worker.

```bash
docker compose --profile intel exec worker mvt-android download-iocs
```

The scheduler also queues the task `app.tasks.refresh_mvt_iocs` every 24 hours, so a later refresh can fix the problem on its own.

## YARA is skipped

### Symptom

`result.scans.yara.skipped` reads `no yara rules`, and the worker log shows `yara_rules_missing`. A result of `yara scan timed out` means a match passed its 60 second timeout.

### Fix

1. Check that `rules/mobile.yar` exists in the repository. The compose file mounts `./rules` at `/app/rules`. If the log shows `yara_compile_failed` instead, the file has a syntax error. The result then shows the error text.
2. Recreate the worker.

   ```bash
   make restart s=worker
   ```

## Threat intelligence enrichment fails

### Symptom

The worker log shows `Living Intel API error`, `Living Intel request failed`, or `threat_intel_enrichment_failed`.

### Cause

The worker calls `http://living-intel:8080` with the `X-API-Key` header set to `LIVING_INTEL_API_KEY`. The call fails if the `living-intel` service is down, still starting, or has a different key.

### Fix

1. Check the `living-intel` service.

   ```bash
   make status
   make logs s=living-intel
   ```

2. Check that `LIVING_INTEL_API_KEY` is set in `.env`. Compose passes it to the `api`, `worker`, `scheduler`, and `living-intel` services.
3. Recreate each service whose key you changed. Replace `worker` with the service name.

   ```bash
   make restart s=worker
   ```

## Related pages

* [Worker logs](../logs/worker.md)
* [Scan pipeline](../scan-pipeline.md)
* [Worker service](../services/worker.md)
