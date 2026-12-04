# Worker service

The `worker` service runs Celery workers that execute scans. The `scheduler` service runs Celery beat from the same image. Both build from `Dockerfile.worker`.

## Run

The worker starts with this command.

```bash
celery -A app.celery_app worker --loglevel=info --concurrency=2
```

The scheduler overrides the command in `docker-compose.yml`. The root file system is read only, so beat writes its schedule file to the `/tmp` tmpfs.

```bash
celery -A app.celery_app beat --loglevel=info --schedule /tmp/celerybeat-schedule
```

The worker uses the default `celery` queue. Redis database 0 is the broker and the result backend.

## Tools in the image

The worker image installs these tools. Versions come from `Dockerfile.worker`.

* apktool from the Debian package, with no pinned version
* jadx 1.5.1, checked against a SHA 256 value at build time
* Ghidra 11.3.1, checked against a SHA 256 value at build time, with `/opt/ghidra/support/analyzeHeadless-fixed` as a link to `analyzeHeadless`
* OpenJDK 21
* YARA, and the Python packages `yara-python` and `mvt` 2026.11.30 from `requirements.txt`
* The public MVT indicators, which the image build downloads with `mvt-android download-iocs`

The image builds in three stages. The first stage downloads and verifies jadx and Ghidra. The second stage builds the Python packages. The final stage copies the results and holds no compiler, `curl`, `wget`, `unzip`, or Docker client. The base image is pinned by digest. The worker runs as the user `appuser` with id 10001, the same id as the API, so it can read and delete the uploads that the API writes.

If the build cannot download the MVT indicators, the build still succeeds and the daily refresh retries.

## Scan task

The task is `scan_file_task` in `app/tasks.py`. See [Scan pipeline](../scan-pipeline.md) for its signature, steps, limits, and retry behavior.

## Scheduled task

`app/celery_app.py` defines three beat schedule entries. The scheduler queues them and a worker runs them.

* `app.tasks.purge_expired` runs every 6 hours. It deletes expired uploads, decompiler output, scan records, and audit entries. To run it now, use `make purge`. See [Privacy](../privacy.md).
* `app.tasks.recover_stale_scans` runs every 10 minutes. A scan that is still `started` 10 minutes past `SCAN_HARD_TIME_LIMIT` belongs to a worker that stopped, so it becomes `failed` with a message to upload the file again. If the broker later delivers the task again, the scan runs and writes its real result.
* `app.tasks.refresh_mvt_iocs` runs every 24 hours. It runs `mvt-android download-iocs` to refresh the public MVT indicators that the `mvt` scan step uses.

## Java settings

`Dockerfile.worker` sets `JAVA_HOME` and `GHIDRA_JAVA_HOME` to `/usr/lib/jvm/default-java`, a link to the installed OpenJDK 21. You do not set them in `.env`.

## Configuration

Compose passes the database, MobSF, Living Intel, VirusTotal, and privacy settings to the worker. It also passes the scan limits `SCAN_MAX_UNCOMPRESSED_MB`, `SCAN_MAX_ENTRY_MB`, `SCAN_MAX_COMPRESSION_RATIO`, `SCAN_MAX_TOOL_DIR_MB`, `SCAN_JAVA_OPTS`, and `WORKER_MAX_MEMORY_KB`, and the shared Celery settings `SCAN_SOFT_TIME_LIMIT`, `SCAN_HARD_TIME_LIMIT`, and `RESULT_EXPIRES_SECONDS`. See [Environment variables](../environment.md).

## Safety

* The worker validates the APK archive before it unpacks anything, and it stops zip bombs. See [Scan pipeline](../scan-pipeline.md).
* Each job gets its own private temporary folder. The worker removes it when the job ends.
* Each tool runs in its own process group with a timeout, and the worker kills the whole group when time runs out. A tool whose output folder grows beyond `SCAN_MAX_TOOL_DIR_MB` is killed too. `SCAN_JAVA_OPTS` caps the Java heap, 1536 MB by default.
* Celery accepts JSON only.
* A scan has a soft limit of `SCAN_SOFT_TIME_LIMIT` seconds and a hard limit of `SCAN_HARD_TIME_LIMIT` seconds. A worker process restarts after 10 tasks or when it uses `WORKER_MAX_MEMORY_KB`.
* A finished job returns its stored result if Celery delivers it again. A task retries only after a transient error, up to three times.
* The root file system is read only. The worker writes to the `/tmp` tmpfs, which holds 2 GB, and to the `worker_home` volume. That volume is the home folder of the worker user. It keeps the apktool framework files and the MVT indicator files, and the daily refresh updates them.
* The container has limits of 6 GB of memory, 2 CPUs, and 1024 processes. The `/tmp` tmpfs counts toward the memory limit.

On a Linux host, `./data` must belong to the user with id 10001. Run `sudo chown -R 10001:10001 ./data`.

## Resource limits

Compose limits the worker to 6 GB of memory, 2 CPUs, and 1024 processes. The scheduler has a limit of 512 MB, half a CPU, and 128 processes.

## Scale workers

To run more worker containers, scale the service. Each container runs two tasks at a time.

```bash
docker compose --profile intel up -d --scale worker=2
```

## Logs and troubleshooting

```bash
make logs s=worker
make logs s=scheduler
```

* [Worker logs](../logs/worker.md)
* [Worker scan failures](../troubleshooting/worker-scan-failures.md)
* [Ghidra on ARM64](../troubleshooting/ghidra-arm64.md)

## Source files

* `app/tasks.py`
* `app/celery_app.py`
* `app/opensource_tools/safe_io.py`
* `Dockerfile.worker`
