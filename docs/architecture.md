# Architecture

Silver Scan runs as a set of Docker Compose services. The API queues scans in Redis, a Celery worker runs them, and results go to MongoDB. All published ports bind to `127.0.0.1`.

## Networks

Compose defines two networks.

* `data` is internal and has no route to the internet. It holds `redis`, `mongo`, and `postgres`. Only `api`, `worker`, `scheduler`, and `living-intel` join it.
* `edge` is a normal bridge with outbound access. It holds every service that publishes a port or must reach the internet, which means `api`, `worker`, `living-intel`, `mobsf`, `misp`, `geoip-updater`, and most tool containers.

The `scheduler` joins only `data`, because beat talks to Redis and needs no internet access. The `ghidra`, `radare2`, `trufflehog`, and `gitleaks` containers use no network at all.

## Service map

```
Browser or curl
      |
      v
api  (FastAPI, 127.0.0.1:8000, serves ui/ at /)
      |  scan_file_task.delay(...)
      v
redis (Celery broker and result backend, database 0)
      |
      v
worker (Celery, concurrency 2) ------> mongo (database forensics)
      |        |        |
      |        |        +----> living-intel (8080) ---> postgres
      |        |                      |                redis (database 1)
      |        |                      +--> external feeds, misp
      |        +-------------> mobsf (8000 in the network, 8001 on the host)
      +----> local tools in the worker image
             apktool, jadx, Ghidra, YARA, MVT

scheduler (Celery beat) ---> redis, queues the retention purge every 6 hours
                                   and the MVT indicator refresh every 24 hours

Networks  data (internal)  redis, mongo, postgres, plus api, worker, scheduler, living-intel
          edge (outbound)  api, worker, living-intel, mobsf, misp, geoip-updater
misp (443 in the container, 8443 on the host)
```

## Compose profiles

`docker-compose.yml` assigns every service to a profile. Start profiles with `make` targets.

* `intel` holds the core stack. `make up` starts `api`, `worker`, `scheduler`, `mobsf`, `living-intel`, `misp`, `postgres`, `redis`, `mongo`, and `geoip-updater`.
* `tools` holds on demand scanner containers such as `grype`, `trivy`, `yara`, and `jadx`. `make up-tools` starts them one at a time so one failure does not stop the rest.
* `re` holds the `ghidra` image for manual reverse engineering. `make up-re` builds and starts it.

## Published ports

Compose publishes only these ports, each on `127.0.0.1`.

* `8000` for the API and web UI.
* `8001` for MobSF, mapped to port 8000 in the container.
* `8080` for Living Intel.
* `8443` for MISP, mapped to port 443 in the container.

MongoDB, PostgreSQL, and Redis publish no ports. Only containers on the Compose network reach them.

## Data flow

1. The client sends an APK to `POST /scan/upload` with the `X-API-Key` header.
2. The API checks the key, the `Host` header, the file type, the size, the ZIP signature, and the ZIP end record. It writes the file to `/data/uploads/<file id>.apk` and records the owner next to it. It answers 507 when the disk is full.
3. The API queues `scan_file_task` and returns a `job_id`. When the queue is down, it removes the file and answers 503.
4. The worker runs the scan steps in [Scan pipeline](scan-pipeline.md), and saves progress and the result to the `scans` collection in MongoDB.
5. The worker deletes the sample when `DELETE_AFTER_SCAN` is `true`.
6. The client polls `GET /scan/{job_id}`, which reads the Celery result from Redis. The web UI reads stored scans through `/api/dashboard/*`.

## Service connections

* The API connects to Redis, MongoDB, MobSF, Living Intel, and MISP. It reads MongoDB and probes the others for the dashboard.
* The worker connects to Redis, MongoDB, MobSF, and Living Intel. It calls VirusTotal only when you allow it.
* Living Intel connects to PostgreSQL, Redis database 1, MISP, and the external feed providers you configure.
* The scheduler connects to Redis and queues the retention purge for the worker.

## Volumes and mounts

Named volumes hold persistent data.

* `mongo_data` holds scan results.
* `postgres_data` holds Living Intel data.
* `redis_data` holds Redis append only files.
* `mobsf_data` holds MobSF uploads and reports.
* `misp_data` holds the MariaDB data of the MISP container.
* `misp_certs` holds the MISP TLS certificate and key, so the certificate stays the same when you recreate the container.
* `worker_home` holds the home folder of the worker user. It keeps the apktool framework files and the MVT indicator files, which the daily refresh updates.

Bind mounts connect host folders.

* `./data` is mounted at `/data` in the API, worker, and scheduler. Uploads live in `./data/uploads`. The API and worker both run as the user with id 10001, so the worker can delete what the API writes.
* `./app` is mounted read only at `/app/app` in the API, worker, and scheduler.
* `./rules` is mounted read only at `/app/rules` in the API, worker, and scheduler.
* `./ui` is mounted read only at `/app/ui` in the API.
* `./certs` is mounted read only at `/certs` in the API and Living Intel. It holds the optional MISP certificate. Git ignores it.
* `./living_intel/data` is mounted at `/app/data` in Living Intel.

The API, worker, scheduler, Living Intel, and the databases use a read only root file system. Writable space comes from tmpfs mounts. The API has 512 MB at `/tmp` for one upload in flight, and the worker has 2 GB at `/tmp` for decompiler output.

## Trust boundaries

* Every API route except `/health` and the UI files needs a key from `API_KEYS`. With no keys set, the API returns 503 unless `ALLOW_OPEN_DEV` is `true`. A key can be bound to one owner, and then it reaches only that owner's data.
* The API refuses a malformed or unlisted `Host` header with 400.
* Living Intel needs `LIVING_INTEL_API_KEY` on every route except `/api/v1/health`.
* The API, worker, and Living Intel containers run as the user with id 10001 with a read only root file system, no Linux capabilities, and `no-new-privileges`. The `misp` container is the exception, see [MISP service](services/misp.md).
* The databases sit on the internal `data` network. Redis has no dangerous commands, and MongoDB can use a user that reaches only the `forensics` database.
* The worker validates each APK archive and runs each tool in its own process group with a timeout. See [Scan pipeline](scan-pipeline.md).
* `app/protection.py` guards the API routes. It limits requests and uploads for each client, locks out a client after repeated wrong API keys, refuses oversized bodies and API calls without a `User-Agent`, and adds security headers to every response. Counters live in Redis, with an in memory fallback. See [Deployment](deployment.md) for the settings and for edge protection.

See [Security checklist](security-checklist.md) and [Privacy](privacy.md).
