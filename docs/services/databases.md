# Databases

Silver Scan uses MongoDB, PostgreSQL, and Redis. None of them publishes a port. They sit on the `data` network, which is internal and has no route to the internet. Only `api`, `worker`, `scheduler`, and `living-intel` join it. For backup and restore commands, see [Backup and recovery](../backup-recovery.md).

## MongoDB

MongoDB stores scan results and audit data.

* Image. `mongo:7.0.48`, pinned by digest. It starts as the `mongodb` user with `--noscripting` and a 1 GB cache.
* Database. `forensics`.
* Users. `admin`, with the password from `MONGO_PASSWORD`, and an optional application user with the password from `MONGO_APP_PASSWORD`.
* Volume. `mongo_data`.
* Collections. `scans` holds scan records. `audit_logs` and `deletion_logs` hold audit entries.
* Health check. The container connects through the service name `mongo` and sends a `ping`. During the first start, a temporary server runs the init scripts on `localhost` only, so the check stays unhealthy until the real server is up.

### Least privilege user

The application can connect as a user that has the `readWrite` role on `forensics` and nothing else. `scripts/mongo-app-user.js` creates it.

* A new install gets the user on the first start of MongoDB, because Compose mounts the script into `/docker-entrypoint-initdb.d`. `make setup` writes `MONGO_APP_USER`, `MONGO_APP_PASSWORD`, and `MONGO_AUTH_DB` to `.env` first.
* An install that already has a `mongo_data` volume skips that script. Run `make mongo-app-user` once. It creates the user in the running container, saves the three settings to `.env`, and does not print the password. Then run `make restart s="api worker scheduler"`.
* The `admin` login stays valid, and `make backup` still uses it.
* To go back, empty `MONGO_APP_USER`, `MONGO_APP_PASSWORD`, and `MONGO_AUTH_DB` in `.env` and run the same restart. Compose then builds the `admin` login again. Emptying only the user name leaves the other two values in place, and the login fails.
* To change the password, delete `MONGO_APP_PASSWORD` from `.env`, run `make mongo-app-user`, and restart the three services.

Open a shell in the container.

```bash
docker compose --profile intel exec mongo sh -c \
  'mongosh -u admin -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin forensics'
```

The retention job deletes `scans` records older than `SCAN_RETENTION_DAYS` and audit entries older than `AUDIT_RETENTION_DAYS`. See [Privacy](../privacy.md).

## PostgreSQL

PostgreSQL stores Living Intel indicators and feed data.

* Image. `postgres:16.16-alpine3.24`, pinned by digest. It starts as the `postgres` user.
* Database and user. `living_intel`, with the password from `POSTGRES_PASSWORD`.
* Passwords. The server hashes new passwords with SCRAM (`password_encryption=scram-sha-256`), and network clients must prove the password with SCRAM.
* Volume. `postgres_data`.
* Init script. `living_intel/init.sql` runs on the first start.

The health check runs `pg_isready`. Living Intel waits for it.

## Redis

Redis is the Celery broker and result backend. Living Intel also uses it.

* Image. `redis:7.4.12-alpine3.22`, pinned by digest. It starts as the `redis` user.
* Password. `REDIS_PASSWORD`, required at start. Redis keeps only the SHA 256 hash of it in an access control list file in tmpfs.
* Commands. The default user loses the `@dangerous` commands, such as `FLUSHALL`, `FLUSHDB`, `KEYS`, `CONFIG`, `DEBUG`, `SHUTDOWN`, `REPLICAOF`, and `MODULE`. `INFO` and a few `CLIENT` subcommands stay. If a command fails with `NOPERM`, it is one of the removed ones.
* Database 0. Celery for the API, worker, and scheduler.
* Database 1. Living Intel.
* Volume. `redis_data`, with append only persistence.
* Memory. A 512 MB container limit and a 384 MB Redis limit with the `volatile-lru` policy. That policy evicts only keys that expire, so queued Celery tasks are never dropped.

## Check health

```bash
make status
```

All three services have health checks. If the worker cannot connect, check the logs with `make logs s=mongo`.
