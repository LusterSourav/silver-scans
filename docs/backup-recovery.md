# Backup and recovery

Back up the databases and the files that `.env` and the bind mounts hold. For MongoDB and PostgreSQL, `make backup` does it in one step. The commands use `docker compose` with the `intel` profile, so they work with any container name. Run them from the repository root. If your machine has only `docker-compose`, use that command instead.

## What to back up

* MongoDB holds scan results. Back it up.
* PostgreSQL holds Living Intel data. Back it up if you added custom feeds or want to keep indicator history.
* The MISP database holds MISP events and users.
* Redis holds the task queue and results. Back it up only if you must keep queued jobs.
* `.env` holds your secrets. Copy it to a secure place. Keep it out of shared backups.
* The `misp_certs` volume holds the MISP certificate and key. You can export the certificate again, so a backup is optional. See [MISP service](services/misp.md).
* The `worker_home` volume holds the MVT indicator files and apktool framework files. The worker downloads them again, so you do not need to back it up.
* `./data` holds uploads that have not been deleted yet. With the default `DELETE_AFTER_SCAN=true`, it holds little.
* `rules/` holds your YARA rules.

Stored backups can contain scan data and personal data. Encrypt them and apply the same retention limits as in [Privacy](privacy.md).

## Back up MongoDB and PostgreSQL with one command

`scripts/backup.sh` backs up the two databases that matter most. Run it from the repository root with `make backup`.

```bash
make backup
```

The script writes a new folder such as `backups/20261204T030000Z`. The folder holds two files.

* `mongo-forensics.archive.gz` is a compressed archive of the MongoDB `forensics` database.
* `postgres-living_intel.dump` is a PostgreSQL custom format dump.

The script keeps the newest 7 folders and deletes older ones. To keep a different number, run `KEEP=14 make backup`. The folder `backups/` is git ignored. The script gives the folder mode 700 and the files mode 600. It reads the database passwords inside the containers, so they never appear in your shell history or in a file. If a database container is not running, the script skips that database and says so.

To restore a backup, pass its folder to `make restore`. The command asks you to type `yes`, then replaces the current MongoDB and PostgreSQL data with the backup.

```bash
make restore d=backups/20261204T030000Z
```

The script connects to MongoDB as `admin`, so it works with and without the least privilege user from `make mongo-app-user`. The steps in the next two sections still work when you need one database in a different format, for example a plain SQL file.

## MongoDB

1. Create the backup.

   ```bash
   docker compose --profile intel exec -T mongo sh -c \
     'mongodump --archive --db=forensics -u admin -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin' \
     > forensics.archive
   ```

2. To restore, stream the archive back.

   ```bash
   docker compose --profile intel exec -T mongo sh -c \
     'mongorestore --archive -u admin -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin' \
     < forensics.archive
   ```

## PostgreSQL

1. Create the backup.

   ```bash
   docker compose --profile intel exec -T postgres pg_dump -U living_intel -d living_intel > living_intel.sql
   ```

2. To restore, load the file into an empty database.

   ```bash
   docker compose --profile intel exec -T postgres psql -U living_intel -d living_intel < living_intel.sql
   ```

## MISP

The MISP container runs its own MariaDB, with the database `misp` and the user `misp`.

1. Create the backup.

   ```bash
   docker compose --profile intel exec -T misp sh -c \
     'mysqldump -u misp -p"$MISP_DB_PASSWORD" misp' > misp.sql
   ```

2. To restore, load the file.

   ```bash
   docker compose --profile intel exec -T misp sh -c \
     'mysql -u misp -p"$MISP_DB_PASSWORD" misp' < misp.sql
   ```

## Redis

1. Ask Redis to write a snapshot. The password comes from your `.env`.

   ```bash
   set -a; . ./.env; set +a
   docker compose --profile intel exec -T -e REDISCLI_AUTH="$REDIS_PASSWORD" redis redis-cli BGSAVE
   ```

2. Copy the snapshot out of the container.

   ```bash
   docker compose --profile intel cp redis:/data/dump.rdb ./redis_dump.rdb
   ```

Redis also writes an append only file to `redis_data`. To restore, stop Redis, copy the file back into the volume, and start Redis again.

## Volume backups

A volume backup is a copy of the raw files, so stop the stack first.

1. Stop the stack. Data volumes stay.

   ```bash
   make down
   ```

2. List the volume names. Compose prefixes them with the project name.

   ```bash
   docker volume ls
   ```

3. Archive a volume. Replace `<volume>` with a name such as the one that ends in `mongo_data`.

   ```bash
   docker run --rm -v <volume>:/data -v "$PWD":/backup alpine \
     tar czf /backup/volume.tar.gz -C /data .
   ```

4. Start the stack again.

   ```bash
   make up
   ```

The volumes are `mongo_data`, `postgres_data`, `redis_data`, `mobsf_data`, `misp_data`, `misp_certs`, and `worker_home`.

To restore a volume, extract the archive into an empty volume with `tar xzf` in the same kind of `docker run` command, then run `make up`.

## Recover a single service

If one container fails and its data is intact, recreate it. You do not need a restore.

```bash
make restart s=worker
```

After any restore, run `make status` and the checks in [Quick reference](quick-reference.md).
