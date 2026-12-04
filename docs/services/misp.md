# MISP service

The `misp` service is a local MISP instance. Living Intel uses it as an optional threat intelligence source. The image builds from `Dockerfile.misp-arm64` on Ubuntu 22.04. The build clones MISP from GitHub, and the container runs Apache and MariaDB.

## Access

* Host URL. `https://127.0.0.1:8443`, bound to `127.0.0.1`.
* Container port. 443.
* Certificate. The entrypoint generates a self signed certificate that names `misp`, `localhost`, and `127.0.0.1`. It is valid for 825 days. The container keeps it in the `misp_certs` volume, mounted at `/etc/apache2/ssl`, so the certificate stays the same when you recreate the container. Browsers and `curl` warn about it until you trust it.
* Login. The email in `MISP_ADMIN_EMAIL` and the password in `MISP_ADMIN_PASSWORD`.

## Start and configure

1. Run `make setup` to generate `MISP_ADMIN_PASSWORD` and `MISP_DB_PASSWORD`. Set `MISP_ADMIN_EMAIL` in `.env`.
2. Run `make up`. The first start creates the database, imports the schema, creates the admin user, and generates a certificate. The health check allows 180 seconds before it counts failures.
3. Run `make misp-key`. The command asks MISP for an admin API key and stores it as `MISP_KEY` in `.env`.
4. Set `MISP_URL` in `.env`. For this container, use `https://misp:443`, which is the address Living Intel reaches on the Compose network.
5. Apply the change.

   ```bash
   make restart s=living-intel
   ```

`make misp-key` needs a running MISP container. If it cannot read a key, run `make logs s=misp`.

To use an external MISP server instead, set `MISP_URL` and `MISP_KEY` to that server. Living Intel verifies its certificate with the system trust store. If the server uses a private certificate authority, set `MISP_CA_CERT` to a CA file.

## Trust the MISP certificate

Living Intel always verifies TLS, so it cannot read from the bundled MISP until you trust its certificate. Follow these steps once.

1. Copy the certificate out of the container into the `certs` folder. The folder is mounted read only at `/certs` in the `api` and `living-intel` containers, and Git ignores it.

   ```bash
   mkdir -p certs
   docker compose --profile intel exec -T misp cat /etc/apache2/ssl/misp.crt > certs/misp-ca.pem
   ```

2. Set the path inside the container in `.env`.

   ```bash
   MISP_CA_CERT=/certs/misp-ca.pem
   ```

3. Recreate the two services that read it.

   ```bash
   make restart s="api living-intel"
   ```

Export the certificate again after you reset the `misp_certs` volume, or after the entrypoint replaces a certificate that does not name `misp`. The certificate also expires after 825 days. The entrypoint creates a new one only when `misp.crt` or `misp.key` is missing, so to renew it, delete both files from the `misp_certs` volume and restart the container, then repeat the steps above.

The API status probe skips verification only when the host in `MISP_URL` is `misp`, `localhost`, or `127.0.0.1` and `MISP_CA_CERT` is empty. Living Intel has no such exception. `LIVING_INTEL_ALLOW_INSECURE_TLS=true` turns verification off for MISP only. Use it for a short test, never in production.

## Security

The `misp` container is the one service that Compose does not harden with `cap_drop` or `no-new-privileges`. The image is large and its entrypoint starts Apache, MariaDB, and Redis as root and uses `sudo`, which `no-new-privileges` blocks. It joins only the `edge` network, because MISP bundles its own MariaDB and Redis. Its port stays bound to `127.0.0.1`.

## Storage

The volume `misp_data` is mounted at `/var/lib/mysql`, so the MariaDB data survives restarts. The volume `misp_certs` holds the certificate and key. If MISP fails after a bad first start, the entrypoint suggests resetting that volume. Back up the data first. See [Backup and recovery](../backup-recovery.md).

## Dashboard probe

When `MISP_URL` is set, the web UI checks MISP by requesting `/users/login`. See [Web UI](../dashboard.md).

## Health check

```bash
curl -k https://127.0.0.1:8443/
make status
```

## Logs and troubleshooting

```bash
make logs s=misp
```

See [MISP connection](../troubleshooting/misp-connection.md).

## Source files

* `Dockerfile.misp-arm64`
* `misp-entrypoint.sh`
* `living_intel/enrichment.py`
* `living_intel/live_feeds.py`
