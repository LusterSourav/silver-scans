# MISP connection

Use this page if Living Intel cannot read from MISP, or if the `misp` service does not become healthy.

## The `misp_live` feed is disabled

### Symptom

The `living-intel` log contains this line.

```
Live feed misp_live disabled, not configured: MISP_KEY
```

The line lists the variables that are empty or still hold a template value. The `misp_live` feed needs `MISP_URL` and `MISP_KEY`.

### Fix

1. Set `MISP_URL` in `.env`. For the bundled `misp` service, use `https://misp:443`. The `misp` host name works only between containers.
2. Create an admin key and store it as `MISP_KEY`. The command asks the running `misp` container for a key and writes it to `.env`.

   ```bash
   make misp-key
   ```

3. Apply the settings.

   ```bash
   make restart s=living-intel
   ```

MISP stores only hashes of its keys. The command in step 2 creates a new key each time you run it.

## The `misp_live` feed reports a connection error

### Symptom

The `living-intel` log shows a line that starts with `Feed misp_live error:`. The `living-intel` service logs a repeated message only when it changes, and then after every 20th consecutive failure.

### Cause

The common causes are these.

* The `misp` service is still starting. Its health check waits 180 seconds before it counts failures.
* `MISP_URL` points to the wrong host or port.
* TLS verification fails. See [MISP certificate errors](#misp-certificate-errors).

### Fix

1. Check the health of the `misp` service.

   ```bash
   make status
   make logs s=misp
   ```

2. Check that `living-intel` reaches the `misp` service on port `443`.

   ```bash
   docker compose --profile intel exec living-intel python -c "import socket; print(socket.create_connection(('misp', 443), 5))"
   ```

3. Check the TLS settings, described in [MISP certificate errors](#misp-certificate-errors).

## MISP certificate errors

### Symptom

The `living-intel` log shows a `Feed misp_live error:` line that contains `SSLCertVerificationError` and `CERTIFICATE_VERIFY_FAILED`. The exact text varies with the Python and OpenSSL versions. It ends with a reason such as `self signed certificate` or `Hostname mismatch`.

The MISP enrichment plugin reports the same error. The `misp` service itself is healthy.

### Cause

Living Intel always verifies TLS. The bundled `misp` service uses a certificate that it signed itself, so Living Intel rejects it until you tell it to trust that certificate. A `verify_ssl` setting of `false` on a feed does not change this. It has no effect unless `LIVING_INTEL_ALLOW_INSECURE_TLS` is `true`.

A certificate that does not name the host in `MISP_URL` fails too. The certificate of the bundled MISP names `misp`, `localhost`, and `127.0.0.1`. If `MISP_URL` uses another name, such as a LAN address, the check fails even after you trust the certificate.

### Fix

1. Copy the certificate out of the container.

   ```bash
   mkdir -p certs
   docker compose --profile intel exec -T misp cat /etc/apache2/ssl/misp.crt > certs/misp-ca.pem
   ```

2. Set the path inside the container in `.env`. The `certs` folder is mounted read only at `/certs` in the `api` and `living-intel` containers, and Git ignores it.

   ```bash
   MISP_CA_CERT=/certs/misp-ca.pem
   ```

3. Check that `MISP_URL` is `https://misp:443`.
4. Recreate the services that read the setting.

   ```bash
   make restart s="api living-intel"
   ```

5. Check that the file holds a certificate that names `misp`.

   ```bash
   openssl x509 -in certs/misp-ca.pem -noout -subject -ext subjectAltName
   ```

   The output must list `DNS:misp`. If it does not, the container still holds an older certificate. Restart `misp` so the entrypoint replaces it, then repeat step 1.

If you use an external MISP server with a certificate from a public authority, you need no `MISP_CA_CERT`. If it uses a private authority, set `MISP_CA_CERT` to the file of that authority.

Do not set `LIVING_INTEL_ALLOW_INSECURE_TLS=true` as a permanent fix. It turns verification off for MISP and logs a warning on every request. Use it only for a short test.

## TLS verification

The code handles MISP certificates as follows.

* Living Intel always verifies the certificate, for both the `misp_live` feed in `living_intel/live_feeds.py` and the MISP enrichment plugin. The system trust store applies, and `MISP_CA_CERT` adds a CA file.
* `LIVING_INTEL_ALLOW_INSECURE_TLS=true` is the only way to turn verification off, and it applies to MISP only.
* The `api` service uses its own rule for the dashboard status probe. When `MISP_CA_CERT` is empty, it skips verification only if the host in `MISP_URL` is `misp`, `localhost`, or `127.0.0.1`. Any other host is verified with the system trust store.

Do not edit `living_intel/live_feeds.py` to change this behavior. Set `MISP_CA_CERT` instead.

The `misp` container keeps its certificate in the `misp_certs` volume, so the certificate does not change when you recreate the container. The certificate is valid for 825 days.

## The misp service stays unhealthy

### Symptom

`make status` shows the `misp` service as `unhealthy`, or the web interface at `https://127.0.0.1:8443` fails.

### Cause

The container starts MariaDB, imports the schema, creates the admin user, and then starts Apache. The `misp` log shows where it stopped. `misp-entrypoint.sh` writes these messages.

* `ERROR: MISP_PASSWORD and MISP_DB_PASSWORD must be set. Run scripts/setup.sh init.` means `MISP_ADMIN_PASSWORD` or `MISP_DB_PASSWORD` is missing in `.env`.
* `WARNING: misp DB not accessible as 'misp'` means the database user cannot log in.
* `WARNING: could not authenticate as MariaDB root; continuing. If MISP fails, reset the misp_data volume.` means the stored database does not match the current passwords.
* `SSL certificate already present` or `SSL certificate created` is normal. `SSL certificate does not name misp, replacing it` means the entrypoint found an older certificate in `misp_certs` and made a new one. Export the certificate again.
* `WARNING: admin creation failed.` means MISP did not create the admin user.

### Fix

1. Read the log.

   ```bash
   make logs s=misp
   ```

2. Run `make setup` to fill missing values, then recreate the service.

   ```bash
   make restart s=misp
   ```

3. If the log reports a password mismatch, you must reset the `misp_data` volume. This deletes all MISP data. Read [Backup and recovery](../backup-recovery.md) first.

## Related pages

* [MISP service](../services/misp.md)
* [Living Intel feed failures](living-intel-feed-failures.md)
* [Live feeds](../threat-intelligence/live-feeds.md)
