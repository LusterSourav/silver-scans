# Living Intel feed failures

Use this page if a threat intelligence feed in the `living-intel` service logs an error. The service runs two kinds of feeds. Batch feeds are in `living_intel/platform.py` and `living_intel/feeds.py`. Live feeds are in `living_intel/live_feeds.py`. For the full lists, see [Batch feeds](../threat-intelligence/batch-feeds.md) and [Live feeds](../threat-intelligence/live-feeds.md).

## Find the failing feed

1. Show recent warnings and errors from the service.

   ```bash
   make errors s=living-intel
   ```

2. List the batch feeds and the live feeds. The `living-intel` service needs the `X-API-Key` header. Replace `$KEY` with the value of `LIVING_INTEL_API_KEY` from your `.env` file.

   ```bash
   curl -H "X-API-Key: $KEY" http://127.0.0.1:8080/api/v1/feeds
   curl -H "X-API-Key: $KEY" http://127.0.0.1:8080/api/v1/live-feeds
   ```

3. Match the log line to a section below.

## How feeds log errors

* A batch feed logs `Feed <name> failed: <message>` at `ERROR` level. The message has the form `HTTP <status>: <response body>`.
* A live feed logs `Feed <name> error: <message>` at `WARNING` level. The message has the form `HTTP <status> <response snippet>`. It adds `(N consecutive failures)` after the first failure. A repeated message is logged again only after every 20th failure.
* A live feed whose credentials are missing or still hold template values from `env.example` does not start. The service logs `Live feed <name> disabled, not configured: <variables>`. Only `misp_live`, `opencti_live`, and `taxii_live` work this way.

Live feeds log only the method and host of each request, at `DEBUG` level. The `living-intel` log filter in `living_intel/log_redact.py` also masks keys and tokens as `[REDACTED]`, so a failure line does not show your credentials.

After you change a value in `.env`, apply it.

```bash
make restart s=living-intel
```

## URLhaus

The feeds `abuse_ch_urlhaus` (batch) and `urlhaus_recent` (live) read `https://urlhaus-api.abuse.ch/v1/urls/recent/`.

### Symptom

The log shows one of these lines.

```
Feed abuse_ch_urlhaus failed: HTTP 401: <body>
Feed urlhaus_recent error: HTTP 401 <body>
```

### Cause

Both feeds send `URLHAUS_API_KEY` in the `Auth-Key` header. The request fails with `401` if the variable is empty or holds a key that abuse.ch rejects.

### Fix

1. Create a key at `https://auth.abuse.ch/`.
2. Set `URLHAUS_API_KEY` in `.env`.
3. Apply the setting.

   ```bash
   make restart s=living-intel
   ```

4. Test the key. Replace `$URLHAUS_API_KEY` with your key.

   ```bash
   curl -H "Auth-Key: $URLHAUS_API_KEY" https://urlhaus-api.abuse.ch/v1/urls/recent/
   ```

## GitHub advisories

The feeds `github_advisories` (batch) and `github_advisories_live` (live) read `https://api.github.com/advisories`.

### Symptom

The log shows one of these lines.

```
Feed github_advisories failed: HTTP 403: <body>
Feed github_advisories_live error: HTTP 403 <body>
```

### Cause

Both feeds send `GITHUB_TOKEN` as a Bearer token when you set it. When the variable is empty, the service drops it from the request and calls GitHub without credentials. GitHub then allows 60 requests per hour. With a token, the limit is 5000 requests per hour. A `403` usually means the limit is used up. The response body in the log line gives the reason from GitHub.

### Fix

1. Read the response body in the log line.
2. Set a valid `GITHUB_TOKEN` in `.env`, then run `make restart s=living-intel`. A token needs no scopes to read public advisories.
3. Check the status code that GitHub returns to your host.

   ```bash
   curl -sS -o /dev/null -w "%{http_code}\n" https://api.github.com/advisories
   ```

4. If the status is not `200` from your host either, the cause is outside Silver Scan. Wait and test again.

## GitHub token rejected

### Symptom

The log shows this warning once for each GitHub feed. The feed keeps working.

```
Feed github_advisories: GitHub rejected GITHUB_TOKEN, using anonymous access. Replace the token in .env to get the higher rate limit.
```

### Cause

GitHub answered `401` to the request with your token, because the token is expired, revoked, or mistyped. The service does not fail the feed. It repeats the request without the token and runs with the anonymous limit of 60 requests per hour. The warning appears once until the service restarts, so a long run with a bad token only shows it once.

### Fix

1. Create a new token at GitHub. A token with no scopes can read public advisories.
2. Replace `GITHUB_TOKEN` in `.env`. Make sure the value has no spaces or quote marks.
3. Apply the setting.

   ```bash
   make restart s=living-intel
   ```

4. Check that the warning no longer appears.

   ```bash
   make errors s=living-intel
   ```

If you do not want a token, remove the line `GITHUB_TOKEN` from `.env` or leave it empty. Then the feed sends no credentials, and the warning does not appear.

## A feed URL is refused

### Symptom

A feed that you created through the API returns `400` with `URL rejected` and a reason. A running feed logs the same reasons. They read `address is not a public address`, `host resolves to a non public address`, `host name is not allowed`, or `URL must not contain credentials`.

### Cause

Living Intel blocks requests to private, loopback, link local, and cloud metadata addresses, and it refuses URLs with credentials or a scheme other than `http`, `https`, `ws`, or `wss`. It checks every address that a host name resolves to, and every redirect.

### Fix

1. Use a public URL, and put credentials in the feed `auth` field, not in the URL.
2. If the feed really lives on a private address, add its host name to `LIVING_INTEL_ALLOWED_HOSTS` in `.env`. The hosts in `MISP_URL`, `OPENCTI_URL`, and `TAXII_URL` need no entry. Then run `make restart s=living-intel`.
3. A `${VAR}` placeholder in a feed created through the API needs `LIVING_INTEL_ALLOW_API_ENV_AUTH=true`, and the variable must be on the allow list in `living_intel/platform.py`.

## Pulsedive TAXII

The feed `taxii_live` reads the TAXII 2.1 server at `TAXII_URL`. It runs discovery, finds the API root, lists the collections, and then reads the objects of each readable collection.

### Symptom

The log shows one of these lines.

```
Live feed taxii_live disabled, not configured: TAXII_URL, TAXII_USER, TAXII_PASS
TAXII feed taxii_live error: <message>
TAXII feed taxii_live collection <id>: <message>
```

### Cause

* The first line means one or more of `TAXII_URL`, `TAXII_USER`, and `TAXII_PASS` is empty or still holds the template value from `env.example`.
* The second line means discovery or the collection listing failed. A message that starts with `TAXII HTTP <status> for <url>` carries the status code from the server. Other messages come from the network client, for example a failed name lookup.
* The third line means one collection could not be read. The feed skips that collection and continues.

### Fix

1. For Pulsedive, set the values that `env.example` documents.
   * `TAXII_URL` is `https://pulsedive.com/taxii2/`.
   * `TAXII_USER` is the fixed text `taxii2`.
   * `TAXII_PASS` is your Pulsedive API key.
2. To read only some collections, set `TAXII_COLLECTIONS` to a comma separated list of collection IDs.
3. If a name lookup fails, test name resolution from the container. Replace `pulsedive.com` with the host in `TAXII_URL`.

   ```bash
   docker compose --profile intel exec living-intel python -c "import socket; print(socket.gethostbyname('pulsedive.com'))"
   ```

4. Apply the settings.

   ```bash
   make restart s=living-intel
   ```

According to `env.example`, a free Pulsedive key reads the test collection only. Pro or Feed plans unlock the others.

## MISP

The feed `misp_live` needs `MISP_URL` and `MISP_KEY`. For errors and certificate settings, see [MISP connection](misp-connection.md). A `CERTIFICATE_VERIFY_FAILED` error means you must set `MISP_CA_CERT`.

## OpenCTI

The feed `opencti_live` needs `OPENCTI_URL` and `OPENCTI_TOKEN`. `env.example` ships template values. While they are unchanged, the log shows `Live feed opencti_live disabled, not configured: OPENCTI_URL, OPENCTI_TOKEN`. Set both values in `.env`, then run `make restart s=living-intel`.

## Related pages

* [Logs](../logs/index.md)
* [Living Intel service](../services/living-intel.md)
* [Environment variables](../environment.md)

## A feed key or token is rejected

**Symptom.** The log shows `Feed opencti_live: the service rejected its credentials` once, and the feed state is `auth_rejected`.

**Cause.** The service answered 401 or 403, or a GraphQL reply said you are not logged in. Retrying fast would not help, so the feed waits `LIVE_FEED_AUTH_RETRY_SECONDS`, one hour by default, between checks.

**Fix.** Put a valid key or token in `.env`, for example `OPENCTI_TOKEN`, then run `make restart s=living-intel`. The log shows `credentials accepted again` once the key works.
