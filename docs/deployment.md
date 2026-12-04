# Deploy Silver Scan for free

Silver Scan runs about ten containers. They reserve about 7.5 GB of memory, and the Compose limits add up to about 17.5 GB, so free app platforms can't run the scanner itself. Use two free setups together.

* A public demo on Render shows the real web UI with fake scans. Anyone can open it.
* The real scanner runs on your own computer with Docker Compose. A free Cloudflare Tunnel or Tailscale lets you reach it from other devices.

## Why the scanner can't run on Vercel or Render

* Vercel runs short functions. It can't run the API server, the Celery worker, MobSF, or the databases.
* A free Render web service has about 512 MB of memory, sleeps after 15 minutes without traffic, and loses its files on every restart. Render offers no free background workers, and a free Render Postgres database expires after 30 days. See [Render free instances](https://render.com/docs/free).

## Deploy the public demo on Render

The demo serves the web UI from `Dockerfile.demo` with fake scans from `scripts/demo_dashboard.py`. It runs no scanners and holds no real keys. Anyone can read its data with the key `demo`, and uploads don't work there.

1. Push the repository to GitHub.
2. In the [Render dashboard](https://dashboard.render.com), choose **New**, then **Blueprint**, and pick the repository.
3. Render reads `render.yaml` and creates the free web service `silver-scan-demo`.
4. Open the address Render shows and enter the key `demo`.

Render rebuilds the demo only when a file listed under `buildFilter` in `render.yaml` changes. Changes to docs or scanner code don't start a build.

## Run the real scanner on your computer

1. Follow the quick start in the [README](../README.md). Run `make setup` once, then `make up`.
2. Open `http://127.0.0.1:8000` on the same computer.

Every port binds to `127.0.0.1`, so other devices can't reach the stack until you add one of the tunnels below.

### Option A, private access with Tailscale

Use this when only you and a few trusted people need access.

1. Install [Tailscale](https://tailscale.com) on the computer that runs Silver Scan and on each device that needs access.
2. Sign in with the same account on every device.
3. On the Silver Scan computer, share the API on your private network.

   ```bash
   tailscale serve --bg 8000
   ```

4. Add the host name from that address to `ALLOWED_HOSTS` in `.env`, then run `make restart s=api`. The API answers 400 to a `Host` header that is not on the list. See [Host header check](#host-header-check).
5. Open the HTTPS address that `tailscale serve status` prints.

Only devices in your Tailscale network can reach it. Nothing is open to the internet.

### Option B, public access with Cloudflare Tunnel

Use this when people outside your network need access. You need a domain that uses Cloudflare DNS. The Cloudflare free plan is enough.

1. Install `cloudflared` and log in.

   ```bash
   brew install cloudflared
   cloudflared tunnel login
   ```

2. Create a tunnel and point a host name at the API.

   ```bash
   cloudflared tunnel create silver-scan
   cloudflared tunnel route dns silver-scan scan.example.com
   cloudflared tunnel run --url http://127.0.0.1:8000 silver-scan
   ```

3. Set these values in `.env`, then run `make restart s=api`. Cloudflare sets the client address in the `CF-Connecting-IP` header, and the API trusts it only when `TRUST_PROXY_HEADERS` is on. Replace `scan.example.com` with your host name. The tunnel forwards that name in the `Host` header, so it must be on the `ALLOWED_HOSTS` list. Keep `localhost` in the list, because the container health check uses it.

   ```bash
   TRUST_PROXY_HEADERS=true
   ALLOWED_HOSTS=localhost,127.0.0.1,scan.example.com
   ```

The tunnel connects out from your computer, so your router needs no open ports.

## Protect the public address at the Cloudflare edge

With Option B, turn on these free Cloudflare features. They stop bad traffic before it reaches your computer.

* **Cloudflare Access** puts a login page in front of the whole site. Add a policy that allows only your email addresses. The Zero Trust free plan covers small teams. This is the strongest protection, because strangers never reach the API at all.
* **Bot Fight Mode** challenges traffic that matches known bot patterns. Turn it on under Security settings, in the bot traffic group. See [Bot Fight Mode](https://developers.cloudflare.com/bots/get-started/bot-fight-mode/).
* **One rate limiting rule** is included in the free plan. Match the path `/api/` and block an address that sends more than 50 requests in 10 seconds. See [rate limiting rules](https://developers.cloudflare.com/waf/rate-limiting-rules/).
* **Caching** of the 3D scene and images happens at the edge by default, because those responses allow public caching. API responses send `Cache-Control: no-store`, so Cloudflare never caches scan data.
* **DDoS protection** is always on for proxied traffic.

## Protection inside the app

The API protects itself too, because the free edge plan allows only one rate limiting rule. The code is in `app/protection.py`, and every value below is a setting in `.env`.

* Each client gets `RATE_LIMIT_PER_MINUTE` API requests per minute. The default is 120. The API groups an IPv6 client by its `/64` network, so a host cannot rotate addresses to get a fresh budget.
* Each API key and client address gets `UPLOAD_LIMIT_PER_HOUR` uploads per hour. The default is 20.
* After `AUTH_FAIL_LIMIT` wrong API keys, the client is locked out for `AUTH_LOCKOUT_SECONDS`, even with the right key. The defaults are 10 tries and 15 minutes.
* A blocked request gets status 429 and a `Retry-After` header.
* An upload larger than `MAX_UPLOAD_MB` plus 1 MB, or any other request body over 1 MB, is refused with 413. The API checks the declared length first and also counts the bytes that arrive, so a chunked body or a false `Content-Length` gets no further.
* API calls without a `User-Agent` header are refused, and `robots.txt` asks crawlers to stay away.
* Every response carries security headers, and HTTPS responses add `Strict-Transport-Security`.
* Large files leave the server compressed. The 3D scene drops from about 1.25 MB to about 380 KB.
* The dashboard checks service health at most once every `DASHBOARD_CACHE_SECONDS` for all viewers together, so more viewers don't mean more load on the backends.

Counters live in Redis, so every API process shares them. If Redis is down, each process counts in memory until Redis is back.

### Host header check

The API reads the `Host` header of every request. It answers 400 with `Invalid host` when the header is not a plain host name or address, or when `ALLOWED_HOSTS` is set and the name is not on it. `ALLOWED_HOSTS` is a comma separated list, and an entry such as `*.example.com` matches every subdomain. The port is ignored. Docker Compose sets the default `localhost,127.0.0.1`. If you leave the variable empty, the API accepts any well formed host. Add your domain whenever you put a reverse proxy or tunnel in front of the API. See [API health](troubleshooting/api-health.md) if you see the 400.

### Keys bound to an owner

`API_KEYS` takes a comma separated list. An entry is either `key` or `key=owner`.

```bash
API_KEYS=0123456789abcdef0123456789abcdef,fedcba9876543210fedcba9876543210=alice
```

The first key is an administrator key. The second key belongs to `alice`. It lists, reads, exports, and deletes only the data of `alice`. A request for the data of another owner returns 404, so the API does not reveal that the data exists. An upload for another `user_id` returns 403. Keep keys at least 24 characters long. The API logs `auth_weak_keys` for a key under 16 characters, and `make check` warns about values under 24 characters. The owner is the text after the last `=`, and it follows the user id rules in [Privacy](privacy.md). An entry with an invalid owner is ignored and logged, so a typo never turns into an administrator key. Do not put a comma in a key.

## Change the MobSF login

MobSF has its own web login, separate from `MOBSF_API_KEY`. It ships with the default user `mobsf` and password `mobsf`, as the comment in `docker-compose.yml` says. The port is bound to `127.0.0.1`. Open `http://127.0.0.1:8001` after the first start and change the default password.

## How API keys stay safe

* The browser keeps the key in `sessionStorage` for one tab only, and sends it only in the `X-API-Key` header, never in an address.
* The API compares keys in constant time, so timing reveals nothing about a key.
* The API logs `auth_failed` for a wrong or missing key and `authz_denied` when a bound key asks for another owner's data. The log shows a short hash of the key, never the key. See [Logs](logs/index.md).
* Rate limit counters store a short hash of the key, never the key itself.
* The API, the worker, and Living Intel mask keys, tokens, and passwords in every log line.
* `.env` is ignored by git, and the secret scan in `.github/workflows/secrets.yml` fails any push that contains a key.

## Back up your data

Run a backup of the scan results and the threat intel database.

```bash
make backup
```

Backups go to `backups/`, which git ignores. The newest seven are kept. To restore one, run `make restore d=backups/FOLDER` with the folder name.

To back up every night at 3 AM on macOS or Linux, add this line with `crontab -e`. Use the full path to your copy of the project.

```bash
0 3 * * * cd /path/to/silver-scan && make backup >> backups/backup.log 2>&1
```

Copy `backups/` to another disk or a cloud drive now and then. A backup on the same disk doesn't survive a disk failure. The script connects to MongoDB as `admin`, which stays valid after you create the least privilege user.

## Upgrade an existing install

Follow these steps when you pull a release that changes the images or the hardening. Run each command from the repository root. The data volumes stay in place.

1. Back up the data and your settings. Copy `.env` to a safe place outside the repository.

   ```bash
   make backup
   cp -p .env ~/silver-scan.env.backup
   ```

2. Pull the new code. Then fill in new settings and check for weak ones. `make setup` never overwrites a value you set.

   ```bash
   git pull
   make setup
   make check
   ```

   On Linux, the containers run as the user with id 10001, so give that user the data folders.

   ```bash
   sudo chown -R 10001:10001 data living_intel/data
   ```

3. Recreate the databases and the cache. They use new pinned images and new start options.

   ```bash
   docker compose --profile intel up -d --force-recreate mongo postgres redis
   make status
   ```

   Wait until `mongo`, `postgres`, and `redis` show `healthy`.

4. Rebuild the application services and recreate them. The build uses no cache, so the `misp` image takes a long time. Leave `misp` out if you do not run the bundled MISP.

   ```bash
   make rebuild s="api worker scheduler living-intel misp"
   ```

5. Recreate the tool containers that you use. The `re` profile has Ghidra.

   ```bash
   make up-tools
   make up-re
   ```

6. Create the MongoDB user that reaches only the `forensics` database. The command stores the user name and password in `.env` and does not print the password.

   ```bash
   make mongo-app-user
   ```

7. Restart the services that read the new MongoDB settings.

   ```bash
   make restart s="api worker scheduler"
   ```

   The `admin` login stays valid. To go back, empty `MONGO_APP_USER`, `MONGO_APP_PASSWORD`, and `MONGO_AUTH_DB` in `.env` and run the same restart. Emptying only the user name leaves the other two values in place, and the login fails.

8. Trust the MISP certificate. Export it from the container, then set `MISP_CA_CERT` in `.env`.

   ```bash
   mkdir -p certs
   docker compose --profile intel exec -T misp cat /etc/apache2/ssl/misp.crt > certs/misp-ca.pem
   ```

   Add `MISP_CA_CERT=/certs/misp-ca.pem` to `.env`, then recreate the services that read it.

   ```bash
   make restart s="api living-intel"
   ```

9. Check the result.

   ```bash
   make status
   make errors
   curl http://127.0.0.1:8000/health
   ```

If the `misp` container created its certificate before this release, the entrypoint replaces a certificate that does not name `misp`. Run step 8 again after that, because the certificate changes.

If you change `ALLOWED_HOSTS` or reach the API through a proxy, see [Host header check](#host-header-check) first.

## A free cloud server

[Oracle Cloud Always Free](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm) gives an Arm server with 2 cores, 12 GB of memory, and 200 GB of storage. That fits the core scanner if you leave out MISP and Ghidra. Signing up needs a card. Free servers are sometimes out of stock, and Oracle may reclaim a server that stays idle for seven days.
