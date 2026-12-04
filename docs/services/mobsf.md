# MobSF service

The `mobsf` service runs the Mobile Security Framework for static analysis. The worker sends each APK to it as one scan step. The image is `opensecurity/mobile-security-framework-mobsf` at version `v4.6.9`, pinned by digest.

## Access

* Host URL. `http://127.0.0.1:8001`, bound to `127.0.0.1`.
* Container port. 8000. Other services reach it at `http://mobsf:8000`.
* Authentication. The `X-Mobsf-Api-Key` header holds the value of `MOBSF_API_KEY`. MobSF also accepts the `Authorization` header with the same value. The worker never puts the key in an address.
* Storage. The volume `mobsf_data` is mounted at `/home/mobsf/.MobSF`.
* Network. The service joins only the `edge` network, because MobSF downloads signatures and store data. It runs as its own user (uid 9901), drops all Linux capabilities, sets `no-new-privileges`, and has limits of 2 GB of memory and 512 processes. The root file system stays writable, because MobSF writes to its own folder.
* Web login. MobSF has its own web login that is separate from the API key. Change the default password after the first start. See [Deployment](../deployment.md).

## How the worker uses it

The `mobsf` scan step in `app/tasks.py` does the following.

1. It skips the step if `MOBSF_API_KEY` is empty.
2. It skips the step if `MOBSF_URL` is not a local address and `SHARE_SAMPLES_EXTERNALLY` is not `true`. See [Privacy](../privacy.md).
3. It uploads the APK with `POST /api/v1/upload` and reads the `hash` from the response.
4. It starts the scan with `POST /api/v1/scan`.
5. It polls `POST /api/v1/report_json`, starting at 10 second intervals and growing to 60 seconds, for up to 10 minutes. The worker stores the report as `scans.mobsf`. If MobSF answers 429, the worker waits for the `Retry-After` time and tries again.
6. When `DELETE_AFTER_SCAN` is `true`, it deletes the scan from MobSF with `POST /api/v1/delete_scan`, so the sample does not stay in MobSF storage.

The risk score uses `security_score` from the report. See [Scan pipeline](../scan-pipeline.md).

## Call the API by hand

MobSF accepts form encoded data.

```bash
curl -X POST http://127.0.0.1:8001/api/v1/upload \
  -H "X-Mobsf-Api-Key: $MOBSF_API_KEY" \
  -F "file=@/path/to/app.apk"

curl -X POST http://127.0.0.1:8001/api/v1/scan \
  -H "X-Mobsf-Api-Key: $MOBSF_API_KEY" \
  -d "hash=<hash from the upload response>"

curl -X POST http://127.0.0.1:8001/api/v1/report_json \
  -H "X-Mobsf-Api-Key: $MOBSF_API_KEY" \
  -d "hash=<hash from the upload response>"
```

Export `MOBSF_API_KEY` in your shell first. Copy the value from `.env`.

## Health check

```bash
curl http://127.0.0.1:8001/
```

Compose also runs this check inside the container every 30 seconds.

## Logs and troubleshooting

```bash
make logs s=mobsf
```

See [Worker scan failures](../troubleshooting/worker-scan-failures.md).

## Source files

* `app/tasks.py`
* `app/opensource_tools/mobsf_integration.py`
