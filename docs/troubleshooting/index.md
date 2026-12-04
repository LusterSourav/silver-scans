# Troubleshooting

Find your symptom in the list, then open the guide.

## Guides

* If `/health` does not answer, or the API returns `400`, `401`, `404`, `429`, `503`, or `507`, see [API health](api-health.md). That page covers a lockout after wrong keys and a bad `Host` header.
* If a scan stays queued, fails, reports an `error` for one scanner, or the worker runs out of memory or tmpfs space, see [Worker scan failures](worker-scan-failures.md).
* If Ghidra returns a nonzero exit code in the worker log, see [Ghidra on ARM64](ghidra-arm64.md).
* If a threat intelligence feed logs an error, or GitHub rejects your token, see [Living Intel feed failures](living-intel-feed-failures.md).
* If Living Intel cannot reach MISP, reports a certificate error, or the `misp` service stays unhealthy, see [MISP connection](misp-connection.md).

## First checks

Run these commands from the repository root before you open a guide.

1. Check which services run and whether their health checks pass.

   ```bash
   make status
   ```

2. Read the recent warnings and errors.

   ```bash
   make errors
   ```

3. Check for missing or placeholder settings in `.env`. The command does not print secret values.

   ```bash
   make check
   ```

4. Read the full log of one service. Replace `worker` with the service name.

   ```bash
   make logs s=worker
   ```

## Apply a changed setting

If you change a value in `.env`, recreate the service that reads it. Replace `living-intel` with the service name.

```bash
make restart s=living-intel
```

## Related pages

* [Logs](../logs/index.md) explains how to read service logs.
* [Environment variables](../environment.md) lists every setting.
