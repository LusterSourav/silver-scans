# Scan pipeline

The worker runs one Celery task per upload, `scan_file_task` in `app/tasks.py`. The task runs the scan steps in a fixed order, scores the result, and saves it to MongoDB.

## Task signature

```python
@shared_task(bind=True, max_retries=3, acks_late=True, reject_on_worker_lost=True,
             soft_time_limit=SCAN_SOFT_TIME_LIMIT, time_limit=SCAN_HARD_TIME_LIMIT)
def scan_file_task(self, file_id: str, file_path: str, filename: str,
                   content_type: str, user_id: str = "default"):
```

The API calls it with `scan_file_task.delay(...)` after it saves the upload. The Celery job ID is the `job_id` that the API returns. `app/celery_app.py` sets these options.

* Celery accepts JSON only. The task, result, and event serializers are `json`, so a worker refuses a `pickle` message.
* The soft time limit is `SCAN_SOFT_TIME_LIMIT` (3300 seconds) and the hard limit is `SCAN_HARD_TIME_LIMIT` (3600 seconds). The soft limit is always at least 60 seconds below the hard limit. At the soft limit the task saves a failed result and deletes the sample. At the hard limit Celery kills the pool process.
* The prefetch multiplier is 1, and tasks acknowledge late, so a crashed worker returns the job to the queue. The broker visibility timeout is twice the hard limit, so Redis does not hand a running scan to a second worker.
* A pool process restarts after 10 tasks (`WORKER_MAX_TASKS_PER_CHILD`) or when it uses `WORKER_MAX_MEMORY_KB` of memory, 1536000 KB by default.
* Celery keeps a task result in Redis for `RESULT_EXPIRES_SECONDS`, one day by default. The full result also lives in MongoDB.

## Steps

1. The task checks that `file_path` is inside the upload folder, cleans the file name, and returns the stored result at once if the job already finished. Then it saves a scan record with status `started`.
2. The task creates a private working folder for the job. Only the worker user can read it, and the task removes it when the job ends, even after an error.
3. The task validates the APK archive and extracts up to three DEX files into the working folder. See the list below. If validation fails, the `static` and `ghidra` steps report the error and do not touch the archive, and the `mvt` step matches file hashes only.
4. The task computes the SHA 256 hash and the file size.
5. The `static` step runs for `.apk` files. It runs apktool, then checks Flutter artifacts, then runs jadx. The jadx result is stored in `scans.static.jadx`.
6. The `mvt` step checks `.apk` files against the public MVT STIX2 indicators. It matches the APK file hash (SHA 256, SHA 1, and MD5), the package name, and the SHA 256 hash of each signing certificate. The step is skipped when the worker has no indicators, and for files that are not `.apk`. See the list below.
7. The `yara` step matches the rules in `rules/mobile.yar` against the APK and against each extracted DEX file. DEX files are stored uncompressed inside the APK, so their strings stay visible to YARA. The worker compiles the rules once for each process, and each match has a 60 second timeout. A compile error is remembered and reported in the result.
8. The `virustotal` step depends on your settings. See the list below.
9. The `mobsf` step uploads the APK to MobSF, starts a scan, polls for the report, and then deletes the scan from MobSF when `DELETE_AFTER_SCAN` is `true`.
10. The `ghidra` step analyzes the extracted DEX files, at most three, with `ExtractInfo.java`.
11. The task calculates `risk_score`.
12. The task enriches indicators through Living Intel and adds the `threat_intelligence` key. If enrichment fails, the task logs a warning and keeps the result.
13. The task trims the document so that it stays under 6 MB, and saves it with status `completed`. When `DELETE_AFTER_SCAN` is `true`, it then deletes the sample and decompiler output.

The archive validation works like this.

* It reads the zip index and refuses the archive when it has more than 20000 entries, repeated entry names, a declared unpacked size above `SCAN_MAX_UNCOMPRESSED_MB`, one entry above `SCAN_MAX_ENTRY_MB`, or an entry over 1 MB that unpacks to more than `SCAN_MAX_COMPRESSION_RATIO` times its packed size. The defaults are 1024 MB, 128 MB, and 200.
* It skips encrypted entries, symbolic links, and entries with an unsafe name. It writes each DEX file under a name that the worker generates, such as `dex_0.dex`, so a crafted entry name never reaches the file system.
* It counts the bytes that it really writes, because the size in a zip header can lie. An entry that grows past its limit stops the job with `unsafe archive`.

Each external tool runs through `app/opensource_tools/safe_io.py`. The tool starts without a shell, in its own process group, with a timeout, a cap on its output, and a short list of environment variables, so the secrets of the worker never reach it. When the timeout passes, the worker kills the whole group, so child processes die too. The worker also watches the output folder of the tool and kills it when the folder grows beyond `SCAN_MAX_TOOL_DIR_MB`. Java tools run with the options in `SCAN_JAVA_OPTS`.

The `mvt` step behaves as follows.

* The worker image downloads the indicators with `mvt-android download-iocs` when you build it. The scheduler queues the task `app.tasks.refresh_mvt_iocs` every 24 hours to refresh them. The indicator files live in the `worker_home` volume, so they survive a restart.
* Without indicators, the result is `skipped`.
* A result has the fields `iocs_found`, `iocs`, `indicators_loaded`, and `package`. Each entry in `iocs` has `type`, `indicator`, `source`, and `description`.

The `virustotal` step behaves as follows.

* Without `VT_API_KEY`, it is skipped.
* With `SHARE_SAMPLES_EXTERNALLY=true`, it uploads the file and polls for up to 5 minutes. A file over 32 MB goes to a one time address from `GET /files/upload_url`, because the normal upload accepts 32 MB at most.
* With `HASH_LOOKUPS_ENABLED=true`, it looks up the SHA 256 hash only.
* Otherwise, it is skipped.
* The key travels in the `x-apikey` header only. When VirusTotal answers 429, the worker waits for the time in `Retry-After`, at most two minutes, and tries again twice. After that, the result says `virustotal rate limit reached`. A 401 or 403 says that VirusTotal rejected the key.

The `mobsf` step sends the key in the `X-Mobsf-Api-Key` header. It waits when MobSF answers 429. It is skipped without `MOBSF_API_KEY`. It is also skipped for a remote `MOBSF_URL` unless `SHARE_SAMPLES_EXTERNALLY` is `true`.

## Limits

* apktool, jadx, and each Ghidra DEX run have a 300 second limit. A Ghidra run also passes `-analysisTimeoutPerFile 240`.
* The Flutter check reads the entry names of the APK and never unpacks it.
* The MobSF client timeout is 300 seconds, the scan request may take 900 seconds, and the report poll stops after 10 minutes.
* Each step has its own time budget, so one slow step cannot use the whole scan time. The budgets are `static` 780 seconds, `mvt` 120, `yara` 150, `virustotal` 420, `mobsf` 1020, `ghidra` 1000, and Living Intel enrichment 120. A step that runs out of time returns an `error` with `timeout` set, and the scan goes on.
* The worker extracts at most three DEX files for Ghidra and YARA.
* The worker runs two tasks at a time (`--concurrency=2`), and two subprocess threads.

## Failure and retry

Most steps catch their own errors and return an `error` or `skipped` value, so a single failed tool does not fail the whole scan.

If the task itself raises an error, the worker retries only when the error is transient. A lost connection or timeout to MongoDB or Redis is transient. A bad file or a logic error is not, because a retry would fail again. A transient failure retries up to three times, after about 60, 120, and 240 seconds plus a random delay of up to 15 seconds, capped at 10 minutes. The sample stays on disk while a retry waits.

Any other error saves status `failed` with the error text and ends the job. A soft time limit also saves status `failed` with the text `scan exceeded its time limit`. In both cases the task deletes the sample when `DELETE_AFTER_SCAN` is `true`.

A scan is idempotent. If Celery delivers the same job twice, the second run finds the finished result in MongoDB and returns it without scanning again.

## Risk score

`_calculate_risk` adds points for each signal and caps the total at 100.

* MVT found indicators. 40 points.
* One or more YARA matches. 30 points.
* VirusTotal completed with more than 5 malicious verdicts. 30 points.
* VirusTotal completed with 1 to 5 malicious verdicts. 15 points.
* VirusTotal submitted but not yet completed. 5 points.
* apktool succeeded. 5 points.
* MobSF `security_score` below 50. 25 points.
* MobSF `security_score` from 50 to 74. 10 points.
* The Ghidra text contains the word suspicious. 15 points. The score reads `output` for single files and every entry in `results` for APKs, so the signal applies to uploads.

The web UI groups scans by score. A score below 40 is clear, 40 to 69 is suspicious, and 70 or more is a deep threat. See [Web UI](dashboard.md).

## Result shape

`GET /scan/{job_id}` returns the Celery status and, when the task finished, the result. A key bound to an owner sees only its own jobs. A job of another owner answers 404.

```json
{
  "job_id": "...",
  "status": "SUCCESS",
  "result": {
    "file_id": "...",
    "filename": "app.apk",
    "content_type": "application/vnd.android.package-archive",
    "sha256": "...",
    "size": 0,
    "scans": {
      "static": {},
      "mvt": {},
      "yara": {},
      "virustotal": {},
      "mobsf": {},
      "ghidra": {}
    },
    "risk_score": 0,
    "completed_at": "..."
  }
}
```

`status` is a Celery state such as `PENDING`, `STARTED`, `RETRY`, `SUCCESS`, or `FAILURE`. Each key under `scans` holds the output of one step, or an `error` or `skipped` value. An archive that fails validation shows `unsafe archive` and the reason in the `error` of the steps that need the archive.

## Related pages

* [Worker service](services/worker.md)
* [Worker scan failures](troubleshooting/worker-scan-failures.md)
* [Ghidra on ARM64](troubleshooting/ghidra-arm64.md)
* [Privacy](privacy.md)
